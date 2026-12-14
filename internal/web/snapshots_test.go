package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

type fakeSnapProxmox struct {
	srv        *httptest.Server
	mu         sync.Mutex
	snaps      map[string]map[string]tf.ProxmoxSnapshot // "lxc:101" -> name -> snapshot
	failCreate string                                   // non-empty returns unsupported storage error
	clockUnix  int64
}

func startFakeSnapProxmox(t *testing.T, tokenID, secret string) *fakeSnapProxmox {
	t.Helper()
	fp := &fakeSnapProxmox{
		snaps:     map[string]map[string]tf.ProxmoxSnapshot{},
		clockUnix: 1700000000,
	}
	wantAuth := "PVEAPIToken=" + tokenID + "=" + secret
	fp.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"8.2.4","release":"8.2"}}`))
		case r.URL.Path == "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve","status":"online"}]}`))
		case r.URL.Path == "/api2/json/nodes/pve/storage":
			_, _ = w.Write([]byte(`{"data":[{"storage":"local-lvm","type":"lvmthin","content":"rootdir,images","active":1,"enabled":1}]}`))
		case strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pve/tasks/"):
			_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
		case strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pve/lxc/") || strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pve/qemu/"):
			trim := strings.TrimPrefix(r.URL.Path, "/api2/json/nodes/pve/")
			parts := strings.Split(trim, "/")
			if len(parts) < 3 || parts[2] != "snapshot" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			key := parts[0] + ":" + parts[1]
			fp.mu.Lock()
			defer fp.mu.Unlock()
			if fp.snaps[key] == nil {
				fp.snaps[key] = map[string]tf.ProxmoxSnapshot{}
			}
			// Collection: GET list or POST create
			if len(parts) == 3 {
				if r.Method == http.MethodGet {
					list := []tf.ProxmoxSnapshot{{Name: "current", Description: "You are here!"}}
					var existing []tf.ProxmoxSnapshot
					for _, s := range fp.snaps[key] {
						existing = append(existing, s)
					}
					// Sort oldest-first so pruneAutoSnapshots cannot rely on pre-sorted newest-first order.
					sort.Slice(existing, func(i, j int) bool { return existing[i].SnapTime < existing[j].SnapTime })
					list = append(list, existing...)
					_ = json.NewEncoder(w).Encode(map[string]any{"data": list})
					return
				}
				if r.Method == http.MethodPost {
					if fp.failCreate != "" {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = w.Write([]byte(fp.failCreate))
						return
					}
					_ = r.ParseForm()
					name := r.FormValue("snapname")
					fp.clockUnix += 10
					fp.snaps[key][name] = tf.ProxmoxSnapshot{
						Name:        name,
						Description: r.FormValue("description"),
						SnapTime:    fp.clockUnix,
						VMState:     r.FormValue("vmstate") == "1",
					}
					_, _ = w.Write([]byte(`{"data":"UPID:pve:0001:snap"}`))
					return
				}
			}
			// Item: DELETE /{snap} or POST /{snap}/rollback
			if len(parts) == 4 && r.Method == http.MethodDelete {
				if _, ok := fp.snaps[key][parts[3]]; !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				delete(fp.snaps[key], parts[3])
				_, _ = w.Write([]byte(`{"data":"UPID:pve:0002:snapdel"}`))
				return
			}
			if len(parts) == 5 && parts[4] == "rollback" && r.Method == http.MethodPost {
				if _, ok := fp.snaps[key][parts[3]]; !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte(`{"data":"UPID:pve:0003:snaprb"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fp.srv.Close)
	return fp
}

func (fp *fakeSnapProxmox) names(kind string, vmid int) []string {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	key := fmt.Sprintf("%s:%d", kind, vmid)
	var out []string
	for name := range fp.snaps[key] {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func TestSnapshotSettingsRBACAndManualCRUD(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	// Settings RBAC & validation.
	want(t, a.do("GET", "/api/settings/snapshots", viewer, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/settings/snapshots", operator, nil), http.StatusForbidden)
	want(t, a.do("POST", "/api/settings/snapshots", operator, map[string]any{"auto_before_risky": "required", "max_auto": 5}), http.StatusForbidden)

	def := a.do("GET", "/api/settings/snapshots", admin, nil)
	want(t, def, http.StatusOK)
	var pol SnapshotPolicy
	if err := json.Unmarshal(def.Body.Bytes(), &pol); err != nil || pol.AutoBeforeRisky != "opt_in" || pol.MaxAuto != 5 {
		t.Fatalf("default snapshot policy: %+v (%v)", pol, err)
	}
	want(t, a.do("POST", "/api/settings/snapshots", admin, map[string]any{"auto_before_risky": "bogus", "max_auto": 5}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/settings/snapshots", admin, map[string]any{"auto_before_risky": "required", "max_auto": 2}), http.StatusOK)
	if !a.has("snapshots.settings", store.ResultOK) {
		t.Error("snapshots.settings not audited")
	}

	fp := startFakeSnapProxmox(t, "terraform@pve!infra", "snap-secret")
	want(t, a.do("POST", "/api/proxmox", admin, map[string]any{
		"endpoint": fp.srv.URL, "token_id": "terraform@pve!infra", "token_secret": "snap-secret", "insecure": true,
	}), http.StatusOK)

	// Unapplied machine refuses snapshot calls (409).
	unapplied, err := store.CreateMachine(a.db, store.Machine{
		Name: "unapplied-ct", Kind: "lxc", Node: "pve", Cores: 1, MemoryMB: 512, DiskGB: 8,
		Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/d.tar.zst", IPMode: "dhcp",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	want(t, a.do("GET", fmt.Sprintf("/api/machines/%d/snapshots", unapplied.ID), viewer, nil), http.StatusConflict)

	// Applied VM supports list, create, rollback, delete with strict RBAC.
	vm, err := store.CreateMachine(a.db, store.Machine{
		Name: "app-vm", Kind: "vm", Node: "pve", Cores: 2, MemoryMB: 2048, DiskGB: 16,
		Storage: "local-lvm", Bridge: "vmbr0", IPMode: "dhcp",
		Extra: store.MachineExtra{VMSource: "clone", TemplateVMID: 9000, SSHUser: "ubuntu"},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkMachineApplied(a.db, vm.ID, 201, "192.168.5.61", "{}", time.Now()); err != nil {
		t.Fatal(err)
	}

	// Viewer cannot create/rollback/delete; Operator can create but cannot rollback/delete.
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots", vm.ID), viewer, map[string]any{"name": "v-snap"}), http.StatusForbidden)
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots", vm.ID), operator, map[string]any{"name": "op-snap", "description": "before test", "vmstate": true}), http.StatusCreated)
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots/op-snap/rollback", vm.ID), operator, nil), http.StatusForbidden)
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots/op-snap/delete", vm.ID), operator, nil), http.StatusForbidden)

	// Invalid snapshot name is refused cleanly.
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots", vm.ID), operator, map[string]any{"name": "current"}), http.StatusBadRequest)

	// Viewer lists snapshots (current filtered out, auto boolean accurate).
	fp.mu.Lock()
	fp.snaps["qemu:201"]["im-pre-patch-20261205-000001"] = tf.ProxmoxSnapshot{Name: "im-pre-patch-20261205-000001", SnapTime: 1699999900}
	fp.mu.Unlock()
	listRec := a.do("GET", fmt.Sprintf("/api/machines/%d/snapshots", vm.ID), viewer, nil)
	want(t, listRec, http.StatusOK)
	var listBody struct {
		Snapshots []struct {
			Name    string `json:"name"`
			Auto    bool   `json:"auto"`
			VMState bool   `json:"vmstate"`
		} `json:"snapshots"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if len(listBody.Snapshots) != 2 {
		t.Fatalf("expected 2 snapshots (excluding 'current'), got: %+v", listBody.Snapshots)
	}
	if listBody.Snapshots[0].Name != "op-snap" || listBody.Snapshots[0].Auto || !listBody.Snapshots[0].VMState {
		t.Errorf("expected manual op-snap first with vmstate=true: %+v", listBody.Snapshots[0])
	}
	if listBody.Snapshots[1].Name != "im-pre-patch-20261205-000001" || !listBody.Snapshots[1].Auto {
		t.Errorf("expected auto=true on im-pre snapshot: %+v", listBody.Snapshots[1])
	}

	// Admin rollback and delete succeed and write audit entries.
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots/op-snap/rollback", vm.ID), admin, nil), http.StatusNoContent)
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots/op-snap/delete", vm.ID), admin, nil), http.StatusNoContent)
	for _, act := range []string{"snapshot.create", "snapshot.rollback", "snapshot.delete"} {
		if !a.has(act, store.ResultOK) {
			t.Errorf("missing audit entry %s", act)
		}
	}
}

func TestPreChangeSnapshotGatesAndFailSafeAbort(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	now := time.Now().UTC()
	a.s.clock = func() time.Time { return now }
	_, admin := a.user("ada", store.RoleAdmin)

	// Build a tiny cross-platform Go stub for ansible-playbook + terraform that records invocations in a marker file.
	srcDir := t.TempDir()
	marker := filepath.Join(srcDir, "ran.log")
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	ansBin := filepath.Join(srcDir, "fake-ans"+ext)
	tfBin := filepath.Join(srcDir, "fake-tf"+ext)
	stubSrc := fmt.Sprintf(`package main
import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)
func main() {
	exe := filepath.Base(os.Args[0])
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		if strings.Contains(exe, "tf") {
			fmt.Println("Terraform v1.9.8")
		} else {
			fmt.Println("ansible-playbook [core 2.16.0]")
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "init" {
		_ = os.MkdirAll(".terraform", 0o700)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "plan" {
		for _, a := range os.Args[2:] {
			if strings.HasPrefix(a, "-out=") {
				_ = os.WriteFile(strings.TrimPrefix(a, "-out="), []byte(`+"`{\"resource_changes\":[{\"address\":\"proxmox_virtual_environment_container.machine[\\\"web-1\\\"]\",\"change\":{\"actions\":[\"update\"]}}],\"resource_drift\":[]}`"+`), 0o600)
			}
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "show" {
		for _, a := range os.Args[2:] {
			if !strings.HasPrefix(a, "-") {
				b, _ := os.ReadFile(a)
				os.Stdout.Write(b)
				return
			}
		}
		fmt.Println("{}")
		return
	}
	f, _ := os.OpenFile(%q, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if f != nil {
		fmt.Fprintln(f, exe, strings.Join(os.Args[1:], " "))
		f.Close()
	}
}
`, marker)
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module stub\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", tfBin, ".")
	build.Dir = srcDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake tool: %v\n%s", err, out)
	}
	b, err := os.ReadFile(tfBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ansBin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	a.s.tf.Bin = tfBin
	a.s.ansible.Bin = ansBin
	a.s.ansible.PlaybookBin = ansBin

	fp := startFakeSnapProxmox(t, "terraform@pve!infra", "gate-secret")
	want(t, a.do("POST", "/api/proxmox", admin, map[string]any{
		"endpoint": fp.srv.URL, "token_id": "terraform@pve!infra", "token_secret": "gate-secret", "insecure": true,
	}), http.StatusOK)

	// Host linked to applied Proxmox LXC machine + profile + custom playbook.
	h1, err := store.CreateHost(a.db, store.Host{Name: "web-1", Address: "192.168.5.50", Port: 22, User: "root", Status: "online"}, now)
	if err != nil {
		t.Fatal(err)
	}
	want(t, a.setHostProfileRole(admin, itoa(h1.ID), role("base", nil)), http.StatusNoContent)
	m1, err := store.CreateMachine(a.db, store.Machine{
		Name: "web-1", Kind: "lxc", Node: "pve", Cores: 2, MemoryMB: 1024, DiskGB: 10,
		Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/d.tar.zst", IPMode: "static", IPCIDR: "192.168.5.50/24",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkMachineApplied(a.db, m1.ID, 101, "192.168.5.50", "{}", now); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMachineHost(a.db, m1.ID, h1.ID, "192.168.5.50"); err != nil {
		t.Fatal(err)
	}
	if err := store.SavePlaybook(a.db, "touch-file", "---\n- hosts: all\n  tasks:\n    - name: ping\n      ansible.builtin.ping:\n", now); err != nil {
		t.Fatal(err)
	}

	// Keep a manual snapshot to prove pruning never deletes manual snapshots.
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/snapshots", m1.ID), admin, map[string]any{"name": "manual-keep"}), http.StatusCreated)
	want(t, a.do("POST", "/api/settings/snapshots", admin, map[string]any{"auto_before_risky": "opt_in", "max_auto": 2}), http.StatusOK)

	// Plan exposes snapshot_policy + proxmox_hosts.
	planRec := a.do("POST", "/api/configure", admin, map[string]any{"mode": "plan", "host_id": h1.ID})
	want(t, planRec, http.StatusOK)
	if !strings.Contains(planRec.Body.String(), `"proxmox_hosts":["web-1"]`) || !strings.Contains(planRec.Body.String(), `"auto_before_risky":"opt_in"`) {
		t.Fatalf("configure plan missing snapshot info: %s", planRec.Body.String())
	}

	// Opt-in NOT checked -> no snapshot taken.
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": h1.ID, "confirm_target": "web-1"}), http.StatusOK)
	if len(fp.names("lxc", 101)) != 1 {
		t.Fatalf("expected only manual-keep when take_snapshot omitted, got %v", fp.names("lxc", 101))
	}

	// 1) Profile Apply with take_snapshot=true -> im-pre-config-*
	now = now.Add(time.Minute)
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": h1.ID, "take_snapshot": true, "confirm_target": "web-1"}), http.StatusOK)

	// 2) Rolling Patch with take_snapshot=true -> im-pre-patch-*
	now = now.Add(time.Minute)
	want(t, a.do("POST", "/api/patch", admin, map[string]any{"mode": "apply", "host_id": h1.ID, "take_snapshot": true, "confirm_target": "web-1"}), http.StatusOK)

	// 3) Custom Playbook Run with take_snapshot=true -> im-pre-playbook-* (triggers prune to max_auto=2)
	now = now.Add(time.Minute)
	want(t, a.do("POST", "/api/playbooks/touch-file/run", admin, map[string]any{"mode": "apply", "host_id": h1.ID, "take_snapshot": true, "confirm_target": "web-1"}), http.StatusOK)

	namesAfterPrune := fp.names("lxc", 101)
	if len(namesAfterPrune) != 3 { // 2 newest im-pre-* + manual-keep
		t.Fatalf("expected 3 snapshots (manual-keep + 2 newest auto), got %v", namesAfterPrune)
	}
	joined := strings.Join(namesAfterPrune, ",")
	if !strings.Contains(joined, "manual-keep") || !strings.Contains(joined, "im-pre-patch-") || !strings.Contains(joined, "im-pre-playbook-") || strings.Contains(joined, "im-pre-config-") {
		t.Fatalf("unexpected snapshots after pruning oldest im-pre-config: %v", namesAfterPrune)
	}

	// Required mode + snapshot failure -> ABORT before running ansible-playbook or terraform apply.
	want(t, a.do("POST", "/api/settings/snapshots", admin, map[string]any{"auto_before_risky": "required", "max_auto": 2}), http.StatusOK)
	_ = os.Remove(marker)
	fp.mu.Lock()
	fp.failCreate = "storage does not support snapshots"
	fp.mu.Unlock()

	now = now.Add(time.Minute)
	failCfg := a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": h1.ID, "confirm_target": "web-1"})
	want(t, failCfg, http.StatusBadGateway)
	if !strings.Contains(failCfg.Body.String(), "does not support snapshot") && !strings.Contains(failCfg.Body.String(), "snapshot") {
		t.Errorf("expected clear snapshot error, got %s", failCfg.Body.String())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("ansible-playbook ran despite failed required pre-change snapshot!")
	}
	if !a.has("snapshot.auto", store.ResultFailed) {
		t.Error("expected snapshot.auto failed audit entry")
	}

	// Terraform in-place update plan: verify plan output + fail-safe abort preserves pendingPlan, then succeeds once Proxmox works.
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/resize", m1.ID), admin, map[string]any{"cores": 3, "memory_mb": 1024, "disk_gb": 10}), http.StatusNoContent)
	tfPlanRec := a.do("POST", "/api/terraform/plan", admin, nil)
	want(t, tfPlanRec, http.StatusOK)
	var tfPlan struct {
		Plan              struct{ ID string } `json:"plan"`
		HasInplaceUpdates bool                `json:"has_inplace_updates"`
	}
	if err := json.Unmarshal(tfPlanRec.Body.Bytes(), &tfPlan); err != nil || !tfPlan.HasInplaceUpdates {
		t.Fatalf("expected has_inplace_updates=true, got %+v (%s)", tfPlan, tfPlanRec.Body.String())
	}

	failTF := a.do("POST", "/api/terraform/apply", admin, map[string]any{"plan_id": tfPlan.Plan.ID})
	want(t, failTF, http.StatusBadGateway)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("terraform apply ran despite failed pre-change snapshot!")
	}
	if len(a.s.pendingUpdateMachines(m1.TargetID, tfPlan.Plan.ID)) != 1 {
		t.Fatal("pendingPlan should not have been consumed after failed snapshot")
	}

	fp.mu.Lock()
	fp.failCreate = ""
	fp.mu.Unlock()
	now = now.Add(time.Minute)
	want(t, a.do("POST", "/api/terraform/apply", admin, map[string]any{"plan_id": tfPlan.Plan.ID}), http.StatusOK)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("expected terraform apply to run after snapshot succeeded: %v", err)
	}
	var foundTF bool
	for _, n := range fp.names("lxc", 101) {
		if strings.HasPrefix(n, "im-pre-tf-") {
			foundTF = true
		}
	}
	if !foundTF {
		t.Errorf("expected im-pre-tf-* snapshot on Proxmox, got %v", fp.names("lxc", 101))
	}
}
