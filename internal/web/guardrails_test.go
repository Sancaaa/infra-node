package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"infra-node/internal/ansible"
	"infra-node/internal/store"
)

func TestGuardrailsPolicyEnforcementAckAndTopology(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	// RBAC: guardrails settings are admin-only; topology is viewable by all roles.
	want(t, a.do("GET", "/api/settings/guardrails", viewer, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/settings/guardrails", operator, nil), http.StatusForbidden)
	want(t, a.do("POST", "/api/settings/guardrails", operator, map[string]any{
		"max_cores": 4, "max_memory_mb": 4096, "max_disk_gb": 50, "public_port_policy": "warn",
	}), http.StatusForbidden)
	want(t, a.do("GET", "/api/topology", viewer, nil), http.StatusOK)

	// Defaults returned cleanly.
	defRec := a.do("GET", "/api/settings/guardrails", admin, nil)
	want(t, defRec, http.StatusOK)
	var pol GuardrailPolicy
	if err := json.Unmarshal(defRec.Body.Bytes(), &pol); err != nil || pol.MaxCores != 16 || pol.PublicPortPolicy != "warn" {
		t.Fatalf("default guardrails: %+v (%v)", pol, err)
	}

	// Update policy knobs: tight quota + block public sensitive ports.
	want(t, a.do("POST", "/api/settings/guardrails", admin, map[string]any{
		"max_cores": 2, "max_memory_mb": 2048, "max_disk_gb": 20, "public_port_policy": "block",
	}), http.StatusOK)
	if !a.has("guardrails.settings", store.ResultOK) {
		t.Error("guardrails.settings not audited")
	}

	// Machine creation above quota is blocked.
	badCreate := a.do("POST", "/api/machines", admin, map[string]any{
		"kind": "lxc", "name": "big-ct", "node": "pve", "cores": 4, "memory_mb": 1024, "disk_gb": 8,
		"storage": "local-lvm", "bridge": "vmbr0", "template": "local:vztmpl/debian-12.tar.zst", "ip_mode": "dhcp",
	})
	want(t, badCreate, http.StatusBadRequest)
	if !strings.Contains(badCreate.Body.String(), "Blocked by guardrail policy") {
		t.Fatalf("expected quota block message, got %s", badCreate.Body.String())
	}

	// Machine within quota succeeds, resize above quota is blocked.
	gRec := a.do("POST", "/api/groups", admin, map[string]string{"name": "web"})
	want(t, gRec, http.StatusCreated)
	gid := mustID(t, a.idOf(gRec.Body))
	want(t, a.setGroupProfile(admin, itoa(gid), role("base", nil), role("nginx", nil)), http.StatusNoContent)

	want(t, a.do("POST", "/api/machines", admin, map[string]any{
		"kind": "vm", "name": "web-vm", "node": "pve", "cores": 2, "memory_mb": 2048, "disk_gb": 16,
		"storage": "local-lvm", "bridge": "vmbr0", "vm_source": "clone", "template_vm_id": 9000,
		"ssh_user": "ubuntu", "ip_mode": "static", "ip_cidr": "192.168.5.70/24", "group_ids": []int64{gid},
	}), http.StatusCreated)
	var mList struct {
		Machines []struct{ ID int64 } `json:"machines"`
	}
	_ = json.Unmarshal(a.do("GET", "/api/machines", admin, nil).Body.Bytes(), &mList)
	vmID := mList.Machines[0].ID
	want(t, a.do("POST", fmt.Sprintf("/api/machines/%d/resize", vmID), admin, map[string]any{
		"cores": 2, "memory_mb": 4096, "disk_gb": 16,
	}), http.StatusBadRequest)

	// Topology maps Proxmox Node -> Machine -> Group -> Roles.
	topoRec := a.do("GET", "/api/topology", viewer, nil)
	want(t, topoRec, http.StatusOK)
	if !strings.Contains(topoRec.Body.String(), `"node":"pve"`) ||
		!strings.Contains(topoRec.Body.String(), `"name":"web-vm"`) ||
		!strings.Contains(topoRec.Body.String(), `"name":"web"`) ||
		!strings.Contains(topoRec.Body.String(), `"nginx"`) {
		t.Fatalf("topology response: %s", topoRec.Body.String())
	}

	// Playbook render & save block public_sensitive_port when public_port_policy == "block".
	portSpec := ansible.BuilderSpec{
		Hosts:  "all",
		Become: true,
		Tasks: []ansible.BuilderTask{
			{Type: "ufw_rule", Params: map[string]any{"port": "5432", "proto": "tcp", "rule": "allow", "from_ip": "any"}},
		},
	}
	renderRec := a.do("POST", "/api/playbooks/render", admin, map[string]any{"builder": portSpec})
	want(t, renderRec, http.StatusOK)
	if !strings.Contains(renderRec.Body.String(), `"status":"blocked"`) {
		t.Fatalf("expected blocked guardrail on render: %s", renderRec.Body.String())
	}
	want(t, a.do("POST", "/api/playbooks", admin, map[string]any{"name": "open-db", "builder": portSpec}), http.StatusBadRequest)

	// Under "warn", running a playbook with controlled_shell requires acknowledged_warnings.
	want(t, a.do("POST", "/api/settings/guardrails", admin, map[string]any{
		"max_cores": 2, "max_memory_mb": 2048, "max_disk_gb": 20, "public_port_policy": "warn",
	}), http.StatusOK)
	shellSpec := ansible.BuilderSpec{
		Hosts: "all", Become: true,
		Tasks: []ansible.BuilderTask{{Type: "controlled_shell", Params: map[string]any{"cmd": "echo hi", "changed_when": "false"}}},
	}
	shellRes, err := ansible.RenderBuilder(shellSpec)
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, _ := ansible.MarshalBuilderSpec(shellRes.Spec)
	if err := store.SavePlaybookWithBuilder(a.db, "run-sh", shellRes.YAML, rawJSON, time.Now()); err != nil {
		t.Fatal(err)
	}
	h1, err := store.CreateHost(a.db, store.Host{Name: "h1", Address: "192.168.5.70", Port: 22, User: "ubuntu", Status: "online"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pbPlan := a.do("POST", "/api/playbooks/run-sh/run", admin, map[string]any{"mode": "plan", "host_id": h1.ID})
	want(t, pbPlan, http.StatusOK)
	if !strings.Contains(pbPlan.Body.String(), `"status":"warning"`) {
		t.Fatalf("expected warning guardrail on playbook plan: %s", pbPlan.Body.String())
	}
	// Missing acknowledged_warnings is refused before running Ansible.
	pbNoAck := a.do("POST", "/api/playbooks/run-sh/run", admin, map[string]any{"mode": "apply", "host_id": h1.ID})
	want(t, pbNoAck, http.StatusBadRequest)

	// Cross-platform fake terraform binary to verify Terraform warning acknowledgement + blocked quota plan.
	srcDir := t.TempDir()
	binPath := filepath.Join(srcDir, "fake-tf-gr")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	stubSrc := `package main
import (
	"fmt"
	"os"
	"strings"
)
func main() {
	if len(os.Args) < 2 { return }
	switch os.Args[1] {
	case "version":
		fmt.Println("Terraform v1.9.8")
	case "init":
		_ = os.MkdirAll(".terraform", 0o700)
	case "plan":
		for _, a := range os.Args[2:] {
			if strings.HasPrefix(a, "-out=") {
				p := strings.TrimPrefix(a, "-out=")
				_ = os.WriteFile(p, []byte(` + "`{\"resource_changes\":[{\"address\":\"proxmox_virtual_environment_vm.vm[\\\"web-vm\\\"]\",\"action_reason\":\"replace_by_request\",\"change\":{\"actions\":[\"delete\",\"create\"]}}],\"resource_drift\":[]}`" + `), 0o600)
			}
		}
	case "show":
		for _, a := range os.Args[2:] {
			if !strings.HasPrefix(a, "-") {
				b, _ := os.ReadFile(a)
				os.Stdout.Write(b)
				return
			}
		}
		fmt.Println("{}")
	case "apply":
		fmt.Println("Apply complete!")
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module stub\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", binPath, ".")
	build.Dir = srcDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake terraform: %v\n%s", err, out)
	}
	a.s.tf.Bin = binPath

	fp := startFakeProxmox(t, "terraform@pve!infra", "guardrail-secret")
	want(t, a.do("POST", "/api/proxmox", admin, map[string]any{
		"endpoint": fp.srv.URL, "token_id": "terraform@pve!infra", "token_secret": "guardrail-secret", "insecure": true,
	}), http.StatusOK)

	// Plan with replace returns warning guardrail; apply without acknowledgement is refused (400) and keeps plan valid.
	tfPlanRec := a.do("POST", "/api/terraform/plan", admin, map[string]string{"replace": "web-vm"})
	want(t, tfPlanRec, http.StatusOK)
	var tfPlanOut struct {
		Plan       struct{ ID string } `json:"plan"`
		Guardrails GuardrailCheck      `json:"guardrails"`
		Applicable bool                `json:"applicable"`
	}
	if err := json.Unmarshal(tfPlanRec.Body.Bytes(), &tfPlanOut); err != nil || tfPlanOut.Guardrails.Status != guardrailStatusWarning || !tfPlanOut.Applicable {
		t.Fatalf("tf plan guardrails: %+v (%v) %s", tfPlanOut, err, tfPlanRec.Body.String())
	}
	want(t, a.do("POST", "/api/terraform/apply", admin, map[string]any{"plan_id": tfPlanOut.Plan.ID}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/terraform/apply", admin, map[string]any{
		"plan_id":               tfPlanOut.Plan.ID,
		"acknowledged_warnings": tfPlanOut.Guardrails.Items,
		"confirm_target":        "default",
	}), http.StatusOK)
	if !strings.Contains(a.eventsText(), "[acknowledged:") {
		t.Errorf("audit log missing acknowledged warning detail:\n%s", a.eventsText())
	}

	// Lower quota below existing web-vm (2 cores) -> Terraform Plan marks guardrails "blocked" and applicable=false.
	want(t, a.do("POST", "/api/settings/guardrails", admin, map[string]any{
		"max_cores": 1, "max_memory_mb": 2048, "max_disk_gb": 20, "public_port_policy": "warn",
	}), http.StatusOK)
	blockedPlan := a.do("POST", "/api/terraform/plan", admin, map[string]string{"replace": "web-vm"})
	want(t, blockedPlan, http.StatusOK)
	if !strings.Contains(blockedPlan.Body.String(), `"status":"blocked"`) || !strings.Contains(blockedPlan.Body.String(), `"applicable":false`) {
		t.Fatalf("expected blocked plan after quota lowered: %s", blockedPlan.Body.String())
	}
}
