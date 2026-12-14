package web

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func buildMultiTargetFakeTerraform(t *testing.T) string {
	t.Helper()
	srcDir := t.TempDir()
	binPath := filepath.Join(srcDir, "fake-tf-multi")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	stubSrc := `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type tfVars struct {
	Endpoint string ` + "`json:\"proxmox_endpoint\"`" + `
	Machines map[string]struct {
		Node   string ` + "`json:\"node\"`" + `
		IPCIDR string ` + "`json:\"ip_cidr\"`" + `
	} ` + "`json:\"machines\"`" + `
}

func main() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("Terraform v1.9.8")
	case "init":
		_ = os.MkdirAll(".terraform", 0o700)
	case "plan":
		var outPath string
		var refresh bool
		for _, a := range os.Args[2:] {
			if strings.HasPrefix(a, "-out=") {
				outPath = strings.TrimPrefix(a, "-out=")
			}
			if a == "-refresh-only" {
				refresh = true
			}
		}
		if refresh {
			if raw, err := os.ReadFile(".stub.drift.json"); err == nil && len(raw) > 0 {
				_ = os.WriteFile(outPath, raw, 0o600)
				return
			}
			_ = os.WriteFile(outPath, []byte(` + "`{\"resource_changes\":[],\"resource_drift\":[]}`" + `), 0o600)
			return
		}
		rawVars, _ := os.ReadFile("machines.auto.tfvars.json")
		var tv tfVars
		_ = json.Unmarshal(rawVars, &tv)
		var changes []map[string]any
		for name := range tv.Machines {
			addr := fmt.Sprintf("proxmox_virtual_environment_container.machine[%q]", name)
			changes = append(changes, map[string]any{
				"address": addr,
				"change":  map[string]any{"actions": []string{"create"}},
			})
		}
		if changes == nil {
			changes = []map[string]any{}
		}
		b, _ := json.Marshal(map[string]any{"resource_changes": changes, "resource_drift": []any{}})
		_ = os.WriteFile(outPath, b, 0o600)
	case "show":
		var target string
		for _, a := range os.Args[2:] {
			if !strings.HasPrefix(a, "-") {
				target = a
			}
		}
		if target != "" {
			b, _ := os.ReadFile(target)
			os.Stdout.Write(b)
			return
		}
		b, err := os.ReadFile("terraform.tfstate")
		if err != nil || len(b) == 0 {
			fmt.Println("{}")
			return
		}
		os.Stdout.Write(b)
	case "apply":
		rawVars, _ := os.ReadFile("machines.auto.tfvars.json")
		var tv tfVars
		_ = json.Unmarshal(rawVars, &tv)
		names := make([]string, 0, len(tv.Machines))
		for k := range tv.Machines {
			names = append(names, k)
		}
		sort.Strings(names)
		outMap := map[string]any{}
		for i, name := range names {
			m := tv.Machines[name]
			ip := strings.Split(m.IPCIDR, "/")[0]
			outMap[name] = map[string]any{
				"vm_id":     101 + i,
				"node_name": m.Node,
				"ipv4":      ip,
			}
		}
		state := map[string]any{
			"values": map[string]any{
				"outputs": map[string]any{
					"machines": map[string]any{"value": outMap},
					"vms":      map[string]any{"value": map[string]any{}},
				},
			},
		}
		sb, _ := json.Marshal(state)
		_ = os.WriteFile("terraform.tfstate", sb, 0o600)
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
	return binPath
}

func startCustomFakeProxmox(t *testing.T, tokenID, secret, version, node, pool, storage, bridge, tmpl string, nextVMID int) *httptest.Server {
	t.Helper()
	wantAuth := "PVEAPIToken=" + tokenID + "=" + secret
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/version":
			_, _ = fmt.Fprintf(w, `{"data":{"version":%q}}`, version)
		case "/api2/json/pools":
			_, _ = fmt.Fprintf(w, `{"data":[{"poolid":%q,"comment":"Pool on %s"}]}`, pool, node)
		case "/api2/json/cluster/nextid":
			_, _ = fmt.Fprintf(w, `{"data":%d}`, nextVMID)
		case "/api2/json/nodes":
			_, _ = fmt.Fprintf(w, `{"data":[{"node":%q,"status":"online"}]}`, node)
		case fmt.Sprintf("/api2/json/nodes/%s/storage", node):
			_, _ = fmt.Fprintf(w, `{"data":[{"storage":%q,"type":"lvmthin","content":"rootdir,images,vztmpl","active":1,"enabled":1}]}`, storage)
		case fmt.Sprintf("/api2/json/nodes/%s/storage/%s/content", node, storage):
			if r.URL.Query().Get("content") == "vztmpl" {
				_, _ = fmt.Fprintf(w, `{"data":[{"volid":%q}]}`, tmpl)
				return
			}
			_, _ = w.Write([]byte(`{"data":[]}`))
		case fmt.Sprintf("/api2/json/nodes/%s/network", node):
			_, _ = fmt.Fprintf(w, `{"data":[{"iface":%q,"type":"bridge","cidr":"10.0.0.1/24","bridge_vlan_aware":1}]}`, bridge)
		case fmt.Sprintf("/api2/json/nodes/%s/lxc", node):
			_, _ = w.Write([]byte(`{"data":[]}`))
		case fmt.Sprintf("/api2/json/nodes/%s/qemu", node):
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMultiProxmoxTargetsIsolationDefaultsAndDiscovery(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	a.s.provision = provisionTiming{
		sshWait:  50 * time.Millisecond,
		sshPoll:  10 * time.Millisecond,
		dhcpWait: 50 * time.Millisecond,
		dhcpPoll: 10 * time.Millisecond,
		planTTL:  15 * time.Minute,
	}
	a.s.tf.Bin = buildMultiTargetFakeTerraform(t)
	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	const tok1, sec1 = "tf@pve!home", "homelab-secret-do-not-leak-111"
	const tok2, sec2 = "tf@pve!kampus", "kampus-secret-do-not-leak-222"
	pve1 := startCustomFakeProxmox(t, tok1, sec1, "8.2.4", "pve", "home-pool", "fast-zfs", "vmbr0", "fast-zfs:vztmpl/debian-12.tar.zst", 110)
	pve2 := startCustomFakeProxmox(t, tok2, sec2, "8.3.1", "pve", "kampus-pool", "campus-lvm", "vmbr10", "campus-lvm:vztmpl/ubuntu-24.04.tar.zst", 220)

	// RBAC: viewer and operator cannot read or mutate targets.
	for _, c := range []*http.Cookie{viewer, operator} {
		want(t, a.do("GET", "/api/proxmox/targets", c, nil), http.StatusForbidden)
		want(t, a.do("POST", "/api/proxmox/targets", c, map[string]any{"name": "x"}), http.StatusForbidden)
	}

	// Create two independent Proxmox targets simultaneously.
	r1 := a.do("POST", "/api/proxmox/targets", admin, map[string]any{
		"name": "homelab-pve", "endpoint": pve1.URL, "token_id": tok1, "token_secret": sec1, "insecure": true,
	})
	want(t, r1, http.StatusCreated)
	var t1Resp struct {
		Target proxmoxTargetView `json:"target"`
	}
	_ = json.Unmarshal(r1.Body.Bytes(), &t1Resp)
	if !t1Resp.Target.IsDefault || !t1Resp.Target.Configured {
		t.Fatalf("target 1: %+v", t1Resp.Target)
	}

	r2 := a.do("POST", "/api/proxmox/targets", admin, map[string]any{
		"name": "lab-kampus", "endpoint": pve2.URL, "token_id": tok2, "token_secret": sec2, "insecure": true,
	})
	want(t, r2, http.StatusCreated)
	var t2Resp struct {
		Target proxmoxTargetView `json:"target"`
	}
	_ = json.Unmarshal(r2.Body.Bytes(), &t2Resp)
	if t2Resp.Target.IsDefault || !t2Resp.Target.Configured {
		t.Fatalf("target 2: %+v", t2Resp.Target)
	}
	id1, id2 := t1Resp.Target.ID, t2Resp.Target.ID

	// Test discovery on each target independently.
	disc1 := a.do("POST", fmt.Sprintf("/api/proxmox/targets/%d/test", id1), admin, map[string]any{})
	want(t, disc1, http.StatusOK)
	if !strings.Contains(disc1.Body.String(), `"home-pool"`) || !strings.Contains(disc1.Body.String(), `"next_vmid":110`) {
		t.Fatalf("target 1 discovery: %s", disc1.Body.String())
	}
	disc2 := a.do("POST", fmt.Sprintf("/api/proxmox/targets/%d/test", id2), admin, map[string]any{})
	want(t, disc2, http.StatusOK)
	if !strings.Contains(disc2.Body.String(), `"kampus-pool"`) || !strings.Contains(disc2.Body.String(), `"next_vmid":220`) {
		t.Fatalf("target 2 discovery: %s", disc2.Body.String())
	}

	// Changing target 2's endpoint without re-entering secret is refused (no secret exfiltration).
	want(t, a.do("POST", fmt.Sprintf("/api/proxmox/targets/%d", id2), admin, map[string]any{
		"name": "lab-kampus", "endpoint": pve1.URL, "token_id": tok2, "insecure": true,
	}), http.StatusBadRequest)

	// Save Global Defaults on target 2 and verify machine creation falls back to them when storage/bridge omitted.
	defRec := a.do("POST", fmt.Sprintf("/api/proxmox/targets/%d/defaults", id2), admin, map[string]any{
		"default_pool_id":    "kampus-pool",
		"default_storage":    "campus-lvm",
		"default_vm_storage": "campus-lvm",
		"default_bridge":     "vmbr10",
		"default_dns":        "1.1.1.1, 8.8.8.8",
		"default_ssh_user":   "debian",
		"naming_prefix":      "kampus-",
		"default_tags":       "lab, dev",
	})
	want(t, defRec, http.StatusOK)
	if !strings.Contains(defRec.Body.String(), `"default_bridge":"vmbr10"`) || !strings.Contains(defRec.Body.String(), `"naming_prefix":"kampus-"`) {
		t.Fatalf("defaults save: %s", defRec.Body.String())
	}

	// Create one machine on target 1 and one on target 2 (omitting storage & bridge on target 2 to test default fallback).
	want(t, a.do("POST", "/api/machines", admin, map[string]any{
		"target_id": id1, "name": "hl-web-1", "node": "pve", "cores": 1, "memory_mb": 512, "disk_gb": 8,
		"storage": "fast-zfs", "bridge": "vmbr0", "template": "fast-zfs:vztmpl/debian-12.tar.zst",
		"ip_mode": "static", "ip_cidr": "192.168.10.11/24",
	}), http.StatusCreated)
	m2Rec := a.do("POST", "/api/machines", admin, map[string]any{
		"target_id": id2, "name": "kampus-app-1", "node": "pve", "cores": 1, "memory_mb": 512, "disk_gb": 8,
		"template": "campus-lvm:vztmpl/ubuntu-24.04.tar.zst",
		"ip_mode":  "static", "ip_cidr": "10.20.0.11/24",
	})
	want(t, m2Rec, http.StatusCreated)
	if !strings.Contains(m2Rec.Body.String(), `"storage":"campus-lvm"`) || !strings.Contains(m2Rec.Body.String(), `"bridge":"vmbr10"`) {
		t.Fatalf("expected target 2 Global Defaults fallback on createMachine: %s", m2Rec.Body.String())
	}

	// Per-target locking: holding target 1's tfMu MUST NOT block target 2's plan!
	rt1 := a.s.targetState(id1)
	rt1.tfMu.Lock()
	want(t, a.do("POST", "/api/terraform/plan", admin, map[string]any{"target_id": id1}), http.StatusConflict)
	plan2Rec := a.do("POST", "/api/terraform/plan", admin, map[string]any{"target_id": id2})
	rt1.tfMu.Unlock()
	want(t, plan2Rec, http.StatusOK)
	var plan2 struct {
		TargetID int64 `json:"target_id"`
		Plan     struct {
			ID string `json:"id"`
		} `json:"plan"`
		Changes []struct {
			Machine string `json:"machine"`
		} `json:"changes"`
	}
	_ = json.Unmarshal(plan2Rec.Body.Bytes(), &plan2)
	if plan2.TargetID != id2 || len(plan2.Changes) != 1 || plan2.Changes[0].Machine != "kampus-app-1" {
		t.Fatalf("target 2 plan leaked or missed machines: %+v (%s)", plan2, plan2Rec.Body.String())
	}

	// Plan & Apply target 1 too, verifying completely separate workspaces.
	plan1Rec := a.do("POST", "/api/terraform/plan", admin, map[string]any{"target_id": id1})
	want(t, plan1Rec, http.StatusOK)
	var plan1 struct {
		Plan struct{ ID string } `json:"plan"`
	}
	_ = json.Unmarshal(plan1Rec.Body.Bytes(), &plan1)
	want(t, a.do("POST", "/api/terraform/apply", admin, map[string]any{"target_id": id1, "plan_id": plan1.Plan.ID}), http.StatusOK)
	want(t, a.do("POST", "/api/terraform/apply", admin, map[string]any{"target_id": id2, "plan_id": plan2.Plan.ID}), http.StatusOK)

	// Verify isolated tfvars.json in each target workspace and isolated state files.
	vars1, err := os.ReadFile(filepath.Join(tf.WorkspaceDirForTarget(a.dir, id1), "machines.auto.tfvars.json"))
	if err != nil || !strings.Contains(string(vars1), `"hl-web-1"`) || strings.Contains(string(vars1), `"kampus-app-1"`) {
		t.Fatalf("target 1 tfvars mismatch (%v):\n%s", err, string(vars1))
	}
	vars2, err := os.ReadFile(filepath.Join(tf.WorkspaceDirForTarget(a.dir, id2), "machines.auto.tfvars.json"))
	if err != nil || !strings.Contains(string(vars2), `"kampus-app-1"`) || strings.Contains(string(vars2), `"hl-web-1"`) {
		t.Fatalf("target 2 tfvars mismatch (%v):\n%s", err, string(vars2))
	}

	// Independent drift check per target.
	driftBody := `{"resource_changes":[],"resource_drift":[{"address":"proxmox_virtual_environment_container.machine[\"kampus-app-1\"]","change":{"actions":["update"],"before":{"memory":[{"dedicated":512}]},"after":{"memory":[{"dedicated":1024}]}}}]}`
	if err := os.WriteFile(filepath.Join(tf.WorkspaceDirForTarget(a.dir, id2), ".stub.drift.json"), []byte(driftBody), 0o600); err != nil {
		t.Fatal(err)
	}
	driftRec := a.do("POST", "/api/terraform/drift", operator, map[string]any{})
	want(t, driftRec, http.StatusOK)
	if !strings.Contains(driftRec.Body.String(), "kampus-app-1") || !strings.Contains(driftRec.Body.String(), `"target_name":"lab-kampus"`) {
		t.Fatalf("combined drift missing target 2 detail: %s", driftRec.Body.String())
	}

	// Topology keeps both `pve` nodes distinct by target.
	topoRec := a.do("GET", "/api/topology", viewer, nil)
	want(t, topoRec, http.StatusOK)
	var topo struct {
		Nodes []struct {
			TargetID   int64  `json:"target_id"`
			TargetName string `json:"target_name"`
			Node       string `json:"node"`
		} `json:"nodes"`
	}
	_ = json.Unmarshal(topoRec.Body.Bytes(), &topo)
	if len(topo.Nodes) != 2 {
		t.Fatalf("topology collapsed nodes across targets: %+v", topo.Nodes)
	}

	// /api/code lists both targets and never leaks secrets.
	codeRec := a.do("GET", "/api/code", admin, nil)
	want(t, codeRec, http.StatusOK)
	if !strings.Contains(codeRec.Body.String(), `"target_name":"homelab-pve"`) || !strings.Contains(codeRec.Body.String(), `"target_name":"lab-kampus"`) {
		t.Fatalf("/api/code missing per-target sections: %s", codeRec.Body.String())
	}

	// Per-target export isolates each target's machines.
	exp2 := a.do("GET", fmt.Sprintf("/api/terraform/export?target_id=%d", id2), admin, nil)
	want(t, exp2, http.StatusOK)
	exp2Files := unzipBytes(t, exp2.Body.Bytes())
	if !strings.Contains(exp2Files["terraform.tfvars.example"], `"kampus-app-1"`) || strings.Contains(exp2Files["terraform.tfvars.example"], `"hl-web-1"`) {
		t.Fatalf("target 2 export leaked target 1 machine:\n%s", exp2Files["terraform.tfvars.example"])
	}

	// Target with machines cannot be deleted (409), while an empty target can be deleted cleanly.
	want(t, a.do("POST", fmt.Sprintf("/api/proxmox/targets/%d/delete", id2), admin, nil), http.StatusConflict)
	r3 := a.do("POST", "/api/proxmox/targets", admin, map[string]any{
		"name": "temp-pve", "endpoint": pve1.URL, "token_id": tok1, "token_secret": "temp-sec-333", "insecure": true,
	})
	want(t, r3, http.StatusCreated)
	var t3Resp struct {
		Target proxmoxTargetView `json:"target"`
	}
	_ = json.Unmarshal(r3.Body.Bytes(), &t3Resp)
	want(t, a.do("POST", fmt.Sprintf("/api/proxmox/targets/%d/delete", t3Resp.Target.ID), admin, nil), http.StatusNoContent)
	if _, err := os.Stat(tf.SecretPathForTarget(a.dir, t3Resp.Target.ID)); !os.IsNotExist(err) {
		t.Errorf("deleted target secret file still exists")
	}

	// Security invariant: neither token secret appears outside its own proxmox-<id>.tfvars.json.
	secPath1 := tf.SecretPathForTarget(a.dir, id1)
	secPath2 := tf.SecretPathForTarget(a.dir, id2)
	_ = filepath.WalkDir(a.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			//nolint:nilerr // skip unreadable files during test walk
			return nil
		}
		if path != secPath1 && strings.Contains(string(data), sec1) {
			t.Errorf("target 1 secret leaked into %s", path)
		}
		if path != secPath2 && strings.Contains(string(data), sec2) {
			t.Errorf("target 2 secret leaked into %s", path)
		}
		return nil
	})
}
