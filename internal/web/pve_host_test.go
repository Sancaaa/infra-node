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

	"infra-node/internal/store"
)

func TestProxmoxHostDetectionGuardrailsAndTopology(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	now := time.Now().UTC()
	_, admin := a.user("ada", store.RoleAdmin)

	// Cross-platform Go stub for ansible / ansible-playbook returning clean ok/changed recap lines.
	srcDir := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	ansBin := filepath.Join(srcDir, "fake-ansible"+ext)
	stubSrc := `package main
import (
	"fmt"
	"os"
	"strings"
)
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("ansible [core 2.16.0]")
		return
	}
	fmt.Println("")
	fmt.Println("PLAY [all] *********************************************************************")
	fmt.Println("")
	fmt.Println("PLAY RECAP *********************************************************************")
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "--limit=") || strings.Contains(a, "pve-node") {
			_ = a
		}
	}
	fmt.Println("pve-node                   : ok=4    changed=0    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0")
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module stub\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", ansBin, ".")
	build.Dir = srcDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake ansible: %v\n%s", err, out)
	}
	a.s.ansible.Bin = ansBin
	a.s.ansible.PlaybookBin = ansBin

	// 1. Non-PVE guest host (has facts without pve_version) cannot receive pve_* roles.
	guest, err := store.CreateHost(a.db, store.Host{
		Name: "web-guest", Address: "192.168.5.50", Port: 22, User: "ubuntu", Status: "online", SudoOK: true,
		FactsJSON: `{"hostname":"web-guest","os":"Debian GNU/Linux 12"}`,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	want(t, a.setHostProfileRole(admin, itoa(guest.ID), role("pve_templates", nil)), http.StatusBadRequest)

	// Empty group can save pve_* initially, but group containing non-PVE member refuses it.
	gRec := a.do("POST", "/api/groups", admin, map[string]string{"name": "pve_nodes"})
	want(t, gRec, http.StatusCreated)
	gid := mustID(t, a.idOf(gRec.Body))
	want(t, a.do("POST", fmt.Sprintf("/api/groups/%d/hosts", gid), admin, map[string]any{"add": []int64{guest.ID}}), http.StatusNoContent)
	want(t, a.setGroupProfile(admin, itoa(gid), role("pve_backup", nil)), http.StatusBadRequest)
	// Remove guest, assign pve_repo to empty group, then add guest -> /api/configure plan blocks it cleanly.
	want(t, a.do("POST", fmt.Sprintf("/api/groups/%d/hosts", gid), admin, map[string]any{"remove": []int64{guest.ID}}), http.StatusNoContent)
	want(t, a.setGroupProfile(admin, itoa(gid), role("pve_repo", nil)), http.StatusNoContent)
	want(t, a.do("POST", fmt.Sprintf("/api/groups/%d/hosts", gid), admin, map[string]any{"add": []int64{guest.ID}}), http.StatusNoContent)
	blkPlan := a.do("POST", "/api/configure", admin, map[string]any{"mode": "plan", "group_id": gid})
	want(t, blkPlan, http.StatusOK)
	if !strings.Contains(blkPlan.Body.String(), `"status":"blocked"`) {
		t.Fatalf("expected blocked guardrail when group with pve_repo targets non-PVE guest: %s", blkPlan.Body.String())
	}
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "group_id": gid}), http.StatusBadRequest)

	// 2. Proxmox VE host (facts contain pve_version).
	pveHost, err := store.CreateHost(a.db, store.Host{
		Name: "pve-node", Address: "192.168.5.131", Port: 22, User: "root", Status: "online", SudoOK: true,
		FactsJSON: `{"hostname":"pve","os":"Debian GNU/Linux 12 (bookworm)","pve_version":"8.2.4"}`,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Hard guardrail: pve_network refuses vmbr0.
	want(t, a.setHostProfileRole(admin, itoa(pveHost.ID), role("pve_network", map[string]any{"pve_network_bridge": "vmbr0"})), http.StatusBadRequest)

	// Assigning valid pve_* roles + ssh_hardening + firewall succeeds on profile save.
	want(t, a.setHostProfileRole(admin, itoa(pveHost.ID),
		role("pve_templates", map[string]any{"pve_templates_lxc": []string{"debian-12-standard_12.7-1_amd64.tar.zst"}}),
		role("pve_network", map[string]any{"pve_network_bridge": "vmbr1", "pve_network_cidr": "10.10.0.1/24"}),
		role("pve_backup", map[string]any{"pve_backup_job_id": "im-daily-backup", "pve_backup_vmids": "all"}),
		role("ssh_hardening", map[string]any{"ssh_disable_root": true}),
		role("firewall", nil),
	), http.StatusNoContent)

	// Plan on pve-node:
	// - ssh_hardening is left out (notes) because dashboard connects as root
	// - firewall triggers a hypervisor conflict warning guardrail
	planRec := a.do("POST", "/api/configure", admin, map[string]any{"mode": "plan", "host_id": pveHost.ID})
	want(t, planRec, http.StatusOK)
	planBody := planRec.Body.String()
	if !strings.Contains(planBody, "turning off root login would lock it out") {
		t.Errorf("expected ssh_hardening root protection note, got: %s", planBody)
	}
	if !strings.Contains(planBody, `"status":"warning"`) || !strings.Contains(planBody, "pve-firewall") {
		t.Errorf("expected firewall/pve-firewall warning guardrail, got: %s", planBody)
	}

	// Apply without acknowledging the firewall-on-PVE warning is refused (400).
	want(t, a.do("POST", "/api/configure", admin, map[string]any{"mode": "apply", "host_id": pveHost.ID}), http.StatusBadRequest)

	// Apply + Check again with acknowledged_warnings succeeds cleanly (idempotent 0 changes).
	want(t, a.do("POST", "/api/configure", admin, map[string]any{
		"mode":                  "apply",
		"host_id":               pveHost.ID,
		"confirm_target":        "pve-node",
		"acknowledged_warnings": []string{"Host pve-node is a Proxmox VE node: firewall warning acknowledged."},
	}), http.StatusOK)
	want(t, a.do("POST", "/api/configure", admin, map[string]any{
		"mode":           "check_again",
		"host_id":        pveHost.ID,
		"confirm_target": "pve-node",
	}), http.StatusOK)

	// 3. Topology links Proxmox VE host + pve_* roles to its node alongside guest machines.
	_, err = store.CreateMachine(a.db, store.Machine{
		Name: "app-ct", Kind: "lxc", Node: "pve", Cores: 2, MemoryMB: 1024, DiskGB: 8,
		Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/d.tar.zst", IPMode: "dhcp",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	topoRec := a.do("GET", "/api/topology", admin, nil)
	want(t, topoRec, http.StatusOK)
	var topoOut struct {
		Nodes []struct {
			Node       string   `json:"node"`
			HostID     int64    `json:"host_id"`
			HostName   string   `json:"host_name"`
			PVEVersion string   `json:"pve_version"`
			HostRoles  []string `json:"host_roles"`
			Machines   []struct {
				Name string `json:"name"`
			} `json:"machines"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(topoRec.Body.Bytes(), &topoOut); err != nil {
		t.Fatal(err)
	}
	if len(topoOut.Nodes) != 1 || topoOut.Nodes[0].Node != "pve" || topoOut.Nodes[0].PVEVersion != "8.2.4" || topoOut.Nodes[0].HostName != "pve-node" || len(topoOut.Nodes[0].Machines) != 1 {
		t.Fatalf("unexpected topology link for Proxmox VE host: %+v", topoOut)
	}
	rolesCSV := strings.Join(topoOut.Nodes[0].HostRoles, ",")
	if !strings.Contains(rolesCSV, "pve_templates") || !strings.Contains(rolesCSV, "pve_backup") {
		t.Errorf("expected pve_* host roles on topology node, got: %v", topoOut.Nodes[0].HostRoles)
	}

	// 4. Refresh discovery works with empty body using saved token settings.
	fp := startFakeProxmox(t, "terraform@pve!infra", "refresh-secret")
	want(t, a.do("POST", "/api/proxmox", admin, map[string]any{
		"endpoint": fp.srv.URL, "token_id": "terraform@pve!infra", "token_secret": "refresh-secret", "insecure": true,
	}), http.StatusOK)
	refRec := a.do("POST", "/api/proxmox/test", admin, map[string]any{})
	want(t, refRec, http.StatusOK)
	if !strings.Contains(refRec.Body.String(), `"version":"8.2.4"`) {
		t.Errorf("unexpected refresh discovery body: %s", refRec.Body.String())
	}
}
