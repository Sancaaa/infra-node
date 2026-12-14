package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func TestStage7PreviewEditPasswordAndExport(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)
	_, viewer := a.user("vera", store.RoleViewer)

	const tokenID = "terraform@pve!infra"
	const secret = "stage7-token-secret-9988"
	fp := startFakeProxmox(t, tokenID, secret)

	// Configure a Proxmox target with defaults + naming prefix + tighten quota.
	rec := a.do("POST", "/api/proxmox/targets", admin, map[string]any{
		"name":         "lab",
		"endpoint":     fp.srv.URL,
		"token_id":     tokenID,
		"token_secret": secret,
		"insecure":     true,
		"is_default":   true,
	})
	want(t, rec, http.StatusCreated)
	var targetResp struct {
		Target store.ProxmoxTarget `json:"target"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &targetResp); err != nil {
		t.Fatal(err)
	}
	tid := targetResp.Target.ID

	want(t, a.do("POST", "/api/proxmox/targets/"+jsonInt(tid)+"/defaults", admin, map[string]any{
		"naming_prefix":   "lab-",
		"default_pool_id": "apps",
		"default_tags":    "managed, stage7",
		"default_storage": "local-lvm",
		"default_bridge":  "vmbr0",
		"default_dns":     "1.1.1.1",
	}), http.StatusOK)

	want(t, a.do("POST", "/api/settings/guardrails", admin, map[string]any{
		"max_cores":          8,
		"max_memory_mb":      16384,
		"max_disk_gb":        200,
		"public_port_policy": "warn",
	}), http.StatusOK)

	// 1. Live Terraform Preview returns guardrails: blocked on quota excess, warning on bind mount + password, and masks secrets.
	const initPW = "ephemeral-init-pass-123"
	want(t, a.do("POST", "/api/machines/preview", viewer, map[string]any{"name": "x"}), http.StatusForbidden)
	prevRec := a.do("POST", "/api/machines/preview", admin, map[string]any{
		"target_id":        tid,
		"kind":             "lxc",
		"name":             "custom-box",
		"node":             "pve",
		"cores":            16,
		"memory_mb":        1024,
		"disk_gb":          10,
		"template":         "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
		"ip_mode":          "static",
		"ip_cidr":          "10.0.50.10/24",
		"initial_password": initPW,
		"mount_points": []map[string]any{
			{"volume": "/srv/hostdata", "path": "/mnt/hostdata", "read_only": true},
		},
	})
	want(t, prevRec, http.StatusOK)
	prevBody := prevRec.Body.String()
	if strings.Contains(prevBody, initPW) {
		t.Fatalf("preview response leaked literal initial_password")
	}
	if !strings.Contains(prevBody, `"status":"blocked"`) || !strings.Contains(prevBody, `lxc_passwords`) || !strings.Contains(prevBody, `pool_id`) {
		t.Fatalf("unexpected preview response: %s", prevBody)
	}

	// 2. Create LXC machine with expanded capabilities + initial_password.
	createRec := a.do("POST", "/api/machines", admin, map[string]any{
		"target_id":        tid,
		"kind":             "lxc",
		"name":             "lab-app",
		"node":             "pve",
		"cores":            2,
		"memory_mb":        1024,
		"disk_gb":          12,
		"template":         "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
		"ip_mode":          "static",
		"ip_cidr":          "10.0.50.11/24",
		"gateway":          "10.0.50.1",
		"swap_mb":          1024,
		"features":         map[string]any{"nesting": true, "keyctl": true, "fuse": false},
		"mount_points":     []map[string]any{{"volume": "local-lvm", "size": "15G", "path": "/mnt/data"}},
		"initial_password": initPW,
	})
	want(t, createRec, http.StatusCreated)
	if strings.Contains(createRec.Body.String(), initPW) {
		t.Fatalf("create machine response leaked initial_password")
	}
	var createResp struct {
		Machine store.Machine `json:"machine"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	m := createResp.Machine
	if m.Extra.PoolID != "apps" || len(m.Extra.Tags) != 2 || !m.Extra.HasInitialPassword {
		t.Fatalf("expected target defaults + HasInitialPassword=true, got %+v", m.Extra)
	}

	pwFile := tf.PasswordSecretPathForTarget(a.s.remote.DataDir(), tid)
	pws, err := tf.LoadLXCPasswords(pwFile)
	if err != nil || pws["lab-app"] != initPW {
		t.Fatalf("LoadLXCPasswords: %v %v", pws, err)
	}
	rawPW, _ := os.ReadFile(filepath.Clean(pwFile))
	if !strings.Contains(string(rawPW), initPW) {
		t.Fatalf("expected password in 0600 secret file")
	}

	// 3. Edit unapplied LXC machine without resending initial_password -> preserves pending password & updates fields.
	editRec := a.do("POST", "/api/machines/"+jsonInt(m.ID)+"/edit", admin, map[string]any{
		"cores":     4,
		"memory_mb": 2048,
		"disk_gb":   16,
		"storage":   "local-lvm",
		"bridge":    "vmbr0",
		"template":  "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
		"ip_mode":   "static",
		"ip_cidr":   "10.0.50.11/24",
		"gateway":   "10.0.50.1",
		"pool_id":   "web",
		"tags":      []string{"edited"},
		"swap_mb":   256,
	})
	want(t, editRec, http.StatusOK)
	updated, err := store.GetMachine(a.s.db, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Cores != 4 || updated.Extra.PoolID != "web" || !updated.Extra.HasInitialPassword {
		t.Fatalf("unexpected edited machine: %+v", updated)
	}

	// Simulate first Apply: MarkMachineApplied + Clear LXC password clears HasInitialPassword & config_pending.
	if err := store.MarkMachineApplied(a.s.db, m.ID, 105, "10.0.50.11", updated.SizeSpec(), time.Now()); err != nil {
		t.Fatal(err)
	}
	_ = tf.SaveLXCPassword(pwFile, updated.Name, "")

	// Editing an applied machine blocks name changes & initial_password, and flags config_pending when pool/tags change.
	want(t, a.do("POST", "/api/machines/"+jsonInt(m.ID)+"/edit", admin, map[string]any{
		"name":      "renamed-box",
		"cores":     4,
		"memory_mb": 2048,
		"disk_gb":   16,
		"storage":   "local-lvm",
		"bridge":    "vmbr0",
		"template":  "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
		"ip_mode":   "dhcp",
	}), http.StatusBadRequest)

	want(t, a.do("POST", "/api/machines/"+jsonInt(m.ID)+"/edit", admin, map[string]any{
		"cores":     4,
		"memory_mb": 2048,
		"disk_gb":   16,
		"storage":   "local-lvm",
		"bridge":    "vmbr0",
		"template":  "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
		"ip_mode":   "static",
		"ip_cidr":   "10.0.50.11/24",
		"gateway":   "10.0.50.1",
		"pool_id":   "web",
		"tags":      []string{"changed-tag"},
		"swap_mb":   256,
	}), http.StatusOK)

	afterAppliedEdit, _ := store.GetMachine(a.s.db, m.ID)
	if !afterAppliedEdit.Extra.ConfigPending || !afterAppliedEdit.HasPendingChange() {
		t.Fatalf("expected ConfigPending=true after editing applied machine: %+v", afterAppliedEdit.Extra)
	}

	// 4. Create unapplied VM with cloud-init packages + user_data + extra_disks + export .zip containing snippets/.
	vmRec := a.do("POST", "/api/machines", admin, map[string]any{
		"target_id":           tid,
		"kind":                "vm",
		"name":                "lab-db",
		"node":                "pve",
		"cores":               2,
		"memory_mb":           4096,
		"disk_gb":             32,
		"storage":             "local-lvm",
		"bridge":              "vmbr0",
		"vm_source":           "cloud_image",
		"cloud_image":         "local:import/ubuntu-24.04.qcow2",
		"ssh_user":            "ubuntu",
		"ip_mode":             "dhcp",
		"agent_enabled":       true,
		"agent_trim":          true,
		"serial_console":      true,
		"cloud_init_packages": []string{"qemu-guest-agent", "postgresql"},
		"user_data":           "runcmd:\n  - systemctl enable --now qemu-guest-agent",
		"extra_disks":         []map[string]any{{"storage": "local-lvm", "interface": "scsi1", "size_gb": 50}},
	})
	want(t, vmRec, http.StatusCreated)
	var vmResp struct {
		Machine store.Machine `json:"machine"`
	}
	_ = json.Unmarshal(vmRec.Body.Bytes(), &vmResp)

	expRec := a.do("GET", "/api/machines/"+jsonInt(vmResp.Machine.ID)+"/export", admin, nil)
	want(t, expRec, http.StatusOK)
	zr, err := zip.NewReader(bytes.NewReader(expRec.Body.Bytes()), int64(expRec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var snippetBody, tfvarsBody string
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if f.Name == "snippets/lab-db-user-data.yaml" {
			snippetBody = string(b)
		}
		if f.Name == "terraform.tfvars.example" {
			tfvarsBody = string(b)
		}
		if strings.Contains(string(b), initPW) {
			t.Fatalf("export leaked initial password in %s", f.Name)
		}
	}
	if !strings.Contains(snippetBody, "#cloud-config") || !strings.Contains(snippetBody, "  - postgresql") {
		t.Fatalf("expected cloud-config snippet in .zip export, got:\n%s", snippetBody)
	}
	if !strings.Contains(tfvarsBody, `serial_console    = true`) || !strings.Contains(tfvarsBody, `agent_trim        = true`) {
		t.Fatalf("expected Stage 7 VM fields in terraform.tfvars.example, got:\n%s", tfvarsBody)
	}

	// Discarding an unapplied LXC machine removes its initial password file too.
	ct2Rec := a.do("POST", "/api/machines", admin, map[string]any{
		"target_id":        tid,
		"kind":             "lxc",
		"name":             "lab-temp",
		"node":             "pve",
		"cores":            1,
		"memory_mb":        512,
		"disk_gb":          8,
		"template":         "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
		"ip_mode":          "dhcp",
		"initial_password": "temp-password-xyz",
	})
	want(t, ct2Rec, http.StatusCreated)
	var ct2Resp struct {
		Machine store.Machine `json:"machine"`
	}
	_ = json.Unmarshal(ct2Rec.Body.Bytes(), &ct2Resp)
	if !tf.HasLXCPasswordsFile(pwFile) {
		t.Fatalf("expected password file for unapplied lab-temp")
	}
	want(t, a.do("POST", "/api/machines/"+jsonInt(ct2Resp.Machine.ID)+"/remove", admin, nil), http.StatusOK)
	if tf.HasLXCPasswordsFile(pwFile) {
		t.Fatalf("expected password file removed after discarding unapplied machine")
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
