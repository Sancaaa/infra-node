package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func installStackTerraformStub(t *testing.T, a *testApp) {
	t.Helper()
	srcDir := t.TempDir()
	binPath := filepath.Join(srcDir, "fake-tf-stack")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	stubSrc := `package main
import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)
func main() {
	if len(os.Args) < 2 { os.Exit(1) }
	cmd := os.Args[1]
	switch cmd {
	case "version":
		fmt.Println("Terraform v1.9.8")
	case "init":
		if os.Getenv("TF_PLUGIN_CACHE_DIR") == "" {
			fmt.Fprintln(os.Stderr, "missing TF_PLUGIN_CACHE_DIR")
			os.Exit(1)
		}
		_ = os.MkdirAll(".terraform", 0o700)
		fmt.Println("Initialized!")
	case "validate":
		raw, _ := os.ReadFile("main.tf")
		if strings.Contains(string(raw), "BAD_HCL") {
			fmt.Println(` + "`" + `{"valid":false,"error_count":1,"diagnostics":[{"severity":"error","summary":"Invalid HCL","detail":"Unexpected BAD_HCL token"}]}` + "`" + `)
			os.Exit(1)
		}
		fmt.Println(` + "`" + `{"valid":true,"error_count":0,"warning_count":0,"diagnostics":[]}` + "`" + `)
	case "plan":
		var outPath string
		destroy := false
		refresh := false
		for _, a := range os.Args[2:] {
			if strings.HasPrefix(a, "-out=") { outPath = strings.TrimPrefix(a, "-out=") }
			if a == "-destroy" { destroy = true }
			if a == "-refresh-only" { refresh = true }
		}
		if refresh {
			_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[],"resource_drift":[]}` + "`" + `), 0o600)
			return
		}
		if destroy {
			_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[{"address":"proxmox_virtual_environment_pool.lab","change":{"actions":["delete"],"before":{"pool_id":"lab"},"after":null}}],"resource_drift":[]}` + "`" + `), 0o600)
			_ = os.WriteFile(outPath+".destroy", []byte("1"), 0o600)
			return
		}
		_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[{"address":"proxmox_virtual_environment_pool.lab","change":{"actions":["create"],"before":null,"after":{"pool_id":"lab"}}}],"resource_drift":[]}` + "`" + `), 0o600)
	case "show":
		target := ""
		for _, a := range os.Args[2:] {
			if !strings.HasPrefix(a, "-") { target = a }
		}
		if target != "" {
			b, _ := os.ReadFile(target)
			os.Stdout.Write(b)
			return
		}
		stRaw, err := os.ReadFile("terraform.tfstate")
		if err != nil {
			fmt.Println(` + "`" + `{"values":{"root_module":{"resources":[]},"outputs":{}}}` + "`" + `)
			return
		}
		var doc struct { Resources []any ` + "`json:\"resources\"`" + ` }
		_ = json.Unmarshal(stRaw, &doc)
		if len(doc.Resources) == 0 {
			fmt.Println(` + "`" + `{"values":{"root_module":{"resources":[]},"outputs":{}}}` + "`" + `)
			return
		}
		fmt.Println(` + "`" + `{"values":{"root_module":{"resources":[{"address":"proxmox_virtual_environment_pool.lab","mode":"managed"}]},"outputs":{"enroll_hosts":{"value":[{"name":"stack-host","address":"127.0.0.1","ssh_user":"root"}]}}}}` + "`" + `)
	case "apply":
		planPath := os.Args[len(os.Args)-1]
		if _, err := os.Stat(planPath + ".destroy"); err == nil {
			_ = os.WriteFile("terraform.tfstate", []byte(` + "`" + `{"version":4,"resources":[]}` + "`" + `), 0o600)
			_ = os.Remove(planPath + ".destroy")
		} else {
			_ = os.WriteFile("terraform.tfstate", []byte(` + "`" + `{"version":4,"resources":[{"mode":"managed","type":"proxmox_virtual_environment_pool","name":"lab","instances":[{}]}]}` + "`" + `), 0o600)
		}
		fmt.Println("Apply complete!")
	}
}`
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, srcFile)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build stack terraform stub: %v\n%s", err, out)
	}
	a.s.tf.Bin = binPath
}

func TestStage9CustomStacksLifecycleGuardrailsAndIsolation(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	installStackTerraformStub(t, a)
	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	const tokenID = "terraform@pve!infra"
	const secret = "stage9-never-leak-token-secret"
	fp := startFakeProxmox(t, tokenID, secret)

	tRec := a.do("POST", "/api/proxmox/targets", admin, map[string]any{
		"name": "lab", "endpoint": fp.srv.URL, "token_id": tokenID, "token_secret": secret, "insecure": true, "is_default": true,
	})
	want(t, tRec, http.StatusCreated)
	var tResp struct {
		Target store.ProxmoxTarget `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tResp)
	tid := tResp.Target.ID

	// 1. RBAC & Static HCL Guardrails.
	want(t, a.do("POST", "/api/stacks", operator, map[string]any{"name": "s1"}), http.StatusForbidden)
	want(t, a.do("GET", "/api/stacks/1", viewer, nil), http.StatusForbidden)

	want(t, a.do("POST", "/api/stacks", admin, map[string]any{
		"name": "evil", "target_id": tid,
		"hcl_content": `resource "null_resource" "p" { provisioner "local-exec" { command = "id" } }`,
	}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/stacks", admin, map[string]any{
		"name": "evil2", "target_id": tid,
		"hcl_content": `provider "proxmox" { endpoint = "x" }`,
	}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/stacks", admin, map[string]any{
		"name": "evil3", "target_id": tid,
		"hcl_content": `resource "proxmox_virtual_environment_pool" "x" { pool_id = "BAD_HCL" }`,
	}), http.StatusBadRequest)

	// Confirm nothing invalid was saved.
	list0 := a.do("GET", "/api/stacks", viewer, nil)
	want(t, list0, http.StatusOK)
	if !strings.Contains(list0.Body.String(), `"stacks":[]`) {
		t.Fatalf("expected zero stacks after failed validate, got: %s", list0.Body.String())
	}

	// 2. Save valid Custom Stack cleanly + verify isolated workspace + locked provider.
	createRec := a.do("POST", "/api/stacks", admin, map[string]any{
		"name":        "lab-pool",
		"title":       "Lab Pool Stack",
		"target_id":   tid,
		"hcl_content": `resource "proxmox_virtual_environment_pool" "lab" { pool_id = "lab" }`,
	})
	want(t, createRec, http.StatusCreated)
	var sResp struct {
		Stack store.TFStack `json:"stack"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &sResp)
	sid := sResp.Stack.ID

	stackDir := tf.StackWorkspaceDir(a.s.remote.DataDir(), sid)
	if stackDir == tf.WorkspaceDirForTarget(a.s.remote.DataDir(), tid) {
		t.Fatalf("stack directory must be isolated from target workspace")
	}
	if _, err := os.Stat(filepath.Join(stackDir, "provider.tf")); err != nil {
		t.Fatalf("expected locked provider.tf in %s: %v", stackDir, err)
	}

	// Verify /api/code exposes terraform_stacks without leaking token secrets.
	codeRec := a.do("GET", "/api/code", admin, nil)
	want(t, codeRec, http.StatusOK)
	if !strings.Contains(codeRec.Body.String(), `"terraform_stacks"`) || strings.Contains(codeRec.Body.String(), secret) {
		t.Fatalf("unexpected /api/code stacks output: %s", codeRec.Body.String())
	}

	// 3. Plan -> Apply -> Guarded Delete -> Destroy -> Clean Delete.
	planRec := a.do("POST", "/api/stacks/"+jsonInt(sid)+"/plan", admin, map[string]any{"mode": "plan"})
	want(t, planRec, http.StatusOK)
	var pResp struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
		Applicable bool `json:"applicable"`
	}
	_ = json.Unmarshal(planRec.Body.Bytes(), &pResp)
	if !pResp.Applicable || pResp.Plan.ID == "" {
		t.Fatalf("expected applicable stack plan: %s", planRec.Body.String())
	}

	applyRec := a.do("POST", "/api/stacks/"+jsonInt(sid)+"/apply", admin, map[string]any{"plan_id": pResp.Plan.ID, "confirm_target": "lab-pool"})
	want(t, applyRec, http.StatusOK)
	if strings.Contains(applyRec.Body.String(), secret) || !strings.Contains(applyRec.Body.String(), `"applied":true`) {
		t.Fatalf("unexpected stack apply SSE output: %s", applyRec.Body.String())
	}

	// Deleting stack while active resources exist in state returns 409 Conflict.
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/delete", admin, map[string]any{}), http.StatusConflict)

	// Export .zip bundle never leaks secrets.
	expRec := a.do("GET", "/api/stacks/"+jsonInt(sid)+"/export", admin, nil)
	want(t, expRec, http.StatusOK)
	zr, err := zip.NewReader(bytes.NewReader(expRec.Body.Bytes()), int64(expRec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(b), secret) {
			t.Fatalf("stack export leaked token secret in %s", f.Name)
		}
	}

	// Drift check succeeds cleanly.
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/plan", admin, map[string]any{"mode": "drift"}), http.StatusOK)

	// Destroy plan -> apply clears state (and triggers backup of prior state).
	dPlanRec := a.do("POST", "/api/stacks/"+jsonInt(sid)+"/plan", admin, map[string]any{"mode": "destroy"})
	want(t, dPlanRec, http.StatusOK)
	var dResp struct {
		Plan struct {
			ID string `json:"id"`
		} `json:"plan"`
		Guardrails GuardrailCheck `json:"guardrails"`
	}
	_ = json.Unmarshal(dPlanRec.Body.Bytes(), &dResp)
	// Applying destroy without acknowledging warning fails 400.
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/apply", admin, map[string]any{"plan_id": dResp.Plan.ID}), http.StatusBadRequest)
	// Applying destroy with acknowledgement succeeds cleanly.
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/apply", admin, map[string]any{
		"plan_id":               dResp.Plan.ID,
		"acknowledged_warnings": dResp.Guardrails.Items,
		"confirm_target":        "lab-pool",
	}), http.StatusOK)

	// Backups exist (created before destroy apply).
	bRec := a.do("GET", "/api/stacks/"+jsonInt(sid)+"/backups", admin, nil)
	want(t, bRec, http.StatusOK)
	if !strings.Contains(bRec.Body.String(), `.tfstate`) {
		t.Fatalf("expected stack backup after second apply, got: %s", bRec.Body.String())
	}

	// After destroy, deleting the stack succeeds cleanly with 204.
	want(t, a.do("POST", "/api/stacks/"+jsonInt(sid)+"/delete", admin, map[string]any{}), http.StatusNoContent)
}
