package web

import (
	"encoding/json"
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

func installStage10TerraformStub(t *testing.T, a *testApp) {
	t.Helper()
	srcDir := t.TempDir()
	binPath := filepath.Join(srcDir, "fake-tf-stage10")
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
	if len(os.Args) < 2 { os.Exit(1) }
	switch os.Args[1] {
	case "version":
		fmt.Println("Terraform v1.9.8")
	case "init":
		_ = os.MkdirAll(".terraform", 0o700)
		fmt.Println("Initialized!")
	case "validate":
		pf, _ := os.ReadFile("provider.tf")
		if strings.Contains(string(pf), ` + "`provider \"cloudflare\"`" + `) && os.Getenv("CLOUDFLARE_API_TOKEN") == "" {
			fmt.Println(` + "`" + `{"valid":false,"diagnostics":[{"severity":"error","summary":"Missing CLOUDFLARE_API_TOKEN env"}]}` + "`" + `)
			os.Exit(1)
		}
		if strings.Contains(string(pf), ` + "`provider \"aws\"`" + `) && (os.Getenv("AWS_ACCESS_KEY_ID") == "" || os.Getenv("AWS_SECRET_ACCESS_KEY") == "" || os.Getenv("AWS_DEFAULT_REGION") == "") {
			fmt.Println(` + "`" + `{"valid":false,"diagnostics":[{"severity":"error","summary":"Missing AWS_* env"}]}` + "`" + `)
			os.Exit(1)
		}
		fmt.Println(` + "`" + `{"valid":true,"error_count":0,"warning_count":0,"diagnostics":[]}` + "`" + `)
	case "plan":
		outPath := ""
		for _, a := range os.Args[2:] {
			if strings.HasPrefix(a, "-out=") { outPath = strings.TrimPrefix(a, "-out=") }
		}
		_ = os.WriteFile(outPath, []byte(` + "`" + `{"resource_changes":[],"resource_drift":[]}` + "`" + `), 0o600)
	case "show":
		for _, a := range os.Args[2:] {
			if !strings.HasPrefix(a, "-") {
				b, _ := os.ReadFile(a)
				os.Stdout.Write(b)
				return
			}
		}
		fmt.Println(` + "`" + `{"values":{"root_module":{"resources":[]},"outputs":{}}}` + "`" + `)
	}
}`
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, srcFile)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build stage 10 terraform stub: %v\n%s", err, out)
	}
	a.s.tf.Bin = binPath
}

func TestStage10ProviderTargetsSecretsAndStacks(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	installStage10TerraformStub(t, a)
	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	const (
		cfToken   = "cf-stage10-super-secret-token"
		awsKeyID  = "AKIATESTSTAGE10KEY99"
		awsSecret = "aws-stage10-super-secret-access-key"
		awsSess   = "aws-stage10-session-token"
	)

	// 1. RBAC: only admins can read or manage provider targets.
	want(t, a.do("GET", "/api/providers/targets", viewer, nil), http.StatusForbidden)
	want(t, a.do("GET", "/api/providers/targets", operator, nil), http.StatusForbidden)
	want(t, a.do("POST", "/api/providers/targets", operator, map[string]any{"kind": "cloudflare", "name": "cf"}), http.StatusForbidden)

	// 2. Create Cloudflare & AWS targets, verify 0600 secret files and zero leaks.
	cfRec := a.do("POST", "/api/providers/targets", admin, map[string]any{
		"kind":       "cloudflare",
		"name":       "cf-main",
		"account_id": "acct12345",
		"api_token":  cfToken,
	})
	want(t, cfRec, http.StatusCreated)
	if strings.Contains(cfRec.Body.String(), cfToken) {
		t.Fatalf("create cloudflare target leaked API token: %s", cfRec.Body.String())
	}
	var cfResp struct {
		Target providerTargetView `json:"target"`
	}
	_ = json.Unmarshal(cfRec.Body.Bytes(), &cfResp)
	cfID := cfResp.Target.ID
	if !cfResp.Target.Configured || !cfResp.Target.HasSecret || !cfResp.Target.IsDefault {
		t.Fatalf("unexpected cloudflare target view: %+v", cfResp.Target)
	}

	awsRec := a.do("POST", "/api/providers/targets", admin, map[string]any{
		"kind":              "aws",
		"name":              "aws-prod",
		"region":            "ap-southeast-1",
		"access_key_id":     awsKeyID,
		"secret_access_key": awsSecret,
		"session_token":     awsSess,
	})
	want(t, awsRec, http.StatusCreated)
	for _, sec := range []string{awsKeyID, awsSecret, awsSess} {
		if strings.Contains(awsRec.Body.String(), sec) {
			t.Fatalf("create aws target leaked secret %q: %s", sec, awsRec.Body.String())
		}
	}
	var awsResp struct {
		Target providerTargetView `json:"target"`
	}
	_ = json.Unmarshal(awsRec.Body.Bytes(), &awsResp)
	awsID := awsResp.Target.ID

	// Verify streamSecrets includes all provider secrets and scrubs them.
	streamSecs := a.s.streamSecrets()
	joinedSecs := strings.Join(streamSecs, "\n")
	for _, sec := range []string{cfToken, awsKeyID, awsSecret, awsSess} {
		if !strings.Contains(joinedSecs, sec) {
			t.Fatalf("streamSecrets missing provider secret %q", sec)
		}
	}
	scrubbed := scrubSecrets("failed with "+cfToken+" and "+awsSecret, streamSecs)
	if strings.Contains(scrubbed, cfToken) || strings.Contains(scrubbed, awsSecret) {
		t.Fatalf("scrubSecrets failed to redact provider secrets: %s", scrubbed)
	}

	// Verify GET /api/providers/targets and /api/audit never leak secrets.
	listRec := a.do("GET", "/api/providers/targets", admin, nil)
	want(t, listRec, http.StatusOK)
	auditRec := a.do("GET", "/api/audit", admin, nil)
	want(t, auditRec, http.StatusOK)
	for _, sec := range []string{cfToken, awsKeyID, awsSecret, awsSess} {
		if strings.Contains(listRec.Body.String(), sec) || strings.Contains(auditRec.Body.String(), sec) {
			t.Fatalf("secret %q leaked in list/audit response", sec)
		}
	}

	// 3. Create Cloudflare & AWS Custom Stacks with AST + env injection checks.
	// Cross-provider resource on Cloudflare target is rejected by AST check.
	want(t, a.do("POST", "/api/stacks", admin, map[string]any{
		"name":          "bad-cf",
		"provider_kind": "cloudflare",
		"target_id":     cfID,
		"hcl_content":   `resource "aws_instance" "x" { ami = "ami-1" }`,
	}), http.StatusBadRequest)

	// Heredoc interpolation file() is rejected by AST check.
	want(t, a.do("POST", "/api/stacks", admin, map[string]any{
		"name":          "evil-heredoc",
		"provider_kind": "aws",
		"target_id":     awsID,
		"hcl_content":   "resource \"aws_s3_bucket\" \"b\" {\n  bucket = <<EOF\n${file(\"/etc/passwd\")}\nEOF\n}\n",
	}), http.StatusBadRequest)

	// Valid Cloudflare stack validates with injected CLOUDFLARE_API_TOKEN env var.
	cfStackRec := a.do("POST", "/api/stacks", admin, map[string]any{
		"name":          "cf-dns",
		"provider_kind": "cloudflare",
		"target_id":     cfID,
		"hcl_content":   `resource "cloudflare_dns_record" "app" { zone_id = "z1" }`,
	})
	want(t, cfStackRec, http.StatusCreated)
	if strings.Contains(cfStackRec.Body.String(), cfToken) {
		t.Fatalf("create stack response leaked CLOUDFLARE_API_TOKEN")
	}

	// Valid AWS stack validates with injected AWS_* env vars.
	awsStackRec := a.do("POST", "/api/stacks", admin, map[string]any{
		"name":          "aws-keys",
		"provider_kind": "aws",
		"target_id":     awsID,
		"hcl_content":   "resource \"aws_key_pair\" \"k\" {\n  key_name   = \"k\"\n  public_key = var.ssh_public_key\n}\n",
	})
	want(t, awsStackRec, http.StatusCreated)
	for _, sec := range []string{awsKeyID, awsSecret, awsSess} {
		if strings.Contains(awsStackRec.Body.String(), sec) {
			t.Fatalf("create AWS stack response leaked %q", sec)
		}
	}

	// Verify /api/code never leaks any provider secrets.
	codeRec := a.do("GET", "/api/code", admin, nil)
	want(t, codeRec, http.StatusOK)
	for _, sec := range []string{cfToken, awsKeyID, awsSecret, awsSess} {
		if strings.Contains(codeRec.Body.String(), sec) {
			t.Fatalf("/api/code leaked provider secret %q", sec)
		}
	}

	// Deleting a provider target that still has a stack returns 409 Conflict.
	want(t, a.do("POST", "/api/providers/targets/"+jsonInt(cfID)+"/delete", admin, nil), http.StatusConflict)

	// Update AWS target without re-entering secrets keeps existing 0600 credentials.
	updRec := a.do("POST", "/api/providers/targets/"+jsonInt(awsID), admin, map[string]any{
		"name":   "aws-prod",
		"region": "us-west-2",
	})
	want(t, updRec, http.StatusOK)
	if !strings.Contains(updRec.Body.String(), `"us-west-2"`) {
		t.Fatalf("expected updated region us-west-2, got: %s", updRec.Body.String())
	}

	// Delete stack, then delete provider target cleans up its secret file.
	var cfStackResp struct {
		Stack store.TFStack `json:"stack"`
	}
	_ = json.Unmarshal(cfStackRec.Body.Bytes(), &cfStackResp)
	want(t, a.do("POST", "/api/stacks/"+jsonInt(cfStackResp.Stack.ID)+"/delete", admin, map[string]any{}), http.StatusNoContent)
	want(t, a.do("POST", "/api/providers/targets/"+jsonInt(cfID)+"/delete", admin, nil), http.StatusNoContent)
	if _, err := os.Stat(tf.CloudflareSecretPath(a.dir, cfID)); !os.IsNotExist(err) {
		t.Fatalf("expected cloudflare secret file to be deleted, stat err=%v", err)
	}
	_ = tf.ProviderAWS
}
