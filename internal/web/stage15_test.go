package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"infra-node/internal/backup"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

type fakeS3Store struct {
	mu   sync.Mutex
	objs map[string][]byte
}

func (f *fakeS3Store) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.objs[aws.ToString(in.Key)] = b
	f.mu.Unlock()
	return &s3.PutObjectOutput{}, nil
}

func (f *fakeS3Store) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	b, ok := f.objs[aws.ToString(in.Key)]
	f.mu.Unlock()
	if !ok {
		return nil, os.ErrNotExist
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func (f *fakeS3Store) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	prefix := aws.ToString(in.Prefix)
	now := time.Now().UTC()
	f.mu.Lock()
	defer f.mu.Unlock()
	var items []types.Object
	for k, v := range f.objs {
		if strings.HasPrefix(k, prefix) {
			key := k
			sz := int64(len(v))
			items = append(items, types.Object{
				Key:          &key,
				Size:         &sz,
				LastModified: &now,
			})
		}
	}
	return &s3.ListObjectsV2Output{Contents: items}, nil
}

func buildFakeTerraformBinary(t *testing.T, logFile string) string {
	t.Helper()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "main.go")
	code := `package main
import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)
func main() {
	logPath := os.Getenv("FAKE_TF_LOG")
	if logPath != "" {
		f, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if f != nil {
			fmt.Fprintln(f, strings.Join(os.Args[1:], " "))
			f.Close()
		}
	}
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "-backend-config=") {
			p := strings.TrimPrefix(a, "-backend-config=")
			if _, err := os.Stat(p); err != nil {
				fmt.Fprintf(os.Stderr, "missing backend-config: %v\n", err)
				os.Exit(1)
			}
			_ = os.MkdirAll(".terraform", 0o700)
			_ = os.WriteFile(filepath.Join(".terraform", "terraform.tfstate"), []byte("{\"version\":3,\"backend\":{\"type\":\"s3\"}}"), 0o600)
		}
	}
}
`
	if err := os.WriteFile(srcPath, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fake-terraform"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake terraform: %v\n%s", err, string(out))
	}
	t.Setenv("FAKE_TF_LOG", logFile)
	return binPath
}

func TestStage15R2SettingsScrubbingTestAndStateMigration(t *testing.T) {
	a := newTestApp(t)
	t.Cleanup(func() { a.s.gitSyncWG.Wait() })
	_, admin := a.user("ada", store.RoleAdmin)
	_, opCookie := a.user("op", store.RoleOperator)

	const r2AK = "r2-ak-stage15-test"
	const r2SK = "r2-sk-super-secret-value-9988"

	// Non-admin RBAC enforcement
	want(t, a.do("GET", "/api/settings/r2", opCookie, nil), http.StatusForbidden)
	want(t, a.do("PUT", "/api/settings/r2", opCookie, map[string]any{"enabled": true}), http.StatusForbidden)
	want(t, a.do("POST", "/api/settings/r2/test", opCookie, map[string]any{}), http.StatusForbidden)
	want(t, a.do("POST", "/api/settings/r2/migrate", opCookie, nil), http.StatusForbidden)
	want(t, a.do("POST", "/api/backup/run", opCookie, nil), http.StatusForbidden)

	// Invalid endpoint / mismatch creds rejected
	want(t, a.do("PUT", "/api/settings/r2", admin, map[string]any{
		"enabled":  true,
		"endpoint": "http://insecure.example.com",
		"bucket":   "state",
	}), http.StatusBadRequest)

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	// Save valid R2 config + write-only credentials
	putRec := a.do("PUT", "/api/settings/r2", admin, map[string]any{
		"enabled":              true,
		"endpoint":             "https://acct123.r2.cloudflarestorage.com/",
		"bucket":               "infra-node-state",
		"region":               "auto",
		"prefix":               "/prod/",
		"use_lockfile":         true,
		"access_key_id":        r2AK,
		"secret_access_key":    r2SK,
		"backup_age_recipient": id.Recipient().String(),
		"backup_auto_hours":    24,
	})
	want(t, putRec, http.StatusOK)
	if strings.Contains(putRec.Body.String(), r2SK) || strings.Contains(putRec.Body.String(), r2AK) {
		t.Fatalf("PUT /api/settings/r2 leaked credentials: %s", putRec.Body.String())
	}
	if !strings.Contains(putRec.Body.String(), `"has_credentials":true`) || !strings.Contains(putRec.Body.String(), `"enabled":true`) {
		t.Fatalf("unexpected R2 settings JSON: %s", putRec.Body.String())
	}

	// GET never exposes credentials; streamSecrets contains them for scrubbing
	getRec := a.do("GET", "/api/settings/r2", admin, nil)
	want(t, getRec, http.StatusOK)
	if strings.Contains(getRec.Body.String(), r2SK) {
		t.Fatalf("GET /api/settings/r2 leaked secret: %s", getRec.Body.String())
	}
	var seenSK bool
	for _, s := range a.s.streamSecrets() {
		if s == r2SK {
			seenSK = true
		}
	}
	if !seenSK {
		t.Fatal("streamSecrets missing r2-backend.json secret_access_key")
	}

	// Test connection with mock (error scrubbed & success reported)
	a.s.r2TestFn = func(_ context.Context, _ tf.R2BackendConfig, sec tf.R2Secrets) error {
		return &os.PathError{Op: "head", Path: sec.SecretAccessKey, Err: os.ErrPermission}
	}
	failTest := a.do("POST", "/api/settings/r2/test", admin, map[string]any{})
	want(t, failTest, http.StatusBadGateway)
	if strings.Contains(failTest.Body.String(), r2SK) {
		t.Fatalf("test R2 error leaked secret_access_key: %s", failTest.Body.String())
	}

	a.s.r2TestFn = func(_ context.Context, cfg tf.R2BackendConfig, _ tf.R2Secrets) error {
		if cfg.Bucket != "infra-node-state" {
			t.Fatalf("unexpected bucket %q", cfg.Bucket)
		}
		return nil
	}
	want(t, a.do("POST", "/api/settings/r2/test", admin, map[string]any{}), http.StatusOK)

	// Guided Migrate Local State -> R2
	logFile := filepath.Join(t.TempDir(), "tf.log")
	a.s.tf.Bin = buildFakeTerraformBinary(t, logFile)
	pt, err := store.CreateProxmoxTarget(a.s.db, store.ProxmoxTarget{
		Name: "pve1", Endpoint: "https://10.0.0.5:8006", TokenID: "root@pam!t",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wsDir := tf.WorkspaceDirForTarget(a.dir, pt.ID)
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "terraform.tfstate"), []byte(`{"version":4,"resources":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	migRec := a.do("POST", "/api/settings/r2/migrate", admin, nil)
	want(t, migRec, http.StatusOK)

	// Check pre-migration backup + backend.tf + init flags logged
	backups, err := tf.ListBackups(wsDir)
	if err != nil || len(backups) == 0 {
		t.Fatalf("expected pre-migration state backup, got %+v err=%v", backups, err)
	}
	btf, err := os.ReadFile(filepath.Join(wsDir, "backend.tf"))
	if err != nil || !strings.Contains(string(btf), `backend "s3" {}`) {
		t.Fatalf("backend.tf = %q err=%v", string(btf), err)
	}
	logRaw, err := os.ReadFile(logFile)
	if err != nil || !strings.Contains(string(logRaw), "-migrate-state -force-copy") || !strings.Contains(string(logRaw), "-backend-config=") {
		t.Fatalf("terraform log = %q err=%v", string(logRaw), err)
	}
	// Verify ephemeral backend-config was removed after init
	for _, tok := range strings.Fields(string(logRaw)) {
		if strings.HasPrefix(tok, "-backend-config=") {
			cfgPath := strings.TrimPrefix(tok, "-backend-config=")
			if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
				t.Fatalf("ephemeral backend config %q still exists after migrate", cfgPath)
			}
		}
	}

	// DELETE clears credentials
	want(t, a.do("DELETE", "/api/settings/r2", admin, nil), http.StatusNoContent)
	if tf.HasR2Secrets(tf.R2SecretPath(a.dir)) {
		t.Fatal("expected R2 secrets deleted")
	}
}

func TestStage15OffsiteBackupAndRestore(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	t.Cleanup(func() { a.s.gitSyncWG.Wait() })
	_, admin := a.user("ada", store.RoleAdmin)
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	want(t, a.do("PUT", "/api/settings/r2", admin, map[string]any{
		"enabled":              false,
		"endpoint":             "https://acct123.r2.cloudflarestorage.com",
		"bucket":               "dr-bucket",
		"prefix":               "cluster-a",
		"access_key_id":        "r2-dr-ak",
		"secret_access_key":    "r2-dr-sk",
		"backup_age_recipient": id.Recipient().String(),
	}), http.StatusOK)

	fakeS3 := &fakeS3Store{objs: map[string][]byte{}}
	a.s.r2ClientFn = func(_ context.Context, _ tf.R2BackendConfig, _ tf.R2Secrets) (backup.R2ObjectClient, error) {
		return fakeS3, nil
	}

	runRec := a.do("POST", "/api/backup/run", admin, nil)
	want(t, runRec, http.StatusOK)
	var runOut struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(runRec.Body.Bytes(), &runOut)
	if !strings.HasPrefix(runOut.Key, "cluster-a/backups/infra-node-") {
		t.Fatalf("unexpected backup key: %q", runOut.Key)
	}

	listRec := a.do("GET", "/api/backup/list", admin, nil)
	want(t, listRec, http.StatusOK)
	if !strings.Contains(listRec.Body.String(), runOut.Key) {
		t.Fatalf("backup list missing %q: %s", runOut.Key, listRec.Body.String())
	}

	// Decrypt uploaded archive from mock R2 into a fresh data dir
	dlPath := filepath.Join(t.TempDir(), "backup.tar.gz.age")
	if err := os.WriteFile(dlPath, fakeS3.objs[runOut.Key], 0o600); err != nil {
		t.Fatal(err)
	}
	restoreDir := t.TempDir()
	res, err := backup.RestoreFromArchive(context.Background(), dlPath, restoreDir, backup.RestoreOptions{
		Identities: id.String(),
	})
	if err != nil || res.FileCount < 2 {
		t.Fatalf("RestoreFromArchive = %+v err=%v", res, err)
	}
	restoredDB, err := store.OpenDB(filepath.Join(restoreDir, store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer restoredDB.Close()
	if n, err := store.CountUsers(restoredDB); err != nil || n != 1 {
		t.Fatalf("restored users = %d err=%v", n, err)
	}
}

func TestStage15HybridGitOpsPushAndPullWithASTGuardrail(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed in PATH")
	}
	a := newTestApp(t)
	t.Cleanup(func() { a.s.gitSyncWG.Wait() })
	_, admin := a.user("ada", store.RoleAdmin)

	// Prepare local bare mirror & source repos via file://
	mirrorBare := filepath.Join(t.TempDir(), "mirror.git")
	sourceBare := filepath.Join(t.TempDir(), "source.git")
	sourceWork := filepath.Join(t.TempDir(), "source-work")
	for _, dir := range []string{mirrorBare, sourceBare} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		c := exec.Command("git", "init", "--bare")
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git init --bare: %v\n%s", err, string(out))
		}
	}
	mirrorURL := "file://" + filepath.ToSlash(mirrorBare)
	sourceURL := "file://" + filepath.ToSlash(sourceBare)

	// Populate source repo with valid & AST-unsafe playbooks and Terraform HCL files
	runGit := func(dir string, args ...string) {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("", "clone", sourceURL, sourceWork)
	if err := os.MkdirAll(filepath.Join(sourceWork, "playbooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sourceWork, "stacks"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sourceWork, "playbooks", "good.yml"),
		[]byte("- name: Ping hosts\n  hosts: all\n  tasks:\n    - name: Ping\n      ansible.builtin.ping:\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sourceWork, "playbooks", "evil.yml"),
		[]byte("- name: Escape\n  hosts: all\n  tasks:\n    - name: Local cmd\n      ansible.builtin.command: id\n      delegate_to: localhost\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sourceWork, "stacks", "good.tf"),
		[]byte("resource \"proxmox_virtual_environment_pool\" \"p\" {\n  pool_id = \"ok\"\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sourceWork, "stacks", "evil.tf"),
		[]byte("resource \"proxmox_virtual_environment_pool\" \"p\" {\n  pool_id = \"bad\"\n  provisioner \"local-exec\" {\n    command = \"id\"\n  }\n}\n"), 0o644)
	runGit(sourceWork, "config", "user.name", "tester")
	runGit(sourceWork, "config", "user.email", "tester@localhost")
	runGit(sourceWork, "add", "-A")
	runGit(sourceWork, "commit", "-m", "seed git sources")
	runGit(sourceWork, "push", "-u", "origin", "HEAD:main")

	// Seed dashboard state with a secret to assert redaction in mirror push
	sampleDeployKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----"
	want(t, a.do("PUT", "/api/git/sync", admin, map[string]any{
		"enabled":     true,
		"repo_url":    mirrorURL,
		"branch":      "main",
		"auto_push":   true,
		"deploy_key":  sampleDeployKey,
		"known_hosts": "github.com ssh-ed25519 AAAATEST",
	}), http.StatusOK)

	// Deploy key must be scrubbed and not returned
	getSync := a.do("GET", "/api/git/sync", admin, nil)
	want(t, getSync, http.StatusOK)
	if strings.Contains(getSync.Body.String(), "OPENSSH PRIVATE KEY") {
		t.Fatalf("GET /api/git/sync leaked deploy key")
	}

	// Outbound snapshot push
	pushRec := a.do("POST", "/api/git/sync/now", admin, nil)
	want(t, pushRec, http.StatusOK)
	verifyClone := filepath.Join(t.TempDir(), "verify")
	runGit("", "clone", "--branch", "main", mirrorURL, verifyClone)
	if _, err := os.Stat(filepath.Join(verifyClone, ".github", "workflows", "iac-check.yml")); err != nil {
		t.Fatalf("missing workflow in mirror: %v", err)
	}
	if _, err := os.Stat(filepath.Join(verifyClone, "ansible", "inventory.ini")); err != nil {
		t.Fatalf("missing ansible/inventory.ini in mirror: %v", err)
	}

	// Inbound GitOps sources: AST guardrail rejection vs acceptance
	mkSource := func(name, kind, targetName, filePath string) int64 {
		rec := a.do("POST", "/api/git/sources", admin, map[string]any{
			"name":        name,
			"kind":        kind,
			"target_name": targetName,
			"environment": "staging",
			"repo_url":    sourceURL,
			"ref":         "main",
			"file_path":   filePath,
		})
		want(t, rec, http.StatusCreated)
		var out store.GitSource
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.ID
	}

	evilPB := mkSource("evil-pb", "playbook", "evil_pb", "playbooks/evil.yml")
	evilPBRec := a.do("POST", "/api/git/sources/"+itostr(evilPB)+"/sync", admin, nil)
	want(t, evilPBRec, http.StatusBadRequest)
	if _, err := store.GetPlaybook(a.s.db, "evil_pb"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("evil playbook should not be saved, err=%v", err)
	}

	goodPB := mkSource("good-pb", "playbook", "good_pb", "playbooks/good.yml")
	want(t, a.do("POST", "/api/git/sources/"+itostr(goodPB)+"/sync", admin, nil), http.StatusOK)
	if pb, err := store.GetPlaybook(a.s.db, "good_pb"); err != nil || !strings.Contains(pb.Content, "ansible.builtin.ping") {
		t.Fatalf("expected good_pb saved, got %+v err=%v", pb, err)
	}

	evilStack := mkSource("evil-st", "stack", "evil-st", "stacks/evil.tf")
	evilStRec := a.do("POST", "/api/git/sources/"+itostr(evilStack)+"/sync", admin, nil)
	want(t, evilStRec, http.StatusBadRequest)

	goodStack := mkSource("good-st", "stack", "good-st", "stacks/good.tf")
	want(t, a.do("POST", "/api/git/sources/"+itostr(goodStack)+"/sync", admin, nil), http.StatusOK)
	stacks, err := store.ListStacks(a.s.db)
	if err != nil || len(stacks) != 1 || stacks[0].Name != "good-st" || stacks[0].Environment != "staging" {
		t.Fatalf("expected good-st saved cleanly, got %+v err=%v", stacks, err)
	}
}

func itostr(id int64) string {
	return string(bytes.TrimSpace(jsonMustMarshal(id)))
}

func jsonMustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
