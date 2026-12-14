package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"infra-node/internal/store"
)

func (a *testApp) doBearer(method, path, token string, body any) *httptest.ResponseRecorder {
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, r)
	req.Host = "127.0.0.1"
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	Secure(a.mux).ServeHTTP(rec, req)
	return rec
}

func TestStage18BastionHostInventoryAndCopySSHContext(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)

	_ = addTestHostDB(t, a, "private-node", 2202, "staging", "https://runbooks.example.com/private-node", "bastion.example.com", "jumpop", 2222)

	// Generated Ansible inventory renders ProxyJump args for bastion host.
	codeRec := a.do("GET", "/api/code", admin, nil)
	want(t, codeRec, http.StatusOK)
	var codeOut struct {
		Files []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		} `json:"files"`
	}
	if err := json.Unmarshal(codeRec.Body.Bytes(), &codeOut); err != nil {
		t.Fatal(err)
	}
	inv := ""
	for _, f := range codeOut.Files {
		if f.Path == "inventory.ini" {
			inv = f.Content
			break
		}
	}
	wantLine := "private-node ansible_host=127.0.0.1 ansible_port=2202 ansible_user=root ansible_ssh_common_args='-o ProxyJump=jumpop@bastion.example.com:2222'"
	if !strings.Contains(inv, wantLine) {
		t.Fatalf("inventory.ini missing ProxyJump line %q:\n%s", wantLine, inv)
	}
}

func TestStage18ScopedAPITokensAndEndpoints(t *testing.T) {
	a := newTestApp(t)
	_ = installStage17PlaybookStub(t, a)
	_, admin := a.user("ada", store.RoleAdmin)

	// Create host + custom playbook for read:inventory & trigger:playbook verification.
	h := addTestHostDB(t, a, "ci-web-1", 2501, "staging", "ci target", "", "", 22)
	_ = os.MkdirAll(filepath.Join(a.s.ansible.Dir, "custom"), 0o755)
	_ = os.WriteFile(filepath.Join(a.s.ansible.Dir, "custom", "deploy_ci.yml"), []byte("- hosts: all\n  tasks:\n    - ansible.builtin.debug:\n        msg: hi\n"), 0o644)
	if err := store.SavePlaybook(a.db, "deploy_ci", "- hosts: all\n  tasks:\n    - ansible.builtin.debug:\n        msg: hi\n", a.s.now()); err != nil {
		t.Fatal(err)
	}

	createTok := func(name string, scopes []string) (int64, string) {
		rec := a.do("POST", "/api/tokens", admin, map[string]any{
			"name":     name,
			"scopes":   scopes,
			"ttl_days": 30,
		})
		want(t, rec, http.StatusCreated)
		var out struct {
			Token    string         `json:"token"`
			APIToken store.APIToken `json:"api_token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(out.Token, "inf_") {
			t.Fatalf("unexpected token: %+v", out)
		}
		return out.APIToken.ID, out.Token
	}

	_, invToken := createTok("ci-inventory", []string{store.ScopeReadInventory})
	gitID, gitToken := createTok("ci-git-sync", []string{store.ScopeTriggerGitSync})
	_, pbToken := createTok("ci-playbook", []string{store.ScopeTriggerPlaybook})

	// List tokens never leaks raw secrets or hashes.
	listRec := a.do("GET", "/api/tokens", admin, nil)
	want(t, listRec, http.StatusOK)
	if strings.Contains(listRec.Body.String(), invToken) || strings.Contains(listRec.Body.String(), "token_hash") {
		t.Fatalf("GET /api/tokens leaked secret material: %s", listRec.Body.String())
	}

	// 1. read:inventory token succeeds on GET /api/inventory & GET /api/hosts, denied on mutations & admin endpoints.
	invRec := a.doBearer("GET", "/api/inventory", invToken, nil)
	want(t, invRec, http.StatusOK)
	if !strings.Contains(invRec.Body.String(), "ci-web-1") {
		t.Fatalf("GET /api/inventory missing ci-web-1: %s", invRec.Body.String())
	}
	want(t, a.doBearer("GET", "/api/hosts", invToken, nil), http.StatusOK)
	want(t, a.doBearer("POST", "/api/git/sync", invToken, nil), http.StatusForbidden)
	want(t, a.doBearer("GET", "/api/users", invToken, nil), http.StatusForbidden)
	want(t, a.doBearer("GET", "/api/tokens", invToken, nil), http.StatusForbidden)
	want(t, a.doBearer("GET", "/api/vault", invToken, nil), http.StatusForbidden)

	// 2. trigger:git_sync token reaches git sync handler (even if git remote isn't configured, gets 400 config check — NOT 401/403!),
	//    or if a real bare repo is configured returns 200 OK.
	if _, err := exec.LookPath("git"); err == nil {
		bareDir := filepath.Join(t.TempDir(), "ci-mirror.git")
		_ = os.MkdirAll(bareDir, 0o755)
		c := exec.Command("git", "init", "--bare")
		c.Dir = bareDir
		if _, err := c.CombinedOutput(); err == nil {
			want(t, a.do("PUT", "/api/git/sync", admin, map[string]any{
				"enabled":   true,
				"repo_url":  "file://" + filepath.ToSlash(bareDir),
				"branch":    "main",
				"auto_push": false,
			}), http.StatusOK)
			want(t, a.doBearer("POST", "/api/git/sync", gitToken, nil), http.StatusOK)
			a.s.gitSyncWG.Wait()
		}
	} else {
		syncRec := a.doBearer("POST", "/api/git/sync", gitToken, nil)
		if syncRec.Code == http.StatusUnauthorized || syncRec.Code == http.StatusForbidden {
			t.Fatalf("trigger:git_sync token unexpectedly blocked with %d: %s", syncRec.Code, syncRec.Body.String())
		}
	}
	// trigger:git_sync token strictly denied on all non-git endpoints.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/inventory"},
		{"GET", "/api/users"},
		{"GET", "/api/vault"},
		{"GET", "/api/settings/telegram"},
		{"POST", "/api/tokens"},
		{"POST", "/api/playbooks/deploy_ci/run"},
	} {
		want(t, a.doBearer(tc.method, tc.path, gitToken, nil), http.StatusForbidden)
	}

	// 3. trigger:playbook token runs playbook preview & inspects resulting run permalink, denied everywhere else.
	pbRec := a.doBearer("POST", "/api/playbooks/deploy_ci/run", pbToken, map[string]any{
		"mode":    "preview",
		"host_id": h.ID,
	})
	want(t, pbRec, http.StatusOK)
	var pbOut struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(pbRec.Body.Bytes(), &pbOut); err != nil || pbOut.RunID == "" {
		t.Fatalf("expected run_id from CI playbook trigger, got %s (err=%v)", pbRec.Body.String(), err)
	}
	want(t, a.doBearer("GET", "/api/runs/"+pbOut.RunID, pbToken, nil), http.StatusOK)
	want(t, a.doBearer("POST", "/api/git/sync", pbToken, nil), http.StatusForbidden)
	want(t, a.doBearer("GET", "/api/users", pbToken, nil), http.StatusForbidden)

	// 4. Revoked token fails with 401 Unauthorized.
	want(t, a.do("POST", "/api/tokens/"+itostr(gitID)+"/revoke", admin, nil), http.StatusOK)
	want(t, a.doBearer("POST", "/api/git/sync", gitToken, nil), http.StatusUnauthorized)

	// 5. Invalid bearer fails with 401 Unauthorized.
	want(t, a.doBearer("GET", "/api/inventory", "inf_0000000000000000000000000000000000000000000000000000000000000000", nil), http.StatusUnauthorized)

	// 6. Browser session cookie + cross-site Origin with Bearer header is still CSRF-blocked by Secure().
	csrfReq := httptest.NewRequest("POST", "/api/playbooks/deploy_ci/run", bytes.NewReader([]byte(`{"mode":"preview"}`)))
	csrfReq.Host = "127.0.0.1"
	csrfReq.AddCookie(admin)
	csrfReq.Header.Set("Authorization", "Bearer "+pbToken)
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfRec := httptest.NewRecorder()
	Secure(a.mux).ServeHTTP(csrfRec, csrfReq)
	want(t, csrfRec, http.StatusForbidden)
}
