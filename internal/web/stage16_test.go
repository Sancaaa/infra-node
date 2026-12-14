package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"infra-node/internal/ansible"
	"infra-node/internal/store"
)

func TestStage16TaskBuilderV2CatalogAndRender(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)

	catRec := a.do("GET", "/api/playbooks/catalog", admin, nil)
	want(t, catRec, http.StatusOK)
	var cat struct {
		Tasks []ansible.TaskTypeDef `json:"tasks"`
	}
	if err := json.Unmarshal(catRec.Body.Bytes(), &cat); err != nil {
		t.Fatal(err)
	}
	if len(cat.Tasks) != 11 {
		t.Fatalf("catalog tasks = %d, want 11", len(cat.Tasks))
	}

	// Render v2 spec + check backward compat with v1
	maxFail := 0
	noFacts := false
	renderV2 := a.do("POST", "/api/playbooks/render", admin, map[string]any{
		"builder": map[string]any{
			"version":             2,
			"description":         "Deploy nginx & verify",
			"hosts":               "web",
			"become":              true,
			"serial":              "1",
			"max_fail_percentage": maxFail,
			"gather_facts":        noFacts,
			"tasks": []map[string]any{
				{
					"type": "copy_file",
					"tags": []string{"nginx", "config"},
					"when": "ansible_os_family == 'Debian'",
					"params": map[string]any{
						"dest":                 "/etc/nginx/nginx.conf",
						"content":              "events {}\n",
						"validate":             "nginx -t -c %s",
						"backup":               true,
						"notify_service":       "nginx",
						"notify_mode":          "reloaded",
						"notify_daemon_reload": true,
					},
				},
				{
					"type": "http_healthcheck",
					"tags": []string{"verify"},
					"params": map[string]any{
						"url":         "http://127.0.0.1:8080/healthz",
						"status_code": "200",
						"retries":     4,
						"delay":       2,
					},
				},
			},
		},
	})
	want(t, renderV2, http.StatusOK)
	var out struct {
		YAML string `json:"yaml"`
	}
	_ = json.Unmarshal(renderV2.Body.Bytes(), &out)
	for _, needle := range []string{
		"serial: 1",
		"max_fail_percentage: 0",
		"gather_facts: false",
		`validate: "nginx -t -c %s"`,
		"backup: true",
		"state: reloaded",
		"daemon_reload: true",
		`tags: ["nginx", "config"]`,
		"ansible.builtin.uri:",
	} {
		if !strings.Contains(out.YAML, needle) {
			t.Errorf("rendered YAML missing %q:\n%s", needle, out.YAML)
		}
	}

	// Verify v1 payload still renders seamlessly
	renderV1 := a.do("POST", "/api/playbooks/render", admin, map[string]any{
		"builder": map[string]any{
			"version": 1,
			"hosts":   "all",
			"become":  true,
			"tasks": []map[string]any{
				{
					"type":   "apt_packages",
					"params": map[string]any{"packages": []string{"curl"}},
				},
			},
		},
	})
	want(t, renderV1, http.StatusOK)
}

func TestStage16PlaybookCheckEndpoint(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)

	okRec := a.do("POST", "/api/playbooks/check", admin, map[string]any{
		"name":    "hello",
		"content": "- hosts: all\n  tasks:\n    - ansible.builtin.debug:\n        msg: ok\n",
	})
	want(t, okRec, http.StatusOK)

	warnRec := a.do("POST", "/api/playbooks/check", admin, map[string]any{
		"name":    "shell_warn",
		"content": "- hosts: all\n  tasks:\n    - ansible.builtin.shell: sysctl --system\n      changed_when: false\n",
	})
	want(t, warnRec, http.StatusOK)
	if !strings.Contains(warnRec.Body.String(), "shell/raw") {
		t.Fatalf("expected shell warning, got %s", warnRec.Body.String())
	}

	badYAML := a.do("POST", "/api/playbooks/check", admin, map[string]any{
		"name":    "broken",
		"content": "- hosts: [unclosed\n",
	})
	want(t, badYAML, http.StatusBadRequest)

	badAST := a.do("POST", "/api/playbooks/check", admin, map[string]any{
		"name":    "escape",
		"content": "- hosts: all\n  tasks:\n    - command: id\n      delegate_to: localhost\n",
	})
	want(t, badAST, http.StatusBadRequest)
}

func TestStage16GitSyncedRepoScopedPlaybook(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed in PATH")
	}
	a := newTestApp(t)
	t.Cleanup(func() { a.s.gitSyncWG.Wait() })
	_, admin := a.user("ada", store.RoleAdmin)

	bareDir := filepath.Join(t.TempDir(), "pb-source.git")
	workDir := filepath.Join(t.TempDir(), "pb-work")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit(bareDir, "init", "--bare")
	repoURL := "file://" + filepath.ToSlash(bareDir)
	runGit("", "clone", repoURL, workDir)

	for _, sub := range []string{"vars", "templates", "playbooks"} {
		if err := os.MkdirAll(filepath.Join(workDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(workDir, "vars", "prod.yml"), []byte("app_port: 8080\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "templates", "app.conf.j2"), []byte("listen {{ app_port }}\n"), 0o644)
	appPlaybookYAML := `- name: Deploy app from repo
  hosts: all
  tasks:
    - name: Load prod vars
      ansible.builtin.include_vars:
        file: vars/prod.yml
    - name: Render config template
      ansible.builtin.template:
        src: templates/app.conf.j2
        dest: /etc/app.conf
`
	_ = os.WriteFile(filepath.Join(workDir, "playbooks", "app.yml"), []byte(appPlaybookYAML), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "playbooks", "escape.yml"),
		[]byte("- hosts: all\n  tasks:\n    - ansible.builtin.include_vars:\n        file: ../secrets/prod.yml\n"), 0o644)

	runGit(workDir, "config", "user.name", "tester")
	runGit(workDir, "config", "user.email", "tester@localhost")
	runGit(workDir, "add", "-A")
	runGit(workDir, "commit", "-m", "seed repo-scoped playbooks")
	runGit(workDir, "push", "-u", "origin", "HEAD:main")

	mkSrc := func(name, targetName, path string) int64 {
		rec := a.do("POST", "/api/git/sources", admin, map[string]any{
			"name":        name,
			"kind":        "playbook",
			"target_name": targetName,
			"environment": "staging",
			"repo_url":    repoURL,
			"ref":         "main",
			"file_path":   path,
		})
		want(t, rec, http.StatusCreated)
		var out store.GitSource
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.ID
	}

	escapeID := mkSrc("escape-src", "escape_pb", "playbooks/escape.yml")
	want(t, a.do("POST", "/api/git/sources/"+itostr(escapeID)+"/sync", admin, nil), http.StatusBadRequest)
	if _, err := store.GetPlaybook(a.s.db, "escape_pb"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("escape_pb should not be saved, err=%v", err)
	}

	appID := mkSrc("app-src", "app_pb", "playbooks/app.yml")
	want(t, a.do("POST", "/api/git/sources/"+itostr(appID)+"/sync", admin, nil), http.StatusOK)

	// Repo assets synced cleanly under <data>/ansible/git/app_pb/
	if _, err := os.Stat(filepath.Join(a.s.ansible.Dir, "git", "app_pb", "vars", "prod.yml")); err != nil {
		t.Fatalf("expected synced vars/prod.yml: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.s.ansible.Dir, "git", "app_pb", "templates", "app.conf.j2")); err != nil {
		t.Fatalf("expected synced templates/app.conf.j2: %v", err)
	}

	// Playbook check endpoint allows repo-scoped include_vars/template for app_pb, rejects for non-git playbook.
	want(t, a.do("POST", "/api/playbooks/check", admin, map[string]any{
		"name":    "app_pb",
		"content": appPlaybookYAML,
	}), http.StatusOK)
	want(t, a.do("POST", "/api/playbooks/check", admin, map[string]any{
		"name":    "plain_pb",
		"content": appPlaybookYAML,
	}), http.StatusBadRequest)
}
