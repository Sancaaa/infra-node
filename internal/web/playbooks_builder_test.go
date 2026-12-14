package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"infra-node/internal/ansible"
	"infra-node/internal/store"
)

func TestPlaybookBuilderCatalogRenderSaveAndExport(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	_, admin := a.user("ada", store.RoleAdmin)
	_, operator := a.user("otto", store.RoleOperator)
	_, viewer := a.user("vera", store.RoleViewer)

	// RBAC: all builder and export routes are admin-only.
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/playbooks/catalog", nil},
		{"POST", "/api/playbooks/render", map[string]any{"builder": ansible.BuilderSpec{}}},
		{"GET", "/api/playbooks/demo/export", nil},
		{"GET", "/api/ansible/export", nil},
	} {
		want(t, a.do(tc.method, tc.path, viewer, tc.body), http.StatusForbidden)
		want(t, a.do(tc.method, tc.path, operator, tc.body), http.StatusForbidden)
	}

	// Catalog lists all 11 curated task types (expanded in Stage 16 OD-54).
	catRec := a.do("GET", "/api/playbooks/catalog", admin, nil)
	want(t, catRec, http.StatusOK)
	var cat struct {
		Tasks []ansible.TaskTypeDef `json:"tasks"`
	}
	if err := json.Unmarshal(catRec.Body.Bytes(), &cat); err != nil || len(cat.Tasks) != 11 {
		t.Fatalf("catalog: %d %s (%v)", len(cat.Tasks), catRec.Body.String(), err)
	}

	// Render live preview works without Ansible installed and reports missing secrets + warnings.
	spec := ansible.BuilderSpec{
		Description: "Configure app node",
		Hosts:       "web",
		Become:      true,
		Tasks: []ansible.BuilderTask{
			{
				Type: "copy_file",
				Params: map[string]any{
					"dest":           "/etc/app/app.env",
					"content":        "TOKEN=secret:app_token\n",
					"notify_service": "nginx",
				},
			},
			{
				Type: "ufw_rule",
				Params: map[string]any{
					"port":    "5432",
					"proto":   "tcp",
					"rule":    "allow",
					"from_ip": "any",
				},
			},
		},
	}
	renderRec := a.do("POST", "/api/playbooks/render", admin, map[string]any{"builder": spec})
	want(t, renderRec, http.StatusOK)
	var rendered ansible.BuilderResult
	if err := json.Unmarshal(renderRec.Body.Bytes(), &rendered); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered.YAML, "no_log: true") || !strings.Contains(rendered.YAML, "{{ secret_app_token }}") {
		t.Errorf("rendered YAML missing no_log or secret ref:\n%s", rendered.YAML)
	}
	warnCodes := map[string]bool{}
	for _, w := range rendered.Warnings {
		warnCodes[w.Code] = true
	}
	if !warnCodes["missing_secret"] || !warnCodes["public_sensitive_port"] {
		t.Errorf("expected missing_secret and public_sensitive_port warnings, got %+v", rendered.Warnings)
	}

	// Saving with a missing secret is refused (400) before invoking Ansible.
	want(t, a.do("POST", "/api/playbooks", admin, map[string]any{"name": "deploy-app", "builder": spec}), http.StatusBadRequest)
	// Reserved names are refused.
	want(t, a.do("POST", "/api/playbooks", admin, map[string]any{"name": "catalog", "builder": spec}), http.StatusBadRequest)
	want(t, a.do("POST", "/api/playbooks", admin, map[string]any{"name": "render", "builder": spec}), http.StatusBadRequest)

	// Seed the secret ciphertext directly (works on Windows without ansible-vault shell stub)
	// and store a builder playbook + group/hosts to verify export endpoints end-to-end.
	if err := store.SetSecret(a.db, "app_token", "$ANSIBLE_VAULT;1.1;AES256\n31323334", time.Now()); err != nil {
		t.Fatal(err)
	}
	rawJSON, err := ansible.MarshalBuilderSpec(rendered.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SavePlaybookWithBuilder(a.db, "deploy-app", rendered.YAML, rawJSON, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h1, err := store.CreateHost(a.db, store.Host{Name: "web-1", Address: "192.168.1.51", Port: 22, User: "root", Status: "online"}, now)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := store.CreateHost(a.db, store.Host{Name: "web-2", Address: "192.168.1.52", Port: 22, User: "root", Status: "online"}, now)
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.CreateGroup(a.db, "web", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ChangeGroupHosts(a.db, g.ID, []int64{h1.ID, h2.ID}, nil); err != nil {
		t.Fatal(err)
	}

	// GET returns builder_json and has_builder for round-trip editing.
	getRec := a.do("GET", "/api/playbooks/deploy-app", admin, nil)
	want(t, getRec, http.StatusOK)
	var loaded store.Playbook
	if err := json.Unmarshal(getRec.Body.Bytes(), &loaded); err != nil {
		t.Fatal(err)
	}
	if !loaded.HasBuilder || loaded.BuilderJSON == "" || !strings.Contains(loaded.Content, "Restart nginx") {
		t.Errorf("loaded playbook: %+v", loaded)
	}

	// Single-playbook export (.zip) contains playbook, portable inventory, and secret placeholder without vault ciphertext.
	expRec := a.do("GET", "/api/playbooks/deploy-app/export", admin, nil)
	want(t, expRec, http.StatusOK)
	if ct := expRec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Errorf("content-type = %q, want application/zip", ct)
	}
	files := unzipBytes(t, expRec.Body.Bytes())
	for _, need := range []string{"README.md", "ansible.cfg", "inventory.ini", "playbooks/deploy-app.yml", "group_vars/all.yml.example"} {
		if _, ok := files[need]; !ok {
			t.Errorf("playbook export missing %s", need)
		}
	}
	if !strings.Contains(files["inventory.ini"], "[web]\nweb-1\nweb-2\n") {
		t.Errorf("inventory missing web group:\n%s", files["inventory.ini"])
	}
	for name, content := range files {
		if strings.Contains(content, "$ANSIBLE_VAULT") || strings.Contains(content, "31323334") || strings.Contains(content, a.dir) {
			t.Errorf("exported file %s leaked secret or server path", name)
		}
	}

	// Full Ansible bundle export (.zip) includes site.yml and embedded roles as well.
	fullRec := a.do("GET", "/api/ansible/export", admin, nil)
	want(t, fullRec, http.StatusOK)
	fullFiles := unzipBytes(t, fullRec.Body.Bytes())
	for _, need := range []string{"README.md", "ansible.cfg", "inventory.ini", "site.yml", "playbooks/deploy-app.yml", "roles/base/tasks/main.yml"} {
		if _, ok := fullFiles[need]; !ok {
			t.Errorf("full export missing %s", need)
		}
	}
	for name, content := range fullFiles {
		if strings.Contains(content, "$ANSIBLE_VAULT") || strings.Contains(content, "31323334") || strings.Contains(content, a.dir) {
			t.Errorf("full export file %s leaked secret or server path", name)
		}
	}
	if !a.has("playbook.export", store.ResultOK) || !a.has("ansible.export", store.ResultOK) {
		t.Errorf("exports not recorded in audit log:\n%s", a.eventsText())
	}
}

func unzipBytes(t *testing.T, data []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = string(b)
	}
	return out
}
