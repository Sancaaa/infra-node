package ansible

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestRenderBuilderFullWorkflow(t *testing.T) {
	t.Parallel()
	spec := BuilderSpec{
		Description: "Deploy web stack",
		Hosts:       "web",
		Become:      true,
		Tasks: []BuilderTask{
			{
				Type: "apt_packages",
				Name: "Install base tools",
				Params: map[string]any{
					"packages":     []string{"nginx", "curl"},
					"state":        "present",
					"update_cache": true,
				},
			},
			{
				Type: "copy_file",
				Params: map[string]any{
					"dest":           "/etc/myapp/app.conf",
					"content":        "api_key=secret:api_token\nmode=prod\n",
					"owner":          "root",
					"group":          "root",
					"mode":           "0640",
					"notify_service": "nginx",
				},
			},
			{
				Type: "systemd_service",
				Params: map[string]any{
					"name":          "nginx",
					"state":         "started",
					"enabled":       true,
					"daemon_reload": true,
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
			{
				Type: "docker_compose",
				Params: map[string]any{
					"project_dir":  "/opt/demo",
					"compose_yaml": "services:\n  app:\n    image: nginx:alpine\n",
					"env_vars":     "APP_ENV=prod\nDB_PASS=secret:db_pass\n",
					"pull":         true,
					"state":        "up",
				},
			},
			{
				Type: "cron_job",
				Params: map[string]any{
					"job_name": "nightly-backup",
					"user":     "root",
					"minute":   "30",
					"hour":     "3",
					"job":      "/usr/local/bin/backup.sh",
					"state":    "present",
				},
			},
			{
				Type: "controlled_shell",
				Params: map[string]any{
					"cmd":          "sysctl --system",
					"changed_when": "false",
				},
			},
		},
	}

	res, err := RenderBuilder(spec)
	if err != nil {
		t.Fatalf("RenderBuilder: %v", err)
	}

	for _, want := range []string{
		`- name: "Deploy web stack"`,
		"hosts: web",
		"become: true",
		"ansible.builtin.apt:",
		`api_key={{ secret_api_token }}`,
		`DB_PASS={{ secret_db_pass }}`,
		"no_log: true",
		`notify: "Restart nginx"`,
		"handlers:",
		`- name: "Restart nginx"`,
		"community.general.ufw:",
		`dest: "/opt/demo/compose.yml"`,
		`dest: "/opt/demo/.env"`,
		`mode: "0600"`,
		"ansible.builtin.cron:",
		"ansible.builtin.shell:",
		"changed_when: false",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("rendered YAML missing %q:\n%s", want, res.YAML)
		}
	}

	if strings.Join(res.SecretRefs, ",") != "api_token,db_pass" {
		t.Errorf("secret_refs = %v, want [api_token db_pass]", res.SecretRefs)
	}

	// Expect two warnings: public sensitive UFW port 5432 + controlled_shell.
	codes := map[string]bool{}
	for _, w := range res.Warnings {
		codes[w.Code] = true
	}
	if !codes["public_sensitive_port"] || !codes["controlled_shell"] {
		t.Errorf("expected public_sensitive_port and controlled_shell warnings, got %+v", res.Warnings)
	}
}

func TestRenderBuilderGuardrails(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		spec BuilderSpec
	}{
		{
			name: "empty tasks",
			spec: BuilderSpec{Hosts: "all", Become: true},
		},
		{
			name: "localhost target blocked",
			spec: BuilderSpec{
				Hosts: "localhost",
				Tasks: []BuilderTask{{Type: "apt_packages", Params: map[string]any{"packages": []string{"curl"}}}},
			},
		},
		{
			name: "controlled_shell without idempotency guard",
			spec: BuilderSpec{
				Hosts: "all",
				Tasks: []BuilderTask{{Type: "controlled_shell", Params: map[string]any{"cmd": "echo hi"}}},
			},
		},
		{
			name: "path traversal blocked",
			spec: BuilderSpec{
				Hosts: "all",
				Tasks: []BuilderTask{{Type: "copy_file", Params: map[string]any{"dest": "/etc/../root/x", "content": "x"}}},
			},
		},
		{
			name: "control-plane lookup inside content blocked",
			spec: BuilderSpec{
				Hosts: "all",
				Tasks: []BuilderTask{{Type: "copy_file", Params: map[string]any{"dest": "/etc/a.conf", "content": "{{ lookup('file', '/etc/passwd') }}"}}},
			},
		},
		{
			name: "malformed secret ref blocked",
			spec: BuilderSpec{
				Hosts: "all",
				Tasks: []BuilderTask{{Type: "copy_file", Params: map[string]any{"dest": "/etc/a.conf", "content": "x=secret:BAD-NAME"}}},
			},
		},
		{
			name: "invalid ufw port",
			spec: BuilderSpec{
				Hosts: "all",
				Tasks: []BuilderTask{{Type: "ufw_rule", Params: map[string]any{"port": "99999"}}},
			},
		},
		{
			name: "invalid env_vars line",
			spec: BuilderSpec{
				Hosts: "all",
				Tasks: []BuilderTask{{Type: "docker_compose", Params: map[string]any{"project_dir": "/opt/a", "compose_yaml": "services: {}", "env_vars": "not-valid-line"}}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RenderBuilder(tc.spec); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestRenderBuilderV2And11CuratedTasks(t *testing.T) {
	t.Parallel()
	if len(TaskCatalog) != 11 {
		t.Fatalf("len(TaskCatalog) = %d, want 11", len(TaskCatalog))
	}
	maxFail := 0
	noFacts := false
	spec := BuilderSpec{
		Version:           2,
		Description:       "Rolling nginx reload & healthcheck",
		Hosts:             "web",
		Become:            true,
		Serial:            "1",
		MaxFailPercentage: &maxFail,
		GatherFacts:       &noFacts,
		Tasks: []BuilderTask{
			{
				Type:       "file_path",
				Tags:       []string{"prep", "dirs"},
				BecomeUser: "root",
				Params:     map[string]any{"path": "/etc/nginx/conf.d", "state": "directory", "mode": "0755"},
			},
			{
				Type: "copy_file",
				Tags: []string{"config"},
				When: "enable_app | default(true)",
				Params: map[string]any{
					"dest":                 "/etc/nginx/nginx.conf",
					"content":              "worker_processes auto;\n",
					"validate":             "nginx -t -c %s",
					"backup":               true,
					"notify_service":       "nginx",
					"notify_mode":          "reloaded",
					"notify_daemon_reload": true,
				},
			},
			{
				Type: "line_in_file",
				Params: map[string]any{
					"path":   "/etc/hosts",
					"regexp": "^127\\.0\\.1\\.1",
					"line":   "127.0.1.1 app.internal",
					"backup": true,
					"state":  "present",
				},
			},
			{
				Type:         "download_file",
				IgnoreErrors: true,
				Params: map[string]any{
					"url":  "https://example.com/tool.tgz",
					"dest": "/opt/tool.tgz",
				},
			},
			{
				Type: "http_healthcheck",
				Params: map[string]any{
					"url":         "http://127.0.0.1:8080/healthz",
					"status_code": "200,204",
					"retries":     5,
					"delay":       2,
				},
			},
		},
	}

	res, err := RenderBuilder(spec)
	if err != nil {
		t.Fatalf("RenderBuilder v2: %v", err)
	}
	for _, needle := range []string{
		"serial: 1",
		"max_fail_percentage: 0",
		"gather_facts: false",
		"ansible.builtin.file:",
		`validate: "nginx -t -c %s"`,
		"backup: true",
		`notify: "Reload nginx (daemon-reload)"`,
		"state: reloaded",
		"daemon_reload: true",
		`tags: ["config"]`,
		"when: enable_app | default(true)",
		`become_user: "root"`,
		"ignore_errors: true",
		"ansible.builtin.lineinfile:",
		"ansible.builtin.get_url:",
		"ansible.builtin.uri:",
		"until: http_check_5.status in [200, 204]",
		"retries: 5",
		"delay: 2",
	} {
		if !strings.Contains(res.YAML, needle) {
			t.Errorf("v2 YAML missing %q:\n%s", needle, res.YAML)
		}
	}
	var gotMissingChecksum bool
	for _, w := range res.Warnings {
		if w.Code == "missing_checksum" {
			gotMissingChecksum = true
		}
	}
	if !gotMissingChecksum {
		t.Errorf("expected missing_checksum warning for download_file without checksum, got %+v", res.Warnings)
	}
}

func TestExportBundleContainsNoSecretsOrServerPaths(t *testing.T) {
	t.Parallel()
	raw, err := ExportBundle(ExportInput{
		BundleName: "deploy-app",
		Hosts: []Host{
			{Name: "web-1", Address: "192.168.1.50", Port: 22, User: "deploy", Vars: []Var{{Key: "app_port", Value: "8080"}, {Key: "api_key", Value: "secret:api_token"}}},
		},
		Groups: []Group{
			{Name: "web", Hosts: []string{"web-1"}, Vars: []Var{{Key: "env", Value: "prod"}}},
		},
		Playbooks: map[string]string{
			"deploy-app": "- name: Deploy\n  hosts: web\n  tasks:\n    - name: Conf\n      ansible.builtin.copy:\n        dest: /etc/app.env\n        content: \"TOKEN={{ secret_db_pass }}\"\n      no_log: true\n",
		},
	})
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(data)
	}

	for _, need := range []string{"README.md", "ansible.cfg", "inventory.ini", "playbooks/deploy-app.yml", "group_vars/web.yml", "host_vars/web-1.yml", "group_vars/all.yml.example"} {
		if _, ok := files[need]; !ok {
			t.Errorf("zip missing %s (have: %v)", need, files)
		}
	}
	if !strings.Contains(files["group_vars/all.yml.example"], "secret_api_token:") ||
		!strings.Contains(files["group_vars/all.yml.example"], "secret_db_pass:") {
		t.Errorf("all.yml.example missing placeholders:\n%s", files["group_vars/all.yml.example"])
	}
	for name, body := range files {
		for _, forbidden := range []string{"$ANSIBLE_VAULT", "!vault", "secrets/vault_password", "/var/lib/infra-node", "im_access"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("exported file %s contains forbidden %q", name, forbidden)
			}
		}
	}
}

func TestExportBundleRedactsScopedEncryptedVars(t *testing.T) {
	t.Parallel()
	raw, err := ExportBundle(ExportInput{
		BundleName:          "scoped-vault",
		GlobalVars:          []Var{{Key: "app_env", Value: "production"}},
		GlobalEncryptedKeys: []string{"db_host", "api_token"},
		Hosts: []Host{
			{
				Name:          "web-1",
				Address:       "192.168.1.50",
				Port:          22,
				User:          "deploy",
				Vars:          []Var{{Key: "port", Value: "8080"}},
				EncryptedVars: map[string]string{"db_host": "$ANSIBLE_VAULT;1.1;AES256\ndeadbeef"},
				EncryptedKeys: []string{"db_host"},
			},
		},
		Groups: []Group{
			{
				Name:          "web",
				Hosts:         []string{"web-1"},
				Vars:          []Var{{Key: "workers", Value: "4"}},
				EncryptedKeys: []string{"group_token"},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(data)
	}
	if !strings.Contains(files["group_vars/all.yml"], `app_env: "production"`) {
		t.Errorf("group_vars/all.yml missing plain global var:\n%s", files["group_vars/all.yml"])
	}
	for _, pair := range [][2]string{
		{"group_vars/all.yml.example", `db_host: "CHANGE_ME_USE_ANSIBLE_VAULT"`},
		{"group_vars/web.yml.example", `group_token: "CHANGE_ME_USE_ANSIBLE_VAULT"`},
		{"host_vars/web-1.yml.example", `db_host: "CHANGE_ME_USE_ANSIBLE_VAULT"`},
	} {
		if !strings.Contains(files[pair[0]], pair[1]) {
			t.Errorf("%s missing placeholder %q:\n%s", pair[0], pair[1], files[pair[0]])
		}
	}
	for name, body := range files {
		for _, forbidden := range []string{"$ANSIBLE_VAULT", "!vault", "deadbeef"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("exported %s leaked %q", name, forbidden)
			}
		}
	}
}
