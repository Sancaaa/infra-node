package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckPlaybookContentAllowsSafePlaybooks(t *testing.T) {
	t.Parallel()
	safe := []string{
		"- name: Tune\n  hosts: all\n  become: true\n  tasks:\n    - ansible.builtin.debug:\n        msg: hello\n",
		"# Never use local_action, delegate_to: localhost, connection: local, or lookup('file', '/etc/passwd')\n- hosts: web:db # not localhost\n  connection: ssh\n  tasks:\n    - ansible.builtin.apt:\n        name: curl\n      delegate_to: db-1\n",
		"- hosts: web\n  tasks:\n    - ansible.builtin.command:\n        cmd: systemctl status nginx\n      when: app_env == \"prod\"\n",
	}
	for i, content := range safe {
		if err := CheckPlaybookContent(content); err != nil {
			t.Errorf("safe[%d]: unexpectedly rejected: %v", i, err)
		}
	}
}

func TestCheckPlaybookContentRejectsControlPlaneEscape(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, content, wantErr string
	}{
		{"local_action block", "- hosts: all\n  tasks:\n    - local_action: command id\n", "local_action"},
		{"local_action flow", "- hosts: all\n  tasks:\n    - { name: x, local_action: 'command id' }\n", "local_action"},
		{"delegate_to localhost", "- hosts: all\n  tasks:\n    - command: id\n      delegate_to: localhost\n", "delegate"},
		{"delegate_to 127.0.0.1", "- hosts: all\n  tasks:\n    - command: id\n      delegate_to: 127.0.0.1\n", "delegate"},
		{"delegate_to ::1", "- hosts: all\n  tasks:\n    - command: id\n      delegate_to: \"::1\"\n", "delegate"},
		{"delegate_to 0.0.0.0", "- hosts: all\n  tasks:\n    - command: id\n      delegate_to: 0.0.0.0\n", "delegate"},
		{"delegate_to multiline", "- hosts: all\n  tasks:\n    - command: id\n      delegate_to:\n        127.0.1.1\n", "delegate"},
		{"delegate_to jinja", "- hosts: all\n  tasks:\n    - command: id\n      delegate_to: \"{{ 'local' + 'host' }}\"\n", "delegate"},
		{"connection local", "- hosts: all\n  connection: local\n  tasks: []\n", "connection"},
		{"connection fqcn local", "- hosts: all\n  connection: ansible.builtin.local\n  tasks: []\n", "connection"},
		{"connection flow", "- { hosts: all, connection: local, tasks: [] }\n", "connection"},
		{"connection jinja", "- hosts: all\n  connection: \"{{ conn }}\"\n  tasks: []\n", "connection"},
		{"hosts localhost", "- hosts: localhost\n  tasks: []\n", "localhost"},
		{"hosts union localhost", "- hosts: web:localhost\n  tasks: []\n", "localhost"},
		{"hosts multiline list", "- hosts:\n  - web\n  - 127.0.0.1\n  tasks: []\n", "localhost"},
		{"hosts ipv6 loopback", "- hosts: \"::1\"\n  tasks: []\n", "localhost"},
		{"hosts jinja", "- hosts: \"{{ target }}\"\n  tasks: []\n", "localhost"},
		{"lookup file", "- hosts: all\n  tasks:\n    - debug:\n        msg: \"{{ lookup('file', '/etc/passwd') }}\"\n", "lookup"},
		{"query env", "- hosts: all\n  tasks:\n    - debug:\n        msg: \"{{ query('env', 'PATH') }}\"\n", "lookup"},
		{"q shorthand jinja", "- hosts: all\n  tasks:\n    - debug:\n        msg: \"{{ q('pipe', 'id') }}\"\n", "lookup"},
		{"q shorthand when", "- hosts: all\n  tasks:\n    - debug:\n        msg: hi\n      when: q('env', 'USER') != ''\n", "lookup"},
		{"with_file", "- hosts: all\n  tasks:\n    - debug:\n        msg: \"{{ item }}\"\n      with_file:\n        - /etc/passwd\n", "lookup"},
		{"vars_files", "- hosts: all\n  vars_files:\n    - /etc/passwd\n  tasks: []\n", "vars_files"},
		{"include_vars", "- hosts: all\n  tasks:\n    - ansible.builtin.include_vars:\n        file: /etc/passwd\n", "include_vars"},
		{"add_host", "- hosts: all\n  tasks:\n    - ansible.builtin.add_host:\n        name: localbox\n", "add_host"},
		{"ansible_connection", "- hosts: all\n  vars:\n    ansible_connection: local\n  tasks: []\n", "connection"},
		{"ansible_ssh_common_args", "- hosts: all\n  vars:\n    ansible_ssh_common_args: '-o ProxyCommand=id'\n  tasks: []\n", "SSH transport"},
		{"flow hosts list", `[{"hosts": ["web", "localhost"], "tasks": []}]`, "localhost"},
		{"flow delegate_to", `[{"hosts": "all", "tasks": [{"delegate_to": "localhost", "debug": {"msg": "x"}}]}]`, "delegate"},
		{"quoted local_action key", "- hosts: all\n  tasks:\n    - \"local_action\": command id\n", "local_action"},
		{"quoted transport key", "- \"hosts\": \"all\"\n  vars:\n    'ansible_ssh_common_args': '-o ProxyCommand=id'\n  tasks: []\n", "SSH transport"},
		{"anchor alias delegate_to localhost", "- hosts: all\n  vars:\n    tgt: &local_tgt localhost\n  tasks:\n    - ansible.builtin.command: id\n      delegate_to: *local_tgt\n", "delegate"},
		{"nested block delegate_to 127.0.0.1", "- hosts: all\n  tasks:\n    - block:\n        - ansible.builtin.command: id\n          delegate_to: 127.0.0.1\n", "delegate"},
		{"set_fact scalar transport override", "- hosts: all\n  tasks:\n    - ansible.builtin.set_fact: \"ansible_connection=local\"\n", "SSH transport"},
	}
	for _, tc := range cases {
		err := CheckPlaybookContent(tc.content)
		if err == nil {
			t.Errorf("%s: accepted, want error containing %q", tc.name, tc.wantErr)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
			t.Errorf("%s: got %q, want %q", tc.name, err.Error(), tc.wantErr)
		}
	}
}

func TestYAMLMultilineStringCommentsAndShellAST(t *testing.T) {
	t.Parallel()
	// Multiline file content and # comments mentioning localhost/shell:/local_action
	// are string literals/comments, not YAML keys, so neither security check nor shell guardrail false-positives.
	multilineSafe := `---
# shell: echo do not trigger
- name: Write nginx doc
  hosts: web
  vars:
    note: &doc_note |
      local_action: not a key
      delegate_to: localhost
      shell: only documentation prose
      hosts: localhost
      lookup('file', '/etc/passwd')
  tasks:
    - name: Copy doc
      ansible.builtin.copy:
        dest: /etc/motd
        content: *doc_note
`
	if err := CheckPlaybookContent(multilineSafe); err != nil {
		t.Errorf("multiline prose false positive: %v", err)
	}
	if UsesShellOrRawModule(multilineSafe) {
		t.Error("UsesShellOrRawModule false-positived on comment/multiline text")
	}

	realShell := `- hosts: all
  tasks:
    - block:
        - name: Run script
          ansible.builtin.shell: echo ok
`
	if !UsesShellOrRawModule(realShell) {
		t.Error("UsesShellOrRawModule missed ansible.builtin.shell inside block")
	}
	rawMod := `[{"hosts": "all", "tasks": [{"raw": "id"}]}]`
	if !UsesShellOrRawModule(rawMod) {
		t.Error("UsesShellOrRawModule missed flow-style raw task")
	}
}

func TestRepoScopedPlaybookGuardrails(t *testing.T) {
	t.Parallel()
	repoRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoRoot, "vars"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoRoot, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "vars", "prod.yml"), []byte("app_port: 8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "templates", "nginx.conf.j2"), []byte("server {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	validGitPlaybook := `---
- name: Configure web from Git repo
  hosts: web
  tasks:
    - name: Load repo vars
      ansible.builtin.include_vars:
        file: vars/prod.yml
    - name: Render template
      ansible.builtin.template:
        src: templates/nginx.conf.j2
        dest: /etc/nginx/nginx.conf
`
	// Regular UI playbooks (AllowRelativeRepoFiles=false) still reject include_vars & template.
	if err := CheckPlaybookContent(validGitPlaybook); err == nil {
		t.Fatal("expected non-git CheckPlaybookContent to reject include_vars")
	}
	// Git-synced playbooks with RepoRoot allow strictly confined relative files.
	if err := CheckPlaybookContentWithOptions(validGitPlaybook, CheckPlaybookOptions{
		AllowRelativeRepoFiles: true,
		RepoRoot:               repoRoot,
	}); err != nil {
		t.Fatalf("expected valid Git-synced playbook to pass, got %v", err)
	}

	blocked := []struct {
		name, content string
	}{
		{"traversal include_vars", "- hosts: all\n  tasks:\n    - ansible.builtin.include_vars:\n        file: ../secrets/prod.yml\n"},
		{"abs include_vars", "- hosts: all\n  tasks:\n    - ansible.builtin.include_vars: /etc/passwd\n"},
		{"traversal template", "- hosts: all\n  tasks:\n    - ansible.builtin.template:\n        src: ../../secrets/key.j2\n        dest: /etc/a\n"},
		{"abs template", "- hosts: all\n  tasks:\n    - ansible.builtin.template:\n        src: /etc/passwd\n        dest: /etc/a\n"},
		{"jinja path template", "- hosts: all\n  tasks:\n    - ansible.builtin.template:\n        src: \"{{ secret_path }}\"\n        dest: /etc/a\n"},
		{"control-plane escape still blocked", "- hosts: all\n  tasks:\n    - local_action: command id\n"},
	}
	for _, tc := range blocked {
		if err := CheckPlaybookContentWithOptions(tc.content, CheckPlaybookOptions{
			AllowRelativeRepoFiles: true,
			RepoRoot:               repoRoot,
		}); err == nil {
			t.Errorf("%s: expected rejection, got nil", tc.name)
		}
	}
}
