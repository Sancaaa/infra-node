package gitops

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed in PATH")
	}
}

func runLocalGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestDeployKeyAndValidation(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	if err := SaveDeployKey(dataDir, "not a key"); err == nil {
		t.Fatal("expected invalid deploy key error")
	}
	sample := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----"
	if err := SaveDeployKey(dataDir, sample); err != nil {
		t.Fatal(err)
	}
	if !HasDeployKey(dataDir) {
		t.Fatal("expected HasDeployKey true")
	}
	got, err := LoadDeployKey(dataDir)
	if err != nil || !strings.Contains(got, "OPENSSH PRIVATE KEY") {
		t.Fatalf("LoadDeployKey = %q err=%v", got, err)
	}
	if err := DeleteDeployKey(dataDir); err != nil || HasDeployKey(dataDir) {
		t.Fatalf("DeleteDeployKey err=%v has=%v", err, HasDeployKey(dataDir))
	}

	if _, err := ValidateRepoURL("--upload-pack=evil"); err == nil {
		t.Fatal("expected flag injection rejection")
	}
	if _, err := ValidateRef("main;rm"); err == nil {
		t.Fatal("expected ref injection rejection")
	}
	if _, err := CleanRepoFilePath(".git/config"); err == nil {
		t.Fatal("expected .git access rejection")
	}
	if _, err := CleanRepoFilePath("../secrets.txt"); err == nil {
		t.Fatal("expected traversal rejection")
	}
}

func TestPushSnapshotAndPullSourceLocalRemote(t *testing.T) {
	t.Parallel()
	requireGit(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Create a bare remote repository via file://
	bareDir := filepath.Join(t.TempDir(), "remote.git")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runLocalGit(t, bareDir, "init", "--bare")
	remoteURL := "file://" + filepath.ToSlash(bareDir)
	dataDir := t.TempDir()

	// 1) Push outbound snapshot (even into empty bare remote!)
	res1, err := PushSnapshot(ctx, MirrorOptions{
		DataDir:       dataDir,
		RepoURL:       remoteURL,
		Branch:        "main",
		CommitMessage: "initial audit snapshot",
		Files: map[string]string{
			"ansible/inventory.ini":      "[web]\nweb1 ansible_host=10.0.0.10\n",
			"ansible/playbooks/ping.yml": "---\n- hosts: all\n  tasks:\n    - ansible.builtin.ping:\n",
			"terraform/machines/main.tf": "# redacted tf\n",
		},
	})
	if err != nil {
		t.Fatalf("PushSnapshot 1: %v", err)
	}
	if !res1.Changed || res1.CommitSHA == "" || res1.FileCount != 4 { // + .github/workflows/iac-check.yml
		t.Fatalf("unexpected PushSnapshot 1 result: %+v", res1)
	}

	// 2) Second push with identical files is a clean no-op
	res2, err := PushSnapshot(ctx, MirrorOptions{
		DataDir: dataDir,
		RepoURL: remoteURL,
		Branch:  "main",
		Files: map[string]string{
			"ansible/inventory.ini":      "[web]\nweb1 ansible_host=10.0.0.10\n",
			"ansible/playbooks/ping.yml": "---\n- hosts: all\n  tasks:\n    - ansible.builtin.ping:\n",
			"terraform/machines/main.tf": "# redacted tf\n",
		},
	})
	if err != nil {
		t.Fatalf("PushSnapshot 2: %v", err)
	}
	if res2.Changed || res2.CommitSHA != res1.CommitSHA {
		t.Fatalf("expected no-op second push, got %+v (want SHA %s)", res2, res1.CommitSHA)
	}

	// 3) Pull pinned file by branch and by exact commit SHA!
	pullBranch, err := PullSource(ctx, PullOptions{
		DataDir:  dataDir,
		RepoURL:  remoteURL,
		Ref:      "main",
		FilePath: "ansible/playbooks/ping.yml",
	})
	if err != nil || pullBranch.CommitSHA != res1.CommitSHA || !strings.Contains(pullBranch.Content, "ansible.builtin.ping") {
		t.Fatalf("PullSource branch = %+v err=%v", pullBranch, err)
	}
	pullSHA, err := PullSource(ctx, PullOptions{
		DataDir:  dataDir,
		RepoURL:  remoteURL,
		Ref:      res1.CommitSHA,
		FilePath: ".github/workflows/iac-check.yml",
	})
	if err != nil || !strings.Contains(pullSHA.Content, "tflint") || !strings.Contains(pullSHA.Content, "trivy") {
		t.Fatalf("PullSource SHA workflow = %+v err=%v", pullSHA, err)
	}
}
