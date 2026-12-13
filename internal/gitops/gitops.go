package gitops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"infra-node/internal/run"
)

const deployKeyFileName = "git_deploy_key"
const maxPullFileBytes = 2 << 20  // 2 MiB guard per file
const maxPullRepoBytes = 10 << 20 // 10 MiB total guard when collecting repo assets
const maxPullRepoFiles = 500      // max files synced into <data>/ansible/git/<name>

// IACCheckWorkflowYAML is included in outbound GitOps snapshots so private GitHub
// repositories automatically lint and scan Ansible/Terraform changes on every push/PR.
const IACCheckWorkflowYAML = `name: IaC Check

on:
  push:
    branches: [main]
  pull_request:

jobs:
  ansible-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run ansible-lint
        if: hashFiles('ansible/**') != ''
        uses: ansible/ansible-lint@main
        with:
          args: ansible/

  terraform-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: terraform-linters/setup-tflint@v4
      - name: Run tflint
        if: hashFiles('terraform/**/*.tf') != ''
        run: |
          tflint --init
          tflint --recursive

  trivy-config:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Trivy config scan
        uses: aquasecurity/trivy-action@0.28.0
        with:
          scan-type: config
          scan-ref: .
          exit-code: '1'
          severity: CRITICAL,HIGH
`

var validRefRe = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,128}$`)

// DeployKeyPath returns <dataDir>/secrets/git_deploy_key.
func DeployKeyPath(dataDir string) string {
	return filepath.Join(dataDir, "secrets", deployKeyFileName)
}

// SaveDeployKey stores the SSH deploy private key cleanly with mode 0600.
func SaveDeployKey(dataDir, key string) error {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return errors.New("Git SSH deploy key cannot be empty.")
	}
	if !strings.Contains(trimmed, "PRIVATE KEY") {
		return errors.New("Enter a valid PEM/OpenSSH private key containing a PRIVATE KEY block.")
	}
	dir := filepath.Join(dataDir, "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	p := DeployKeyPath(dataDir)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(trimmed+"\n"), 0o600); err != nil { // #nosec G703 -- tmp derived from fixed DeployKeyPath(dataDir)
		return fmt.Errorf("write deploy key: %w", err)
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install deploy key: %w", err)
	}
	_ = os.Chmod(p, 0o600)
	return nil
}

// LoadDeployKey reads the stored Git SSH deploy key from disk.
func LoadDeployKey(dataDir string) (string, error) {
	b, err := os.ReadFile(DeployKeyPath(dataDir))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// HasDeployKey reports whether a deploy key file exists on disk.
func HasDeployKey(dataDir string) bool {
	s, err := LoadDeployKey(dataDir)
	return err == nil && s != ""
}

// DeleteDeployKey removes any stored Git SSH deploy key.
func DeleteDeployKey(dataDir string) error {
	err := os.Remove(DeployKeyPath(dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// ValidateRepoURL validates a remote repository URL and guards against flag injection.
func ValidateRepoURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", errors.New("Git repository URL is required.")
	}
	if strings.HasPrefix(u, "-") || strings.ContainsAny(u, " \t\r\n'\"`$;|&<>") {
		return "", errors.New("Git repository URL contains disallowed characters.")
	}
	if strings.HasPrefix(u, "git@") || strings.HasPrefix(u, "ssh://") || strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "file://") {
		return u, nil
	}
	return "", errors.New("Git repository URL must start with git@, ssh://, https://, or file://.")
}

// ValidateRef validates a branch name, tag, or commit SHA against git ref rules and flag injection.
func ValidateRef(raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", errors.New("Git branch, tag, or commit SHA is required.")
	}
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.Contains(ref, "..") || strings.Contains(ref, "//") {
		return "", errors.New("Invalid Git ref.")
	}
	if !validRefRe.MatchString(ref) {
		return "", errors.New("Git ref may only contain letters, digits, '.', '_', '/', and '-'.")
	}
	return ref, nil
}

// CleanRepoFilePath normalizes a repository-relative path and rejects traversal or .git access.
func CleanRepoFilePath(raw string) (string, error) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	s = strings.TrimPrefix(s, "./")
	if s == "" || strings.HasPrefix(s, "/") || strings.ContainsRune(s, '\x00') {
		return "", errors.New("Repository file path must be a relative path inside the repository.")
	}
	c := path.Clean(s)
	if c == "." || c == "" || c == ".." || strings.HasPrefix(c, "../") || strings.Contains(c, "/../") || c == ".git" || strings.HasPrefix(c, ".git/") {
		return "", fmt.Errorf("Unsafe repository file path %q.", raw)
	}
	return c, nil
}

// IsSSHRepo reports whether repoURL uses SSH transport.
func IsSSHRepo(repoURL string) bool {
	return strings.HasPrefix(repoURL, "git@") || strings.HasPrefix(repoURL, "ssh://")
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func prepareGitEnv(dataDir, repoURL, knownHosts string) (env []string, cleanup func(), err error) {
	env = []string{"GIT_TERMINAL_PROMPT=0"}
	if !IsSSHRepo(repoURL) {
		return env, func() {}, nil
	}
	if !HasDeployKey(dataDir) {
		return nil, nil, errors.New("SSH Git repository requires a saved Git Deploy Key.")
	}
	kh := strings.TrimSpace(knownHosts)
	if kh == "" {
		return nil, nil, errors.New("SSH Git repository requires pinned known_hosts entries for host-key verification.")
	}
	khFile, err := os.CreateTemp("", "infra-node-git-kh-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create temp known_hosts: %w", err)
	}
	khPath := khFile.Name()
	_ = khFile.Close()
	if err := os.WriteFile(khPath, []byte(kh+"\n"), 0o600); err != nil {
		_ = os.Remove(khPath)
		return nil, nil, fmt.Errorf("write known_hosts: %w", err)
	}
	_ = os.Chmod(khPath, 0o600)

	sshCmd := fmt.Sprintf("ssh -i %s -o UserKnownHostsFile=%s -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes",
		posixSingleQuote(DeployKeyPath(dataDir)),
		posixSingleQuote(khPath),
	)
	env = append(env, "GIT_SSH_COMMAND="+sshCmd)
	return env, func() { _ = os.Remove(khPath) }, nil
}

func runGit(ctx context.Context, bin, dir string, env []string, timeout time.Duration, args ...any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if bin == "" {
		bin = "git"
	}
	cmd := run.New(dir, bin, args...)
	cmd.Env = append(cmd.Env, env...)
	res, err := run.Output(cmd, timeout)
	if err != nil {
		return "", err
	}
	if res.Exit != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(res.Stdout)
		}
		if detail == "" {
			detail = res.Message()
		}
		return "", fmt.Errorf("git failed (exit %d): %s", res.Exit, detail)
	}
	return strings.TrimSpace(res.Stdout), nil
}

// MirrorOptions configures an outbound GitOps mirror push.
type MirrorOptions struct {
	GitBin        string
	DataDir       string
	RepoURL       string
	Branch        string
	KnownHosts    string
	CommitMessage string
	Files         map[string]string
}

// MirrorResult summarizes an outbound GitOps sync run.
type MirrorResult struct {
	CommitSHA string `json:"commit_sha"`
	Changed   bool   `json:"changed"`
	FileCount int    `json:"file_count"`
}

// PushSnapshot clones RepoURL/Branch into a temporary directory, syncs redacted
// ansible/ and terraform/ snapshots plus .github/workflows/iac-check.yml, and
// commits & pushes if any tracked files changed.
func PushSnapshot(ctx context.Context, opts MirrorOptions) (MirrorResult, error) {
	repoURL, err := ValidateRepoURL(opts.RepoURL)
	if err != nil {
		return MirrorResult{}, err
	}
	branch := strings.TrimSpace(opts.Branch)
	if branch == "" {
		branch = "main"
	}
	if _, err := ValidateRef(branch); err != nil {
		return MirrorResult{}, fmt.Errorf("branch: %w", err)
	}
	env, cleanupEnv, err := prepareGitEnv(opts.DataDir, repoURL, opts.KnownHosts)
	if err != nil {
		return MirrorResult{}, err
	}
	defer cleanupEnv()

	workDir, err := os.MkdirTemp("", "infra-node-gitops-push-*")
	if err != nil {
		return MirrorResult{}, fmt.Errorf("create temp git directory: %w", err)
	}
	defer os.RemoveAll(workDir)

	repoDir := filepath.Join(workDir, "repo")
	// Try cloning target branch first; if remote is empty or branch doesn't exist yet, clone default and create orphan/branch.
	if _, err := runGit(ctx, opts.GitBin, workDir, env, 2*time.Minute,
		"clone", "--depth", "1", "--branch", branch, repoURL, repoDir); err != nil {
		_ = os.RemoveAll(repoDir)
		if _, err2 := runGit(ctx, opts.GitBin, workDir, env, 2*time.Minute,
			"clone", repoURL, repoDir); err2 != nil {
			return MirrorResult{}, err
		}
		// Ensure branch exists/checked out (checkout -B works even on empty unborn HEAD).
		if _, err3 := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second,
			"checkout", "-B", branch); err3 != nil {
			return MirrorResult{}, err3
		}
	}

	// Remove previous mirrored trees so deleted hosts/stacks/playbooks are removed in Git too.
	for _, sub := range []string{"ansible", "terraform", ".github/workflows/iac-check.yml"} {
		_ = os.RemoveAll(filepath.Join(repoDir, filepath.FromSlash(sub)))
	}

	written := 0
	allFiles := make(map[string]string, len(opts.Files)+1)
	for k, v := range opts.Files {
		allFiles[k] = v
	}
	if _, exists := allFiles[".github/workflows/iac-check.yml"]; !exists {
		allFiles[".github/workflows/iac-check.yml"] = IACCheckWorkflowYAML
	}

	keys := make([]string, 0, len(allFiles))
	for k := range allFiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, rel := range keys {
		safeRel, err := CleanRepoFilePath(rel)
		if err != nil {
			return MirrorResult{}, err
		}
		dst := filepath.Join(repoDir, filepath.FromSlash(safeRel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return MirrorResult{}, err
		}
		if err := os.WriteFile(dst, []byte(allFiles[rel]), 0o600); err != nil {
			return MirrorResult{}, err
		}
		written++
	}

	if _, err := runGit(ctx, opts.GitBin, repoDir, env, 15*time.Second, "config", "user.name", "infra-node"); err != nil {
		return MirrorResult{}, err
	}
	if _, err := runGit(ctx, opts.GitBin, repoDir, env, 15*time.Second, "config", "user.email", "infra-node@localhost"); err != nil {
		return MirrorResult{}, err
	}
	if _, err := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second, "add", "-A"); err != nil {
		return MirrorResult{}, err
	}
	statusOut, err := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second, "status", "--porcelain")
	if err != nil {
		return MirrorResult{}, err
	}
	if strings.TrimSpace(statusOut) == "" {
		headSHA, _ := runGit(ctx, opts.GitBin, repoDir, env, 15*time.Second, "rev-parse", "HEAD")
		return MirrorResult{CommitSHA: headSHA, Changed: false, FileCount: written}, nil
	}

	msg := strings.TrimSpace(opts.CommitMessage)
	if msg == "" {
		msg = "infra-node audit snapshot"
	}
	if _, err := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second, "commit", "-m", msg); err != nil {
		return MirrorResult{}, err
	}
	if _, err := runGit(ctx, opts.GitBin, repoDir, env, 2*time.Minute, "push", "-u", "origin", branch); err != nil {
		return MirrorResult{}, err
	}
	headSHA, err := runGit(ctx, opts.GitBin, repoDir, env, 15*time.Second, "rev-parse", "HEAD")
	if err != nil {
		return MirrorResult{}, err
	}
	return MirrorResult{
		CommitSHA: headSHA,
		Changed:   true,
		FileCount: written,
	}, nil
}

// PullOptions configures an inbound GitOps file fetch at a pinned branch/tag/SHA.
type PullOptions struct {
	GitBin          string
	DataDir         string
	RepoURL         string
	Ref             string
	FilePath        string
	KnownHosts      string
	IncludeRepoTree bool
	ValidateFunc    func(repoRoot, content string) error
}

// PullResult returns the verified file content, resolved commit SHA, and optional repo assets.
type PullResult struct {
	Content   string            `json:"content"`
	CommitSHA string            `json:"commit_sha"`
	RepoFiles map[string][]byte `json:"-"`
}

// PullSource fetches FilePath at Ref from RepoURL, enforces symlink & path
// confinement, and returns both raw file content and resolved commit SHA.
func PullSource(ctx context.Context, opts PullOptions) (PullResult, error) {
	repoURL, err := ValidateRepoURL(opts.RepoURL)
	if err != nil {
		return PullResult{}, err
	}
	ref, err := ValidateRef(opts.Ref)
	if err != nil {
		return PullResult{}, err
	}
	safePath, err := CleanRepoFilePath(opts.FilePath)
	if err != nil {
		return PullResult{}, err
	}
	env, cleanupEnv, err := prepareGitEnv(opts.DataDir, repoURL, opts.KnownHosts)
	if err != nil {
		return PullResult{}, err
	}
	defer cleanupEnv()

	workDir, err := os.MkdirTemp("", "infra-node-gitops-pull-*")
	if err != nil {
		return PullResult{}, fmt.Errorf("create temp git directory: %w", err)
	}
	defer os.RemoveAll(workDir)

	repoDir := filepath.Join(workDir, "repo")
	if _, err := runGit(ctx, opts.GitBin, workDir, env, 2*time.Minute,
		"clone", "--no-checkout", repoURL, repoDir); err != nil {
		return PullResult{}, err
	}

	// Resolve ref to a commit SHA (direct SHA/tag -> origin/<branch> -> explicit fetch).
	commitSHA, err := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		if c2, err2 := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second, "rev-parse", "--verify", "refs/remotes/origin/"+ref+"^{commit}"); err2 == nil {
			commitSHA = c2
		} else {
			if _, err3 := runGit(ctx, opts.GitBin, repoDir, env, time.Minute, "fetch", "origin", ref); err3 != nil {
				return PullResult{}, fmt.Errorf("resolve ref %q: %w", ref, err)
			}
			c3, err4 := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second, "rev-parse", "--verify", "FETCH_HEAD^{commit}")
			if err4 != nil {
				return PullResult{}, fmt.Errorf("resolve ref %q: %w", ref, err4)
			}
			commitSHA = c3
		}
	}

	checkoutTarget := safePath
	if opts.IncludeRepoTree {
		checkoutTarget = "."
	}
	if _, err := runGit(ctx, opts.GitBin, repoDir, env, 30*time.Second,
		"checkout", commitSHA, "--", checkoutTarget); err != nil {
		return PullResult{}, fmt.Errorf("file %q at ref %q: %w", safePath, ref, err)
	}

	// Verify target path resolves cleanly inside repoDir and is a regular file (no symlink escape).
	rootReal, err := filepath.EvalSymlinks(repoDir)
	if err != nil {
		return PullResult{}, err
	}
	target := filepath.Join(repoDir, filepath.FromSlash(safePath))
	lstat, err := os.Lstat(target)
	if err != nil {
		return PullResult{}, fmt.Errorf("stat checked-out file %q: %w", safePath, err)
	}
	if lstat.Mode()&os.ModeSymlink != 0 || !lstat.Mode().IsRegular() {
		return PullResult{}, fmt.Errorf("refusing non-regular or symlinked file %q", safePath)
	}
	targetReal, err := filepath.EvalSymlinks(target)
	if err != nil {
		return PullResult{}, err
	}
	relReal, err := filepath.Rel(rootReal, targetReal)
	if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) {
		return PullResult{}, fmt.Errorf("file %q escapes repository root", safePath)
	}
	if lstat.Size() > maxPullFileBytes {
		return PullResult{}, fmt.Errorf("file %q exceeds %d byte limit", safePath, maxPullFileBytes)
	}
	data, err := os.ReadFile(targetReal)
	if err != nil {
		return PullResult{}, err
	}
	if opts.ValidateFunc != nil {
		if verr := opts.ValidateFunc(rootReal, string(data)); verr != nil {
			return PullResult{CommitSHA: commitSHA}, verr
		}
	}

	var repoFiles map[string][]byte
	if opts.IncludeRepoTree {
		repoFiles = map[string][]byte{}
		var totalBytes int64
		walkErr := filepath.WalkDir(repoDir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			relOS, rerr := filepath.Rel(repoDir, p)
			if rerr != nil {
				return rerr
			}
			rel := filepath.ToSlash(relOS)
			if rel == "." {
				return nil
			}
			if rel == ".git" || strings.HasPrefix(rel, ".git/") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("repository contains unsupported symlink %q", rel)
			}
			if d.IsDir() {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil {
				return ierr
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			if len(repoFiles) >= maxPullRepoFiles {
				return fmt.Errorf("repository exceeds maximum %d files", maxPullRepoFiles)
			}
			if info.Size() > maxPullFileBytes {
				return fmt.Errorf("repository file %q exceeds %d byte limit", rel, maxPullFileBytes)
			}
			totalBytes += info.Size()
			if totalBytes > maxPullRepoBytes {
				return fmt.Errorf("repository exceeds maximum %d byte sync size", maxPullRepoBytes)
			}
			body, rerr := os.ReadFile(p) // #nosec G122,G304 -- WalkDir skips symlinks and reads regular files under checked-out workDir
			if rerr != nil {
				return rerr
			}
			repoFiles[rel] = body
			return nil
		})
		if walkErr != nil {
			return PullResult{CommitSHA: commitSHA}, walkErr
		}
	}

	return PullResult{
		Content:   string(data),
		CommitSHA: commitSHA,
		RepoFiles: repoFiles,
	}, nil
}
