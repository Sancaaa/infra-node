package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrGitSourceNameTaken is returned when creating or renaming a git source with an existing name.
var ErrGitSourceNameTaken = errors.New("Another Git source already has that name.")

// StateBackendConfig stores non-secret Cloudflare R2 / S3 remote state settings.
// Credentials live separately in <data>/secrets/r2-backend.json (mode 0600).
type StateBackendConfig struct {
	Enabled     bool   `json:"enabled"`
	Provider    string `json:"provider"`
	Endpoint    string `json:"endpoint"`
	Bucket      string `json:"bucket"`
	Region      string `json:"region"`
	Prefix      string `json:"prefix"`
	UseLockfile bool   `json:"use_lockfile"`
	MigratedAt  int64  `json:"migrated_at,omitempty"`
	UpdatedAt   int64  `json:"updated_at,omitempty"`
}

// GetStateBackendConfig returns the singleton R2/S3 backend configuration, or sensible defaults.
func GetStateBackendConfig(db *sql.DB) (StateBackendConfig, error) {
	cfg := StateBackendConfig{
		Provider:    "r2",
		Region:      "auto",
		Prefix:      "infra-node",
		UseLockfile: true,
	}
	var enabled, useLock int
	err := db.QueryRow(`SELECT enabled, provider, endpoint, bucket, region, prefix, use_lockfile, migrated_at, updated_at
		FROM state_backend_config WHERE id = 1`).
		Scan(&enabled, &cfg.Provider, &cfg.Endpoint, &cfg.Bucket, &cfg.Region, &cfg.Prefix, &useLock, &cfg.MigratedAt, &cfg.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return StateBackendConfig{}, fmt.Errorf("read state backend config: %w", err)
	}
	cfg.Enabled = enabled == 1
	cfg.UseLockfile = useLock == 1
	if cfg.Provider == "" {
		cfg.Provider = "r2"
	}
	if cfg.Region == "" {
		cfg.Region = "auto"
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "infra-node"
	}
	return cfg, nil
}

// SaveStateBackendConfig writes the singleton state backend configuration.
func SaveStateBackendConfig(db *sql.DB, cfg StateBackendConfig, now time.Time) (StateBackendConfig, error) {
	if strings.TrimSpace(cfg.Provider) == "" {
		cfg.Provider = "r2"
	}
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = "auto"
	}
	cfg.Prefix = strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	if cfg.Prefix == "" {
		cfg.Prefix = "infra-node"
	}
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	cfg.UpdatedAt = now.Unix()

	enabled := 0
	if cfg.Enabled {
		enabled = 1
	}
	useLock := 0
	if cfg.UseLockfile {
		useLock = 1
	}
	_, err := db.Exec(`INSERT INTO state_backend_config
		(id, enabled, provider, endpoint, bucket, region, prefix, use_lockfile, migrated_at, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			provider = excluded.provider,
			endpoint = excluded.endpoint,
			bucket = excluded.bucket,
			region = excluded.region,
			prefix = excluded.prefix,
			use_lockfile = excluded.use_lockfile,
			migrated_at = CASE WHEN excluded.migrated_at > 0 THEN excluded.migrated_at ELSE state_backend_config.migrated_at END,
			updated_at = excluded.updated_at`,
		enabled, cfg.Provider, cfg.Endpoint, cfg.Bucket, cfg.Region, cfg.Prefix, useLock, cfg.MigratedAt, cfg.UpdatedAt)
	if err != nil {
		return StateBackendConfig{}, fmt.Errorf("save state backend config: %w", err)
	}
	return GetStateBackendConfig(db)
}

// MarkStateMigrated records when local Terraform state was migrated to remote storage.
func MarkStateMigrated(db *sql.DB, now time.Time) error {
	ts := now.Unix()
	_, err := db.Exec(`UPDATE state_backend_config SET migrated_at = ?, updated_at = ? WHERE id = 1`, ts, ts)
	if err != nil {
		return fmt.Errorf("mark state migrated: %w", err)
	}
	return nil
}

// GitSyncConfig stores outbound GitOps mirror configuration.
// The SSH deploy key lives write-only in <data>/secrets/git_deploy_key (mode 0600).
type GitSyncConfig struct {
	Enabled    bool   `json:"enabled"`
	RepoURL    string `json:"repo_url"`
	Branch     string `json:"branch"`
	KnownHosts string `json:"known_hosts"`
	AutoPush   bool   `json:"auto_push"`
	LastCommit string `json:"last_commit,omitempty"`
	LastSyncAt int64  `json:"last_sync_at,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
}

// GetGitSyncConfig returns the outbound GitOps mirror settings.
func GetGitSyncConfig(db *sql.DB) (GitSyncConfig, error) {
	cfg := GitSyncConfig{
		Branch:   "main",
		AutoPush: true,
	}
	var enabled, autoPush int
	err := db.QueryRow(`SELECT enabled, repo_url, branch, known_hosts, auto_push, last_commit, last_sync_at, last_error, updated_at
		FROM git_sync_config WHERE id = 1`).
		Scan(&enabled, &cfg.RepoURL, &cfg.Branch, &cfg.KnownHosts, &autoPush, &cfg.LastCommit, &cfg.LastSyncAt, &cfg.LastError, &cfg.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return GitSyncConfig{}, fmt.Errorf("read git sync config: %w", err)
	}
	cfg.Enabled = enabled == 1
	cfg.AutoPush = autoPush == 1
	if cfg.Branch == "" {
		cfg.Branch = "main"
	}
	return cfg, nil
}

// SaveGitSyncConfig persists outbound GitOps mirror settings.
func SaveGitSyncConfig(db *sql.DB, cfg GitSyncConfig, now time.Time) (GitSyncConfig, error) {
	cfg.RepoURL = strings.TrimSpace(cfg.RepoURL)
	cfg.Branch = strings.TrimSpace(cfg.Branch)
	if cfg.Branch == "" {
		cfg.Branch = "main"
	}
	cfg.KnownHosts = strings.TrimSpace(cfg.KnownHosts)
	cfg.UpdatedAt = now.Unix()
	enabled, autoPush := 0, 0
	if cfg.Enabled {
		enabled = 1
	}
	if cfg.AutoPush {
		autoPush = 1
	}
	_, err := db.Exec(`INSERT INTO git_sync_config
		(id, enabled, repo_url, branch, known_hosts, auto_push, last_commit, last_sync_at, last_error, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, '', 0, '', ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			repo_url = excluded.repo_url,
			branch = excluded.branch,
			known_hosts = excluded.known_hosts,
			auto_push = excluded.auto_push,
			updated_at = excluded.updated_at`,
		enabled, cfg.RepoURL, cfg.Branch, cfg.KnownHosts, autoPush, cfg.UpdatedAt)
	if err != nil {
		return GitSyncConfig{}, fmt.Errorf("save git sync config: %w", err)
	}
	return GetGitSyncConfig(db)
}

// UpdateGitSyncStatus records the latest outbound GitOps commit/error status.
func UpdateGitSyncStatus(db *sql.DB, commit, errMsg string, now time.Time) error {
	ts := now.Unix()
	_, err := db.Exec(`UPDATE git_sync_config SET last_commit = CASE WHEN ? != '' THEN ? ELSE last_commit END, last_sync_at = ?, last_error = ?, updated_at = ? WHERE id = 1`,
		commit, commit, ts, errMsg, ts)
	if err != nil {
		return fmt.Errorf("update git sync status: %w", err)
	}
	return nil
}

// GitSource represents a custom playbook or Terraform stack pulled from a Git repository.
type GitSource struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"` // "playbook" | "stack"
	TargetName   string `json:"target_name"`
	ProviderKind string `json:"provider_kind"`
	TargetID     int64  `json:"target_id"`
	Environment  string `json:"environment"`
	RepoURL      string `json:"repo_url"`
	Ref          string `json:"ref"`
	FilePath     string `json:"file_path"`
	KnownHosts   string `json:"known_hosts"`
	LastCommit   string `json:"last_commit,omitempty"`
	LastSyncAt   int64  `json:"last_sync_at,omitempty"`
	LastError    string `json:"last_error,omitempty"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

const gitSourceCols = `id, name, kind, target_name, provider_kind, target_id, environment, repo_url, ref, file_path, known_hosts, last_commit, last_sync_at, last_error, created_at, updated_at`

func scanGitSource(s hostScanner) (GitSource, error) {
	var g GitSource
	err := s.Scan(&g.ID, &g.Name, &g.Kind, &g.TargetName, &g.ProviderKind, &g.TargetID, &g.Environment,
		&g.RepoURL, &g.Ref, &g.FilePath, &g.KnownHosts, &g.LastCommit, &g.LastSyncAt, &g.LastError,
		&g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return GitSource{}, err
	}
	return g, nil
}

// ListGitSources lists all registered inbound GitOps sources ordered by name.
func ListGitSources(db *sql.DB) ([]GitSource, error) {
	rows, err := db.Query(`SELECT ` + gitSourceCols + ` FROM git_sources ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("list git sources: %w", err)
	}
	defer rows.Close()
	out := []GitSource{}
	for rows.Next() {
		g, err := scanGitSource(rows)
		if err != nil {
			return nil, fmt.Errorf("read git source: %w", err)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetGitSource returns one inbound GitOps source by ID.
func GetGitSource(db *sql.DB, id int64) (GitSource, error) {
	g, err := scanGitSource(db.QueryRow(`SELECT `+gitSourceCols+` FROM git_sources WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return GitSource{}, ErrNotFound
	}
	if err != nil {
		return GitSource{}, fmt.Errorf("read git source: %w", err)
	}
	return g, nil
}

// CreateGitSource creates a new inbound GitOps source.
func CreateGitSource(db *sql.DB, g GitSource, now time.Time) (GitSource, error) {
	if g.Kind != "playbook" && g.Kind != "stack" {
		return GitSource{}, fmt.Errorf("git source kind must be playbook or stack")
	}
	if g.Environment == "" {
		g.Environment = EnvProd
	}
	if !ValidEnvironment(g.Environment) {
		return GitSource{}, ErrInvalidEnvironment
	}
	if g.ProviderKind == "" {
		g.ProviderKind = "proxmox"
	}
	ts := now.Unix()
	res, err := db.Exec(`INSERT INTO git_sources
		(name, kind, target_name, provider_kind, target_id, environment, repo_url, ref, file_path, known_hosts, last_commit, last_sync_at, last_error, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', ?, ?)`,
		strings.TrimSpace(g.Name), g.Kind, strings.TrimSpace(g.TargetName), g.ProviderKind, g.TargetID, g.Environment,
		strings.TrimSpace(g.RepoURL), strings.TrimSpace(g.Ref), strings.TrimSpace(g.FilePath), strings.TrimSpace(g.KnownHosts), ts, ts)
	if isUniqueViolation(err) {
		return GitSource{}, ErrGitSourceNameTaken
	}
	if err != nil {
		return GitSource{}, fmt.Errorf("create git source: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return GitSource{}, err
	}
	return GetGitSource(db, id)
}

// UpdateGitSourceStatus updates last_commit, last_sync_at, and last_error after a sync attempt.
func UpdateGitSourceStatus(db *sql.DB, id int64, commit, errMsg string, now time.Time) error {
	ts := now.Unix()
	res, err := db.Exec(`UPDATE git_sources SET
		last_commit = CASE WHEN ? != '' THEN ? ELSE last_commit END,
		last_sync_at = ?, last_error = ?, updated_at = ?
		WHERE id = ?`, commit, commit, ts, errMsg, ts, id)
	if err != nil {
		return fmt.Errorf("update git source status: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteGitSource deletes an inbound GitOps source.
func DeleteGitSource(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM git_sources WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete git source: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
