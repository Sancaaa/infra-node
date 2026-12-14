package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"infra-node/internal/backup"
	"infra-node/internal/run"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

func (s *Server) getR2Client(ctx context.Context, cfg tf.R2BackendConfig, sec tf.R2Secrets) (backup.R2ObjectClient, error) {
	if s.r2ClientFn != nil {
		return s.r2ClientFn(ctx, cfg, sec)
	}
	return tf.NewR2S3Client(ctx, cfg.Endpoint, cfg.Region, sec)
}

func (s *Server) testR2Backend(ctx context.Context, cfg tf.R2BackendConfig, sec tf.R2Secrets) error {
	if s.r2TestFn != nil {
		return s.r2TestFn(ctx, cfg, sec)
	}
	return tf.TestR2Connection(ctx, cfg, sec)
}

func (s *Server) getR2Settings(w http.ResponseWriter, r *http.Request, _ store.User) {
	cfg, err := store.GetStateBackendConfig(s.db)
	if err != nil {
		serverError(w, "read R2 settings", err)
		return
	}
	hasCreds := false
	if s.remote != nil {
		hasCreds = tf.HasR2Secrets(tf.R2SecretPath(s.remote.DataDir()))
	}
	settingsMap, _ := store.GetSettings(s.db, "backup_")
	autoHours, _ := strconv.Atoi(settingsMap["backup_auto_hours"])
	lastAt, _ := strconv.ParseInt(settingsMap["backup_last_at"], 10, 64)

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":              cfg.Enabled,
		"provider":             cfg.Provider,
		"endpoint":             cfg.Endpoint,
		"bucket":               cfg.Bucket,
		"region":               cfg.Region,
		"prefix":               cfg.Prefix,
		"use_lockfile":         cfg.UseLockfile,
		"has_credentials":      hasCreds,
		"migrated_at":          cfg.MigratedAt,
		"updated_at":           cfg.UpdatedAt,
		"backup_age_recipient": settingsMap["backup_age_recipient"],
		"backup_auto_hours":    autoHours,
		"backup_last_at":       lastAt,
		"backup_last_error":    settingsMap["backup_last_error"],
		"backup_last_key":      settingsMap["backup_last_key"],
	})
}

func (s *Server) saveR2Settings(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Enabled            bool   `json:"enabled"`
		Endpoint           string `json:"endpoint"`
		Bucket             string `json:"bucket"`
		Region             string `json:"region"`
		Prefix             string `json:"prefix"`
		UseLockfile        bool   `json:"use_lockfile"`
		AccessKeyID        string `json:"access_key_id"`
		SecretAccessKey    string `json:"secret_access_key"`
		BackupAgeRecipient string `json:"backup_age_recipient"`
		BackupAutoHours    int    `json:"backup_auto_hours"`
	}
	if !readJSON(w, r, &req) {
		return
	}

	recip := strings.TrimSpace(req.BackupAgeRecipient)
	if recip != "" {
		normalized := strings.ReplaceAll(recip, ",", "\n")
		if _, err := age.ParseRecipients(strings.NewReader(normalized)); err != nil { //nolint:staticcheck // accept both X25519 (age1) and post-quantum (age1pq1) recipients
			writeError(w, http.StatusBadRequest, "Invalid age public recipient (expected age1...): "+err.Error())
			return
		}
	}
	if req.BackupAutoHours < 0 || req.BackupAutoHours > 720 {
		writeError(w, http.StatusBadRequest, "Scheduled backup interval must be between 0 (disabled) and 720 hours.")
		return
	}

	secPath := ""
	if s.remote != nil {
		secPath = tf.R2SecretPath(s.remote.DataDir())
	}
	ak := strings.TrimSpace(req.AccessKeyID)
	sk := strings.TrimSpace(req.SecretAccessKey)
	if (ak != "" && sk == "") || (ak == "" && sk != "") {
		writeError(w, http.StatusBadRequest, "Enter both R2 Access Key ID and R2 Secret Access Key together.")
		return
	}

	tfCfg := tf.R2BackendConfig{
		Enabled:     req.Enabled,
		Endpoint:    req.Endpoint,
		Bucket:      req.Bucket,
		Region:      req.Region,
		Prefix:      req.Prefix,
		UseLockfile: req.UseLockfile,
	}
	if req.Enabled || strings.TrimSpace(req.Endpoint) != "" || strings.TrimSpace(req.Bucket) != "" {
		var verr error
		tfCfg, verr = tf.ValidateR2Config(tfCfg)
		if verr != nil {
			writeError(w, http.StatusBadRequest, verr.Error())
			return
		}
	}
	if req.Enabled && ak == "" && (secPath == "" || !tf.HasR2Secrets(secPath)) {
		writeError(w, http.StatusBadRequest, "Save R2 Access Key ID and Secret Access Key before enabling R2.")
		return
	}

	if ak != "" && secPath != "" {
		if err := tf.SaveR2Secrets(secPath, tf.R2Secrets{AccessKeyID: ak, SecretAccessKey: sk}); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	saved, err := store.SaveStateBackendConfig(s.db, store.StateBackendConfig{
		Enabled:     tfCfg.Enabled,
		Provider:    "r2",
		Endpoint:    tfCfg.Endpoint,
		Bucket:      tfCfg.Bucket,
		Region:      tfCfg.Region,
		Prefix:      tfCfg.Prefix,
		UseLockfile: tfCfg.UseLockfile,
	}, s.clock())
	if err != nil {
		serverError(w, "save R2 config", err)
		return
	}
	if err := store.SetSetting(s.db, "backup_age_recipient", recip); err != nil {
		serverError(w, "save backup recipient", err)
		return
	}
	if err := store.SetSetting(s.db, "backup_auto_hours", strconv.Itoa(req.BackupAutoHours)); err != nil {
		serverError(w, "save backup schedule", err)
		return
	}

	s.record(r, me, "r2.config.save", saved.Bucket, store.ResultOK, fmt.Sprintf("enabled=%t prefix=%s", saved.Enabled, saved.Prefix))
	s.getR2Settings(w, r, me)
}

func (s *Server) deleteR2Settings(w http.ResponseWriter, r *http.Request, me store.User) {
	if s.remote != nil {
		_ = tf.DeleteR2Secrets(tf.R2SecretPath(s.remote.DataDir()))
	}
	if _, err := store.SaveStateBackendConfig(s.db, store.StateBackendConfig{
		Enabled:     false,
		Provider:    "r2",
		Region:      "auto",
		Prefix:      "infra-node",
		UseLockfile: true,
	}, s.clock()); err != nil {
		serverError(w, "clear R2 config", err)
		return
	}
	s.record(r, me, "r2.config.clear", "r2", store.ResultOK, "credentials removed")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resolveR2ConfigAndSecrets(reqEndpoint, reqBucket, reqRegion, reqPrefix, reqAK, reqSK string) (tf.R2BackendConfig, tf.R2Secrets, error) {
	saved, err := store.GetStateBackendConfig(s.db)
	if err != nil {
		return tf.R2BackendConfig{}, tf.R2Secrets{}, err
	}
	cfg := toTFR2Config(saved)
	if strings.TrimSpace(reqEndpoint) != "" {
		cfg.Endpoint = reqEndpoint
	}
	if strings.TrimSpace(reqBucket) != "" {
		cfg.Bucket = reqBucket
	}
	if strings.TrimSpace(reqRegion) != "" {
		cfg.Region = reqRegion
	}
	if strings.TrimSpace(reqPrefix) != "" {
		cfg.Prefix = reqPrefix
	}
	cfg, err = tf.ValidateR2Config(cfg)
	if err != nil {
		return tf.R2BackendConfig{}, tf.R2Secrets{}, err
	}

	sec := tf.R2Secrets{
		AccessKeyID:     strings.TrimSpace(reqAK),
		SecretAccessKey: strings.TrimSpace(reqSK),
	}
	if sec.AccessKeyID == "" && sec.SecretAccessKey == "" && s.remote != nil {
		diskSec, err := tf.LoadR2Secrets(tf.R2SecretPath(s.remote.DataDir()))
		if err != nil {
			return cfg, sec, errors.New("R2 Access Key ID and Secret Access Key are required.")
		}
		sec = diskSec
	} else if sec.AccessKeyID == "" || sec.SecretAccessKey == "" {
		return cfg, sec, errors.New("Enter both R2 Access Key ID and Secret Access Key.")
	}
	return cfg, sec, nil
}

func (s *Server) testR2Settings(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Endpoint        string `json:"endpoint"`
		Bucket          string `json:"bucket"`
		Region          string `json:"region"`
		Prefix          string `json:"prefix"`
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	cfg, sec, err := s.resolveR2ConfigAndSecrets(req.Endpoint, req.Bucket, req.Region, req.Prefix, req.AccessKeyID, req.SecretAccessKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.testR2Backend(ctx, cfg, sec); err != nil {
		secrets := append(s.streamSecrets(), sec.AccessKeyID, sec.SecretAccessKey)
		msg := scrubSecrets(err.Error(), secrets)
		s.record(r, me, "r2.test", cfg.Bucket, store.ResultFailed, firstLine(msg))
		writeError(w, http.StatusBadGateway, msg)
		return
	}
	s.record(r, me, "r2.test", cfg.Bucket, store.ResultOK, "HeadBucket succeeded")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": fmt.Sprintf("Connected to Cloudflare R2 bucket %q.", cfg.Bucket),
	})
}

type migrateWorkspace struct {
	Label  string
	Runner tf.Runner
}

func (s *Server) collectConfiguredWorkspaces() []migrateWorkspace {
	if s.remote == nil {
		return nil
	}
	var out []migrateWorkspace
	if targets, err := store.ListProxmoxTargets(s.db); err == nil {
		for _, t := range targets {
			r := s.runnerForTarget(t.ID)
			if _, err := os.Stat(r.Dir); err == nil {
				out = append(out, migrateWorkspace{Label: "proxmox/" + t.Name, Runner: r})
			}
		}
	}
	if pts, err := store.ListProviderTargets(s.db, ""); err == nil {
		for _, pt := range pts {
			switch pt.Kind {
			case tf.ProviderCloudflare:
				r := s.dnsRunnerForTarget(pt.ID)
				if _, err := os.Stat(r.Dir); err == nil {
					out = append(out, migrateWorkspace{Label: "cloudflare/" + pt.Name, Runner: r})
				}
			case tf.ProviderAWS:
				r := s.awsRunnerForTarget(pt.ID)
				if _, err := os.Stat(r.Dir); err == nil {
					out = append(out, migrateWorkspace{Label: "aws/" + pt.Name, Runner: r})
				}
			}
		}
	}
	if stacks, err := store.ListStacks(s.db); err == nil {
		for _, st := range stacks {
			r := s.runnerForStack(st)
			if _, err := os.Stat(r.Dir); err == nil {
				out = append(out, migrateWorkspace{Label: "stack/" + st.Name, Runner: r})
			}
		}
	}
	return out
}

func (s *Server) migrateStateToR2(w http.ResponseWriter, r *http.Request, me store.User) {
	cfg, err := store.GetStateBackendConfig(s.db)
	if err != nil {
		serverError(w, "read R2 config", err)
		return
	}
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "Enable Cloudflare R2 remote state and save settings before migrating local state.")
		return
	}
	if s.remote == nil || !tf.HasR2Secrets(tf.R2SecretPath(s.remote.DataDir())) {
		writeError(w, http.StatusBadRequest, "Save R2 credentials before migrating local state.")
		return
	}

	unlock, lerr := s.lockMgr.Acquire(r.Context(), "r2.migrate", "terraform workspaces", me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Canceled while waiting for Terraform worker lock.")
		return
	}
	defer unlock()

	workspaces := s.collectConfiguredWorkspaces()
	type wsResult struct {
		Workspace string `json:"workspace"`
		Status    string `json:"status"`
		Backup    string `json:"backup,omitempty"`
		Error     string `json:"error,omitempty"`
	}
	results := make([]wsResult, 0, len(workspaces))
	var allCmds []run.Shown
	failures := 0

	for _, ws := range workspaces {
		bname, berr := tf.BackupState(ws.Runner.Dir, s.clock())
		if berr != nil {
			failures++
			results = append(results, wsResult{Workspace: ws.Label, Status: "failed", Error: berr.Error()})
			continue
		}
		cmds, status, msg, detail := s.ensureRunnerInitialized(ws.Runner, true)
		allCmds = append(allCmds, cmds...)
		if status != 0 {
			failures++
			errText := firstNonEmpty(msg, detail)
			results = append(results, wsResult{Workspace: ws.Label, Status: "failed", Backup: bname, Error: errText})
			continue
		}
		results = append(results, wsResult{Workspace: ws.Label, Status: "migrated", Backup: bname})
	}

	if failures > 0 {
		s.record(r, me, "r2.state.migrate", cfg.Bucket, store.ResultFailed, fmt.Sprintf("%d of %d workspaces failed", failures, len(workspaces)))
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":    fmt.Sprintf("State migration completed with %d failure(s).", failures),
			"results":  results,
			"commands": allCmds,
		})
		return
	}

	_ = store.MarkStateMigrated(s.db, s.clock())
	s.record(r, me, "r2.state.migrate", cfg.Bucket, store.ResultOK, fmt.Sprintf("%d workspace(s) migrated", len(results)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"results":  results,
		"commands": allCmds,
		"message":  fmt.Sprintf("Migrated %d workspace(s) to Cloudflare R2 (%s).", len(results), cfg.Bucket),
	})
}

func (s *Server) executeOffsiteBackup(ctx context.Context, passphrase string) (backup.SnapshotResult, string, error) {
	if s.remote == nil {
		return backup.SnapshotResult{}, "", errors.New("data directory is not initialized")
	}
	settingsMap, _ := store.GetSettings(s.db, "backup_")
	recip := strings.TrimSpace(settingsMap["backup_age_recipient"])
	if recip == "" && strings.TrimSpace(passphrase) == "" {
		return backup.SnapshotResult{}, "", errors.New("Enter a one-time encryption passphrase or configure an Age Public Recipient in Settings.")
	}
	if recip == "" && len(passphrase) < 12 {
		return backup.SnapshotResult{}, "", errors.New("Backup passphrase must be at least 12 characters.")
	}

	r2Cfg, _, secErr := s.resolveR2ConfigAndSecrets("", "", "", "", "", "")
	if secErr != nil {
		return backup.SnapshotResult{}, "", secErr
	}
	sec, err := tf.LoadR2Secrets(tf.R2SecretPath(s.remote.DataDir()))
	if err != nil {
		return backup.SnapshotResult{}, "", err
	}
	client, err := s.getR2Client(ctx, r2Cfg, sec)
	if err != nil {
		return backup.SnapshotResult{}, "", err
	}

	snap, err := backup.CreateSnapshot(ctx, s.db, s.remote.DataDir(), backup.SnapshotOptions{
		Recipient:  recip,
		Passphrase: passphrase,
		Now:        s.clock(),
	})
	if err != nil {
		_ = store.SetSetting(s.db, "backup_last_error", err.Error())
		return backup.SnapshotResult{}, "", err
	}
	defer os.Remove(snap.Path)

	objKey := backup.BackupPrefix(r2Cfg.Prefix) + "/" + snap.Filename
	if err := backup.UploadToR2(ctx, client, r2Cfg.Bucket, objKey, snap.Path); err != nil {
		secrets := append(s.streamSecrets(), passphrase)
		cleanErr := scrubSecrets(err.Error(), secrets)
		_ = store.SetSetting(s.db, "backup_last_error", cleanErr)
		return backup.SnapshotResult{}, "", errors.New(cleanErr)
	}
	_ = store.SetSetting(s.db, "backup_last_at", fmt.Sprintf("%d", s.clock().Unix()))
	_ = store.SetSetting(s.db, "backup_last_error", "")
	_ = store.SetSetting(s.db, "backup_last_key", objKey)
	return snap, objKey, nil
}

func (s *Server) runOffsiteBackup(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if r.ContentLength > 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	snap, key, err := s.executeOffsiteBackup(ctx, req.Passphrase)
	if err != nil {
		s.record(r, me, "backup.run", "r2", store.ResultFailed, firstLine(err.Error()))
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "upload") || strings.Contains(err.Error(), "R2") {
			status = http.StatusBadGateway
		}
		writeError(w, status, err.Error())
		return
	}
	s.record(r, me, "backup.run", key, store.ResultOK, fmt.Sprintf("%d files (%d bytes)", snap.FileCount, snap.SizeBytes))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"key":        key,
		"filename":   snap.Filename,
		"file_count": snap.FileCount,
		"size_bytes": snap.SizeBytes,
	})
}

func (s *Server) listR2Backups(w http.ResponseWriter, r *http.Request, _ store.User) {
	cfg, sec, err := s.resolveR2ConfigAndSecrets("", "", "", "", "", "")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false, "backups": []backup.BackupObject{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	client, err := s.getR2Client(ctx, cfg, sec)
	if err != nil {
		writeError(w, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	list, err := backup.ListR2Backups(ctx, client, cfg.Bucket, cfg.Prefix)
	if err != nil {
		writeError(w, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": true,
		"bucket":     cfg.Bucket,
		"backups":    list,
	})
}

func (s *Server) maybeRunScheduledBackup(ctx context.Context) {
	if s.remote == nil || s.db == nil {
		return
	}
	settingsMap, err := store.GetSettings(s.db, "backup_")
	if err != nil {
		return
	}
	hours, _ := strconv.Atoi(settingsMap["backup_auto_hours"])
	recip := strings.TrimSpace(settingsMap["backup_age_recipient"])
	if hours <= 0 || recip == "" {
		return
	}
	lastAt, _ := strconv.ParseInt(settingsMap["backup_last_at"], 10, 64)
	if lastAt > 0 && time.Since(time.Unix(lastAt, 0)) < time.Duration(hours)*time.Hour {
		return
	}
	if _, _, err := s.resolveR2ConfigAndSecrets("", "", "", "", "", ""); err != nil {
		return
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if _, key, err := s.executeOffsiteBackup(runCtx, ""); err != nil {
		slog.Warn("scheduled off-site backup failed", "err", err)
	} else {
		slog.Info("scheduled off-site backup uploaded", "key", key)
	}
}

// Keep unused encoding/json reference avoided if none used directly.
var _ = json.Marshal
