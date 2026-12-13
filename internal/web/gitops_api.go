package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/ansible"
	"infra-node/internal/gitops"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

var validGitSourceNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

var gitOpsAutoPushActions = map[string]bool{
	"host.add":          true,
	"host.edit":         true,
	"host.remove":       true,
	"group.create":      true,
	"group.edit":        true,
	"group.rename":      true,
	"group.delete":      true,
	"group.hosts":       true,
	"group.vars":        true,
	"host.vars":         true,
	"group.profile":     true,
	"host.profile":      true,
	"secret.set":        true,
	"secret.delete":     true,
	"vault.set":         true,
	"vault.delete":      true,
	"playbook.save":     true,
	"playbook.delete":   true,
	"stack.save":        true,
	"stack.apply":       true,
	"stack.delete":      true,
	"machine.create":    true,
	"machine.edit":      true,
	"machine.resize":    true,
	"machine.remove":    true,
	"machine.cancel":    true,
	"terraform.apply":   true,
	"machine.adopt":     true,
	"terraform.restore": true,
	"dns.create":        true,
	"dns.edit":          true,
	"dns.remove":        true,
	"dns.cancel":        true,
	"dns.apply":         true,
	"dns.restore":       true,
	"aws.ec2.create":    true,
	"aws.ec2.edit":      true,
	"aws.ec2.remove":    true,
	"aws.ec2.cancel":    true,
	"aws.ec2.apply":     true,
	"aws.ec2.restore":   true,
	"git.source.sync":   true,
}

func (s *Server) getGitSync(w http.ResponseWriter, r *http.Request, _ store.User) {
	cfg, err := store.GetGitSyncConfig(s.db)
	if err != nil {
		serverError(w, "read git sync settings", err)
		return
	}
	hasKey := false
	if s.remote != nil {
		hasKey = gitops.HasDeployKey(s.remote.DataDir())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":         cfg.Enabled,
		"repo_url":        cfg.RepoURL,
		"branch":          cfg.Branch,
		"known_hosts":     cfg.KnownHosts,
		"auto_push":       cfg.AutoPush,
		"has_deploy_key":  hasKey,
		"last_commit":     cfg.LastCommit,
		"last_sync_at":    cfg.LastSyncAt,
		"last_error":      cfg.LastError,
		"updated_at":      cfg.UpdatedAt,
		"ssh_required_ok": !gitops.IsSSHRepo(cfg.RepoURL) || (hasKey && strings.TrimSpace(cfg.KnownHosts) != ""),
	})
}

func (s *Server) saveGitSync(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Enabled    bool   `json:"enabled"`
		RepoURL    string `json:"repo_url"`
		Branch     string `json:"branch"`
		KnownHosts string `json:"known_hosts"`
		AutoPush   bool   `json:"auto_push"`
		DeployKey  string `json:"deploy_key"`
	}
	if !readJSONLimit(w, r, &req, 64*1024) {
		return
	}

	repoURL := strings.TrimSpace(req.RepoURL)
	if req.Enabled || repoURL != "" {
		cleanURL, err := gitops.ValidateRepoURL(repoURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		repoURL = cleanURL
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}
	if _, err := gitops.ValidateRef(branch); err != nil {
		writeError(w, http.StatusBadRequest, "Branch: "+err.Error())
		return
	}

	if strings.TrimSpace(req.DeployKey) != "" && s.remote != nil {
		if err := gitops.SaveDeployKey(s.remote.DataDir(), req.DeployKey); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	knownHosts := strings.TrimSpace(req.KnownHosts)
	if req.Enabled && gitops.IsSSHRepo(repoURL) {
		if s.remote == nil || !gitops.HasDeployKey(s.remote.DataDir()) {
			writeError(w, http.StatusBadRequest, "Paste and save an SSH Deploy Key before enabling an SSH Git repository.")
			return
		}
		if knownHosts == "" {
			writeError(w, http.StatusBadRequest, "Provide pinned SSH known_hosts entries before enabling an SSH Git repository.")
			return
		}
	}

	saved, err := store.SaveGitSyncConfig(s.db, store.GitSyncConfig{
		Enabled:    req.Enabled,
		RepoURL:    repoURL,
		Branch:     branch,
		KnownHosts: knownHosts,
		AutoPush:   req.AutoPush,
	}, s.clock())
	if err != nil {
		serverError(w, "save git sync config", err)
		return
	}
	s.record(r, me, "git.sync.save", saved.RepoURL, store.ResultOK, fmt.Sprintf("enabled=%t branch=%s auto_push=%t", saved.Enabled, saved.Branch, saved.AutoPush))
	s.getGitSync(w, r, me)
}

func (s *Server) deleteGitSync(w http.ResponseWriter, r *http.Request, me store.User) {
	if s.remote != nil {
		_ = gitops.DeleteDeployKey(s.remote.DataDir())
	}
	if _, err := store.SaveGitSyncConfig(s.db, store.GitSyncConfig{
		Enabled:  false,
		Branch:   "main",
		AutoPush: true,
	}, s.clock()); err != nil {
		serverError(w, "clear git sync config", err)
		return
	}
	s.record(r, me, "git.sync.clear", "git", store.ResultOK, "deploy key removed")
	w.WriteHeader(http.StatusNoContent)
}

// buildGitOpsSnapshot renders redacted Ansible & Terraform trees for outbound GitOps mirroring.
// Raw secrets, private keys, vault passwords, and .tfstate files are strictly excluded.
func (s *Server) buildGitOpsSnapshot() (map[string]string, error) {
	files := map[string]string{
		".github/workflows/iac-check.yml": gitops.IACCheckWorkflowYAML,
	}

	// 1. Ansible redacted mirror (inventory, vault placeholders, custom playbooks, library roles).
	playbooks, err := store.AllPlaybooks(s.db)
	if err != nil {
		return nil, err
	}
	ansInput, err := s.buildAnsibleExportInput("infra-node-gitops", playbooks, true)
	if err != nil {
		return nil, err
	}
	ansFiles, err := ansible.ExportBundleFiles(ansInput)
	if err != nil {
		return nil, err
	}
	for k, v := range ansFiles {
		files["ansible/"+k] = v
	}

	// 2. Proxmox Terraform machine blueprints (per target, non-secret HCL + tfvars.example).
	if targets, err := store.ListProxmoxTargets(s.db); err == nil {
		for _, t := range targets {
			machines, err := store.ListMachinesByTarget(s.db, t.ID)
			if err != nil {
				return nil, err
			}
			lxcSpecs, vmSpecs, _ := partitionMachines(machines)
			tfFiles := tf.ExportBundleFiles(tf.ExportInput{
				BundleName:   "proxmox-" + t.Name,
				Endpoint:     t.Endpoint,
				TokenID:      t.TokenID,
				Insecure:     t.Insecure,
				Machines:     lxcSpecs,
				VMs:          vmSpecs,
				CloudConfigs: collectCloudConfigs(machines),
			})
			prefix := fmt.Sprintf("terraform/proxmox/%s/", t.Name)
			for k, v := range tfFiles {
				files[prefix+k] = v
			}
		}
	}

	// 3. Cloudflare DNS & AWS EC2 Terraform templates (HCL only — zero tfvars secrets).
	if pts, err := store.ListProviderTargets(s.db, ""); err == nil {
		for _, pt := range pts {
			switch pt.Kind {
			case tf.ProviderCloudflare:
				recs, err := store.ListDNSRecordsByTarget(s.db, pt.ID)
				if err != nil {
					return nil, err
				}
				recMap := map[string]tf.DNSRecordSpec{}
				for _, r := range recs {
					recMap[r.TFKey] = toDNSRecordSpec(r)
				}
				if rendered, err := tf.RenderDNS(recMap); err == nil {
					for k, v := range rendered {
						if strings.HasSuffix(k, ".tfvars.json") {
							continue
						}
						files[fmt.Sprintf("terraform/cloudflare/%s/%s", pt.Name, k)] = v
					}
				}
			case tf.ProviderAWS:
				if rendered, err := tf.RenderAWS(tf.AWSRenderInput{TargetID: pt.ID}); err == nil {
					for k, v := range rendered {
						if strings.HasSuffix(k, ".tfvars.json") {
							continue
						}
						files[fmt.Sprintf("terraform/aws/%s/%s", pt.Name, k)] = v
					}
				}
			}
		}
	}

	// 4. Custom Terraform Stacks (pure raw HCL + metadata).
	if stacks, err := store.ListStacks(s.db); err == nil {
		for _, st := range stacks {
			prefix := fmt.Sprintf("terraform/stacks/%s/", st.Name)
			files[prefix+"main.tf"] = st.HCLContent
			meta, _ := json.MarshalIndent(map[string]any{
				"name":          st.Name,
				"title":         st.Title,
				"description":   st.Description,
				"provider_kind": st.EffectiveProviderKind(),
				"environment":   st.EffectiveEnvironment(),
			}, "", "  ")
			files[prefix+"stack.json"] = string(append(meta, '\n'))
		}
	}

	return files, nil
}

func (s *Server) runGitOpsMirror(ctx context.Context, reason string) (gitops.MirrorResult, error) {
	s.gitSyncMu.Lock()
	defer s.gitSyncMu.Unlock()

	if s.remote == nil || s.db == nil {
		return gitops.MirrorResult{}, errors.New("server is not initialized")
	}
	cfg, err := store.GetGitSyncConfig(s.db)
	if err != nil {
		return gitops.MirrorResult{}, err
	}
	if strings.TrimSpace(cfg.RepoURL) == "" {
		return gitops.MirrorResult{}, errors.New("Git mirror repository URL is not configured.")
	}
	files, err := s.buildGitOpsSnapshot()
	if err != nil {
		return gitops.MirrorResult{}, err
	}
	msg := "infra-node: " + strings.TrimSpace(reason)
	if strings.TrimSpace(reason) == "" {
		msg = "infra-node: audit snapshot"
	}
	res, err := gitops.PushSnapshot(ctx, gitops.MirrorOptions{
		GitBin:        s.gitBin,
		DataDir:       s.remote.DataDir(),
		RepoURL:       cfg.RepoURL,
		Branch:        cfg.Branch,
		KnownHosts:    cfg.KnownHosts,
		CommitMessage: msg,
		Files:         files,
	})
	if err != nil {
		cleanErr := scrubSecrets(err.Error(), s.streamSecrets())
		_ = store.UpdateGitSyncStatus(s.db, "", cleanErr, s.clock())
		return gitops.MirrorResult{}, errors.New(cleanErr)
	}
	_ = store.UpdateGitSyncStatus(s.db, res.CommitSHA, "", s.clock())
	return res, nil
}

func (s *Server) maybeQueueGitOpsMirror(reason string) {
	if s.db == nil || s.remote == nil {
		return
	}
	cfg, err := store.GetGitSyncConfig(s.db)
	if err != nil || !cfg.Enabled || !cfg.AutoPush || strings.TrimSpace(cfg.RepoURL) == "" {
		return
	}
	s.gitSyncWG.Add(1)
	go func() {
		defer s.gitSyncWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := s.runGitOpsMirror(ctx, reason); err != nil {
			slog.Warn("outbound gitops mirror failed", "reason", reason, "err", err)
		}
	}()
}

func (s *Server) syncGitNow(w http.ResponseWriter, r *http.Request, me store.User) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, err := s.runGitOpsMirror(ctx, "manual snapshot by "+me.Username)
	if err != nil {
		s.record(r, me, "git.sync.push", "git", store.ResultFailed, firstLine(err.Error()))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	detail := "no changes"
	if res.Changed {
		detail = fmt.Sprintf("pushed %s (%d files)", res.CommitSHA, res.FileCount)
	}
	s.record(r, me, "git.sync.push", "git", store.ResultOK, detail)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) listGitSources(w http.ResponseWriter, r *http.Request, _ store.User) {
	list, err := store.ListGitSources(s.db)
	if err != nil {
		serverError(w, "list git sources", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": list})
}

func (s *Server) createGitSource(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Name         string `json:"name"`
		Kind         string `json:"kind"`
		TargetName   string `json:"target_name"`
		ProviderKind string `json:"provider_kind"`
		TargetID     int64  `json:"target_id"`
		Environment  string `json:"environment"`
		RepoURL      string `json:"repo_url"`
		Ref          string `json:"ref"`
		FilePath     string `json:"file_path"`
		KnownHosts   string `json:"known_hosts"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !validGitSourceNameRe.MatchString(name) {
		writeError(w, http.StatusBadRequest, "Source name must start with a letter/digit and use only letters, digits, '.', '_', '-'.")
		return
	}
	if req.Kind != "playbook" && req.Kind != "stack" {
		writeError(w, http.StatusBadRequest, "Kind must be 'playbook' or 'stack'.")
		return
	}
	targetName := strings.TrimSpace(req.TargetName)
	if req.Kind == "playbook" {
		if err := ansible.CheckPlaybookName(targetName); err != nil {
			writeError(w, http.StatusBadRequest, "Playbook target name: "+err.Error())
			return
		}
	} else {
		targetName = strings.ToLower(targetName)
		if err := tf.CheckMachineName(targetName); err != nil {
			writeError(w, http.StatusBadRequest, "Stack target name: "+err.Error())
			return
		}
	}

	provKind := strings.TrimSpace(req.ProviderKind)
	if req.Kind == "stack" {
		var perr error
		provKind, perr = tf.CheckProviderKind(provKind)
		if perr != nil {
			writeError(w, http.StatusBadRequest, perr.Error())
			return
		}
	} else {
		provKind = "proxmox"
	}

	env := strings.TrimSpace(req.Environment)
	if env == "" {
		env = store.EnvProd
	}
	if _, err := store.CheckEnvironment(env); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	repoURL, err := gitops.ValidateRepoURL(req.RepoURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ref, err := gitops.ValidateRef(req.Ref)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	filePath, err := gitops.CleanRepoFilePath(req.FilePath)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kh := strings.TrimSpace(req.KnownHosts)
	if gitops.IsSSHRepo(repoURL) && kh == "" {
		if gsync, gerr := store.GetGitSyncConfig(s.db); gerr == nil && strings.TrimSpace(gsync.KnownHosts) != "" {
			kh = gsync.KnownHosts
		}
	}
	if gitops.IsSSHRepo(repoURL) && (kh == "" || s.remote == nil || !gitops.HasDeployKey(s.remote.DataDir())) {
		writeError(w, http.StatusBadRequest, "SSH repository sources require a saved Git Deploy Key and pinned known_hosts.")
		return
	}

	created, err := store.CreateGitSource(s.db, store.GitSource{
		Name:         name,
		Kind:         req.Kind,
		TargetName:   targetName,
		ProviderKind: provKind,
		TargetID:     req.TargetID,
		Environment:  env,
		RepoURL:      repoURL,
		Ref:          ref,
		FilePath:     filePath,
		KnownHosts:   kh,
	}, s.clock())
	if errors.Is(err, store.ErrGitSourceNameTaken) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create git source", err)
		return
	}
	s.record(r, me, "git.source.add", created.Name, store.ResultOK, fmt.Sprintf("%s -> %s (%s)", created.Kind, created.TargetName, created.Ref))
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) deleteGitSource(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such Git source.")
		return
	}
	src, err := store.GetGitSource(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such Git source.")
		return
	}
	if err != nil {
		serverError(w, "read git source", err)
		return
	}
	if err := store.DeleteGitSource(s.db, id); err != nil {
		serverError(w, "delete git source", err)
		return
	}
	s.record(r, me, "git.source.delete", src.Name, store.ResultOK, src.TargetName)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) syncGitSource(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such Git source.")
		return
	}
	src, err := store.GetGitSource(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such Git source.")
		return
	}
	if err != nil {
		serverError(w, "read git source", err)
		return
	}

	knownHosts := src.KnownHosts
	if strings.TrimSpace(knownHosts) == "" {
		if gsync, gerr := store.GetGitSyncConfig(s.db); gerr == nil {
			knownHosts = gsync.KnownHosts
		}
	}

	dataDir := ""
	if s.remote != nil {
		dataDir = s.remote.DataDir()
	}

	var astRejectedErr error
	pullOpts := gitops.PullOptions{
		GitBin:     s.gitBin,
		DataDir:    dataDir,
		RepoURL:    src.RepoURL,
		Ref:        src.Ref,
		FilePath:   src.FilePath,
		KnownHosts: knownHosts,
	}
	if src.Kind == "playbook" {
		pullOpts.IncludeRepoTree = true
		pullOpts.ValidateFunc = func(repoRoot, content string) error {
			if len(content) > maxPlaybookBytes {
				astRejectedErr = fmt.Errorf("Pulled playbook exceeds %d bytes.", maxPlaybookBytes)
				return astRejectedErr
			}
			if err := ansible.CheckPlaybookContentWithOptions(content, ansible.CheckPlaybookOptions{
				AllowRelativeRepoFiles: true,
				RepoRoot:               repoRoot,
			}); err != nil {
				astRejectedErr = errors.New("AST guardrail rejected pulled playbook; nothing was saved: " + err.Error())
				return astRejectedErr
			}
			return nil
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	pulled, pullErr := gitops.PullSource(ctx, pullOpts)
	if pullErr != nil {
		if astRejectedErr != nil {
			_ = store.UpdateGitSourceStatus(s.db, src.ID, pulled.CommitSHA, astRejectedErr.Error(), s.clock())
			s.record(r, me, "git.source.sync", src.Name, store.ResultFailed, firstLine(astRejectedErr.Error()))
			writeError(w, http.StatusBadRequest, astRejectedErr.Error())
			return
		}
		cleanErr := scrubSecrets(pullErr.Error(), s.streamSecrets())
		_ = store.UpdateGitSourceStatus(s.db, src.ID, "", cleanErr, s.clock())
		s.record(r, me, "git.source.sync", src.Name, store.ResultFailed, firstLine(cleanErr))
		writeError(w, http.StatusBadGateway, cleanErr)
		return
	}

	// Enforce AST guardrails BEFORE persisting anything to the database.
	if src.Kind == "playbook" {
		if len(pulled.RepoFiles) > 0 && s.ansible.Dir != "" {
			if err := writeGitPlaybookRepoTree(s.gitPlaybookDir(src.TargetName), pulled.RepoFiles); err != nil {
				serverError(w, "write synced playbook repo assets", err)
				return
			}
		}
		if err := store.SavePlaybook(s.db, src.TargetName, pulled.Content, s.clock()); err != nil {
			serverError(w, "save synced playbook", err)
			return
		}
	} else {
		if err := tf.CheckTerraformContent(pulled.Content, src.ProviderKind); err != nil {
			msg := "AST guardrail rejected pulled Terraform HCL; nothing was saved: " + err.Error()
			_ = store.UpdateGitSourceStatus(s.db, src.ID, pulled.CommitSHA, msg, s.clock())
			s.record(r, me, "git.source.sync", src.Name, store.ResultFailed, firstLine(msg))
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		stacks, err := store.ListStacks(s.db)
		if err != nil {
			serverError(w, "list stacks", err)
			return
		}
		var existing *store.TFStack
		for i := range stacks {
			if stacks[i].Name == src.TargetName {
				existing = &stacks[i]
				break
			}
		}
		if existing != nil {
			updated, uerr := store.UpdateStack(s.db, store.TFStack{
				ID:           existing.ID,
				Name:         existing.Name,
				Title:        existing.Title,
				Description:  existing.Description,
				ProviderKind: src.ProviderKind,
				Environment:  src.Environment,
				TargetID:     src.TargetID,
				HCLContent:   pulled.Content,
			}, s.clock())
			if uerr != nil {
				serverError(w, "update synced stack", uerr)
				return
			}
			_, _ = s.writeStackFiles(updated)
		} else {
			created, cerr := store.CreateStack(s.db, store.TFStack{
				Name:         src.TargetName,
				Title:        src.Name,
				Description:  "Managed by Git source " + src.Name,
				ProviderKind: src.ProviderKind,
				Environment:  src.Environment,
				TargetID:     src.TargetID,
				HCLContent:   pulled.Content,
			}, s.clock())
			if cerr != nil {
				serverError(w, "create synced stack", cerr)
				return
			}
			_, _ = s.writeStackFiles(created)
		}
	}

	_ = store.UpdateGitSourceStatus(s.db, src.ID, pulled.CommitSHA, "", s.clock())
	updatedSrc, _ := store.GetGitSource(s.db, src.ID)
	s.record(r, me, "git.source.sync", src.Name, store.ResultOK, fmt.Sprintf("%s %s @ %s", src.Kind, src.TargetName, shortSHA(pulled.CommitSHA)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"source":     updatedSrc,
		"commit_sha": pulled.CommitSHA,
	})
}

func (s *Server) gitPlaybookDir(targetName string) string {
	return filepath.Join(s.ansible.Dir, "git", targetName)
}

func (s *Server) gitSourceForPlaybook(targetName string) (store.GitSource, bool) {
	if s.db == nil {
		return store.GitSource{}, false
	}
	sources, err := store.ListGitSources(s.db)
	if err != nil {
		return store.GitSource{}, false
	}
	for _, src := range sources {
		if src.Kind == "playbook" && src.TargetName == targetName {
			return src, true
		}
	}
	return store.GitSource{}, false
}

func writeGitPlaybookRepoTree(dstDir string, repoFiles map[string][]byte) error {
	parent := filepath.Dir(dstDir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	stageDir, err := os.MkdirTemp(parent, ".git-pb-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	for rel, body := range repoFiles {
		safeRel, err := gitops.CleanRepoFilePath(rel)
		if err != nil {
			continue
		}
		target := filepath.Join(stageDir, filepath.FromSlash(safeRel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, body, 0o600); err != nil {
			return err
		}
	}
	_ = os.RemoveAll(dstDir)
	return os.Rename(stageDir, dstDir)
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
