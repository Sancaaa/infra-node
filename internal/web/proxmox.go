package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Proxmox targets, settings, Global Defaults, and extended discovery (IM7, OD-46 Stage 6).
// Each named target keeps its own 0600 token secret in secrets/proxmox-<id>.tfvars.json
// and its own isolated Terraform workspace in <data>/terraform/targets/<id>/.

type targetRuntime struct {
	tfGenMu     sync.Mutex
	tfMu        sync.Mutex
	planMu      sync.Mutex
	pendingPlan *savedPlan
	driftMu     sync.Mutex
	lastDrift   *driftReport
}

func (rt *targetRuntime) clearPlan() {
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil {
		if rt.pendingPlan.File != "" {
			_ = os.Remove(rt.pendingPlan.File)
		}
		rt.pendingPlan = nil
	}
}

func (s *Server) targetState(targetID int64) *targetRuntime {
	s.targetsMu.Lock()
	defer s.targetsMu.Unlock()
	if s.targetRuntimes == nil {
		s.targetRuntimes = map[int64]*targetRuntime{}
	}
	rt := s.targetRuntimes[targetID]
	if rt == nil {
		rt = &targetRuntime{}
		s.targetRuntimes[targetID] = rt
	}
	return rt
}

func (s *Server) deleteTargetState(targetID int64) {
	s.targetsMu.Lock()
	defer s.targetsMu.Unlock()
	delete(s.targetRuntimes, targetID)
}

func (s *Server) migrateLegacyProxmoxFiles() {
	if s.remote == nil {
		return
	}
	if _, err := store.GetProxmoxTarget(s.db, 1); err == nil {
		if merr := tf.MigrateLegacyTarget(s.remote.DataDir(), 1); merr != nil {
			slog.Warn("migrate legacy proxmox target workspace", "err", merr)
		}
	}
}

func (s *Server) runnerForTarget(targetID int64) tf.Runner {
	if targetID <= 0 || s.remote == nil {
		r := s.tf
		if r.WorkspaceKey == "" && s.remote != nil {
			r.WorkspaceKey = tf.WorkspaceStateKey("proxmox", 0)
		}
		if s.remote != nil {
			if r.PasswordFile == "" {
				r.PasswordFile = tf.PasswordSecretPathForTarget(s.remote.DataDir(), 0)
			}
			if r.PluginCacheDir == "" {
				r.PluginCacheDir = tf.PluginCacheDir(s.remote.DataDir())
			}
		}
		return r
	}
	if targetID == 1 {
		_ = tf.MigrateLegacyTarget(s.remote.DataDir(), 1)
	}
	return tf.Runner{
		Bin:            s.tf.Bin,
		Dir:            tf.WorkspaceDirForTarget(s.remote.DataDir(), targetID),
		WorkspaceKey:   tf.WorkspaceStateKey("proxmox", targetID),
		SecretFile:     tf.SecretPathForTarget(s.remote.DataDir(), targetID),
		PasswordFile:   tf.PasswordSecretPathForTarget(s.remote.DataDir(), targetID),
		PluginCacheDir: tf.PluginCacheDir(s.remote.DataDir()),
	}
}

func (s *Server) secretPathForTarget(targetID int64) string {
	if targetID <= 0 || s.remote == nil {
		return s.tf.SecretFile
	}
	if targetID == 1 {
		_ = tf.MigrateLegacyTarget(s.remote.DataDir(), 1)
	}
	return tf.SecretPathForTarget(s.remote.DataDir(), targetID)
}

type proxmoxTargetView struct {
	ID           int64                 `json:"id"`
	Name         string                `json:"name"`
	Endpoint     string                `json:"endpoint"`
	TokenID      string                `json:"token_id"`
	Insecure     bool                  `json:"insecure"`
	HasSecret    bool                  `json:"has_secret"`
	Configured   bool                  `json:"configured"`
	IsDefault    bool                  `json:"is_default"`
	MachineCount int                   `json:"machine_count"`
	Discovery    *tf.Discovery         `json:"discovery,omitempty"`
	Defaults     store.ProxmoxDefaults `json:"defaults"`
	CreatedAt    int64                 `json:"created_at"`
}

func (s *Server) targetView(t store.ProxmoxTarget, machineCounts map[int64]int) proxmoxTargetView {
	secretPath := s.secretPathForTarget(t.ID)
	hasSecret := tf.HasTokenSecret(secretPath)
	v := proxmoxTargetView{
		ID:           t.ID,
		Name:         t.Name,
		Endpoint:     t.Endpoint,
		TokenID:      t.TokenID,
		Insecure:     t.Insecure,
		HasSecret:    hasSecret,
		Configured:   t.Endpoint != "" && t.TokenID != "" && hasSecret,
		IsDefault:    t.IsDefault,
		MachineCount: machineCounts[t.ID],
		Defaults:     t.Defaults,
		CreatedAt:    t.CreatedAt,
	}
	if t.DiscoveryJSON != "" {
		var d tf.Discovery
		if json.Unmarshal([]byte(t.DiscoveryJSON), &d) == nil {
			v.Discovery = &d
		}
	}
	return v
}

func (s *Server) listTargetViews() ([]proxmoxTargetView, error) {
	targets, err := store.ListProxmoxTargets(s.db)
	if err != nil {
		return nil, err
	}
	machines, err := store.ListMachines(s.db)
	if err != nil {
		return nil, err
	}
	counts := map[int64]int{}
	for _, m := range machines {
		counts[m.TargetID]++
	}
	out := make([]proxmoxTargetView, len(targets))
	for i, t := range targets {
		out[i] = s.targetView(t, counts)
	}
	return out, nil
}

func (s *Server) proxmoxClientForTarget(targetID int64) (*tf.ProxmoxClient, store.ProxmoxTarget, bool, error) {
	var t store.ProxmoxTarget
	var err error
	if targetID > 0 {
		t, err = store.GetProxmoxTarget(s.db, targetID)
	} else {
		t, err = store.GetDefaultProxmoxTarget(s.db)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, store.ProxmoxTarget{}, false, nil
	}
	if err != nil {
		return nil, store.ProxmoxTarget{}, false, err
	}
	secretPath := s.secretPathForTarget(t.ID)
	secret, err := tf.LoadTokenSecret(secretPath)
	if err != nil || secret == "" || t.Endpoint == "" || t.TokenID == "" {
		return nil, t, false, err
	}
	return tf.NewProxmoxClient(tf.ProxmoxConfig{
		Endpoint:    t.Endpoint,
		TokenID:     t.TokenID,
		TokenSecret: secret,
		Insecure:    t.Insecure,
	}), t, true, nil
}

func (s *Server) defaultTargetID() (int64, error) {
	t, err := store.GetDefaultProxmoxTarget(s.db)
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return t.ID, nil
}

func (s *Server) terraformVersion() string {
	if _, err := exec.LookPath(s.tf.Bin); err != nil {
		return ""
	}
	s.tfVersion.mu.Lock()
	defer s.tfVersion.mu.Unlock()
	if s.tfVersion.version == "" || time.Since(s.tfVersion.at) > 5*time.Minute {
		s.tfVersion.version, s.tfVersion.at = s.tf.Version(), time.Now()
	}
	return s.tfVersion.version
}

func (s *Server) terraformStatusMap() map[string]any {
	version := s.terraformVersion()
	return map[string]any{"installed": version != "", "version": version, "hint": tf.InstallHint}
}

func validateProxmoxDefaults(raw store.ProxmoxDefaults) (store.ProxmoxDefaults, error) {
	var out store.ProxmoxDefaults
	if v := strings.TrimSpace(raw.DefaultPoolID); v != "" {
		if err := tf.CheckIdent(v, "default resource pool"); err != nil {
			return out, err
		}
		out.DefaultPoolID = v
	}
	if v := strings.TrimSpace(raw.DefaultStorage); v != "" {
		if err := tf.CheckIdent(v, "default LXC storage"); err != nil {
			return out, err
		}
		out.DefaultStorage = v
	}
	if v := strings.TrimSpace(raw.DefaultVMStorage); v != "" {
		if err := tf.CheckIdent(v, "default VM storage"); err != nil {
			return out, err
		}
		out.DefaultVMStorage = v
	}
	if v := strings.TrimSpace(raw.DefaultBridge); v != "" {
		if err := tf.CheckIdent(v, "default bridge"); err != nil {
			return out, err
		}
		out.DefaultBridge = v
	}
	if v := strings.TrimSpace(raw.DefaultDNS); v != "" {
		parts := strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
		clean, err := tf.CheckDNSServers(parts)
		if err != nil {
			return out, err
		}
		out.DefaultDNS = strings.Join(clean, ", ")
	}
	if v := strings.TrimSpace(raw.DefaultSSHUser); v != "" {
		if err := tf.CheckSSHUser(v); err != nil {
			return out, err
		}
		out.DefaultSSHUser = v
	}
	prefix, err := tf.CheckNamingPrefix(raw.NamingPrefix)
	if err != nil {
		return out, err
	}
	out.NamingPrefix = prefix

	tags, err := tf.CheckTags(raw.DefaultTags)
	if err != nil {
		return out, err
	}
	out.DefaultTags = tags
	return out, nil
}

// ------------------------------------------------ legacy-compatible endpoints

func (s *Server) getProxmox(w http.ResponseWriter, r *http.Request, me store.User) {
	views, err := s.listTargetViews()
	if err != nil {
		serverError(w, "read Proxmox targets", err)
		return
	}
	var chosen *proxmoxTargetView
	if rawID := strings.TrimSpace(r.URL.Query().Get("target_id")); rawID != "" {
		tid, perr := strconv.ParseInt(rawID, 10, 64)
		if perr != nil || tid <= 0 {
			writeError(w, http.StatusBadRequest, "Invalid Proxmox target ID.")
			return
		}
		for i := range views {
			if views[i].ID == tid {
				chosen = &views[i]
				break
			}
		}
		if chosen == nil {
			writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
			return
		}
	} else if len(views) > 0 {
		chosen = &views[0]
	}

	resp := map[string]any{
		"endpoint":   "",
		"token_id":   "",
		"insecure":   false,
		"has_secret": false,
		"configured": false,
		"targets":    views,
		"terraform":  s.terraformStatusMap(),
	}
	if chosen != nil {
		resp["target_id"] = chosen.ID
		resp["target_name"] = chosen.Name
		resp["endpoint"] = chosen.Endpoint
		resp["token_id"] = chosen.TokenID
		resp["insecure"] = chosen.Insecure
		resp["has_secret"] = chosen.HasSecret
		resp["configured"] = chosen.Configured
		resp["discovery"] = chosen.Discovery
		resp["defaults"] = chosen.Defaults
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) saveProxmox(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID    int64                  `json:"target_id"`
		Name        string                 `json:"name"`
		Endpoint    string                 `json:"endpoint"`
		TokenID     string                 `json:"token_id"`
		TokenSecret string                 `json:"token_secret"`
		Insecure    bool                   `json:"insecure"`
		Defaults    *store.ProxmoxDefaults `json:"defaults"`
	}
	if !readJSON(w, r, &req) {
		return
	}

	var existing store.ProxmoxTarget
	var hasExisting bool
	if req.TargetID > 0 {
		t, err := store.GetProxmoxTarget(s.db, req.TargetID)
		if errors.Is(err, store.ErrNotFound) {
			s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusNotFound, "There is no such Proxmox target.")
			return
		}
		if err != nil {
			serverError(w, "read Proxmox target", err)
			return
		}
		existing, hasExisting = t, true
	} else {
		t, err := store.GetDefaultProxmoxTarget(s.db)
		if err == nil {
			existing, hasExisting = t, true
		} else if !errors.Is(err, store.ErrNotFound) {
			serverError(w, "read Proxmox target", err)
			return
		}
	}

	endpoint, err := tf.CheckEndpoint(req.Endpoint)
	if err != nil {
		s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, err.Error())
		return
	}
	tokenID, err := tf.CheckTokenID(req.TokenID)
	if err != nil {
		s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, err.Error())
		return
	}
	secret := strings.TrimSpace(req.TokenSecret)
	if secret != "" {
		if err := tf.CheckTokenSecret(secret); err != nil {
			s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, err.Error())
			return
		}
	}

	var defaults store.ProxmoxDefaults
	if hasExisting {
		defaults = existing.Defaults
	}
	if req.Defaults != nil {
		cleanDef, derr := validateProxmoxDefaults(*req.Defaults)
		if derr != nil {
			s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, derr.Error())
			return
		}
		defaults = cleanDef
	}

	if !hasExisting {
		if secret == "" {
			s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, "Enter the API token secret.")
			return
		}
		name := "default"
		if strings.TrimSpace(req.Name) != "" {
			name, err = tf.CheckTargetName(req.Name)
			if err != nil {
				s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, err.Error())
				return
			}
		}
		created, err := store.CreateProxmoxTarget(s.db, store.ProxmoxTarget{
			Name:      name,
			Endpoint:  endpoint,
			TokenID:   tokenID,
			Insecure:  req.Insecure,
			Defaults:  defaults,
			IsDefault: true,
		}, s.now())
		if err != nil {
			serverError(w, "create Proxmox target", err)
			return
		}
		if err := tf.SaveTokenSecret(s.secretPathForTarget(created.ID), secret); err != nil {
			_ = store.DeleteProxmoxTarget(s.db, created.ID)
			serverError(w, "save Proxmox token secret", err)
			return
		}
		s.clearPendingPlan(created.ID)
		s.record(r, me, "proxmox.settings", "proxmox "+created.Name, store.ResultOK, endpoint+" ("+tokenID+"); token secret updated")
		s.getProxmox(w, r, me)
		return
	}

	prevEndpoint, _ := tf.CheckEndpoint(existing.Endpoint)
	hasSecret := tf.HasTokenSecret(s.secretPathForTarget(existing.ID))
	if secret != "" {
		if err := tf.SaveTokenSecret(s.secretPathForTarget(existing.ID), secret); err != nil {
			serverError(w, "save Proxmox token secret", err)
			return
		}
	} else if !hasSecret {
		s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, "Enter the API token secret.")
		return
	} else if prevEndpoint == "" || endpoint != prevEndpoint {
		s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, "Changing the Proxmox endpoint requires re-entering the API token secret.")
		return
	}

	name := existing.Name
	if strings.TrimSpace(req.Name) != "" {
		name, err = tf.CheckTargetName(req.Name)
		if err != nil {
			s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusBadRequest, err.Error())
			return
		}
	}
	disc := existing.DiscoveryJSON
	if existing.Endpoint != "" && existing.Endpoint != endpoint {
		disc = ""
	}
	existing.Name = name
	existing.Endpoint = endpoint
	existing.TokenID = tokenID
	existing.Insecure = req.Insecure
	existing.DiscoveryJSON = disc
	existing.Defaults = defaults
	if err := store.UpdateProxmoxTarget(s.db, existing); err != nil {
		if errors.Is(err, store.ErrTargetNameTaken) {
			s.failHost(w, r, me, "proxmox.settings", "proxmox", http.StatusConflict, err.Error())
			return
		}
		serverError(w, "save Proxmox settings", err)
		return
	}
	s.clearPendingPlan(existing.ID)

	detail := endpoint + " (" + tokenID + ")"
	if secret != "" {
		detail += "; token secret updated"
	}
	s.record(r, me, "proxmox.settings", "proxmox "+existing.Name, store.ResultOK, detail)
	s.getProxmox(w, r, me)
}

func (s *Server) testProxmox(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID    int64  `json:"target_id"`
		Endpoint    string `json:"endpoint"`
		TokenID     string `json:"token_id"`
		TokenSecret string `json:"token_secret"`
		Insecure    *bool  `json:"insecure"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	var saved store.ProxmoxTarget
	var err error
	if req.TargetID > 0 {
		saved, err = store.GetProxmoxTarget(s.db, req.TargetID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
			return
		}
	} else {
		saved, err = store.GetDefaultProxmoxTarget(s.db)
		if errors.Is(err, store.ErrNotFound) {
			err = nil
		}
	}
	if err != nil {
		serverError(w, "read Proxmox settings", err)
		return
	}
	s.runProxmoxDiscoveryTest(w, r, saved, req.Endpoint, req.TokenID, req.TokenSecret, req.Insecure)
}

func (s *Server) runProxmoxDiscoveryTest(w http.ResponseWriter, r *http.Request, saved store.ProxmoxTarget, reqEndpoint, reqTokenID, reqSecret string, reqInsecure *bool) {
	endpoint, err := tf.CheckEndpoint(firstNonEmpty(strings.TrimSpace(reqEndpoint), saved.Endpoint))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tokenID, err := tf.CheckTokenID(firstNonEmpty(strings.TrimSpace(reqTokenID), saved.TokenID))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	savedEndpoint, _ := tf.CheckEndpoint(saved.Endpoint)
	secret := strings.TrimSpace(reqSecret)
	if secret == "" {
		if saved.ID == 0 || savedEndpoint == "" {
			writeError(w, http.StatusBadRequest, "Save or enter the Proxmox API token secret first.")
			return
		}
		if endpoint != savedEndpoint {
			writeError(w, http.StatusBadRequest, "Changing the Proxmox endpoint requires re-entering the API token secret.")
			return
		}
		secret, err = tf.LoadTokenSecret(s.secretPathForTarget(saved.ID))
		if err != nil {
			serverError(w, "read Proxmox token secret", err)
			return
		}
	}
	if tf.CheckTokenSecret(secret) != nil {
		writeError(w, http.StatusBadRequest, "Save or enter the Proxmox API token secret first.")
		return
	}
	insecure := saved.Insecure
	if reqInsecure != nil {
		insecure = *reqInsecure
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	disc, err := tf.NewProxmoxClient(tf.ProxmoxConfig{
		Endpoint: endpoint, TokenID: tokenID, TokenSecret: secret, Insecure: insecure,
	}).Discover(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if saved.ID > 0 && (savedEndpoint == "" || savedEndpoint == endpoint) {
		if raw, err := json.Marshal(disc); err == nil {
			_ = store.SetProxmoxTargetDiscovery(s.db, saved.ID, string(raw))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target_id": saved.ID, "discovery": disc})
}

// ------------------------------------------------ multi-target CRUD endpoints

func (s *Server) listProxmoxTargets(w http.ResponseWriter, r *http.Request, me store.User) {
	views, err := s.listTargetViews()
	if err != nil {
		serverError(w, "list Proxmox targets", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"targets":   views,
		"terraform": s.terraformStatusMap(),
	})
}

func (s *Server) createProxmoxTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Name        string                 `json:"name"`
		Endpoint    string                 `json:"endpoint"`
		TokenID     string                 `json:"token_id"`
		TokenSecret string                 `json:"token_secret"`
		Insecure    bool                   `json:"insecure"`
		IsDefault   bool                   `json:"is_default"`
		Defaults    *store.ProxmoxDefaults `json:"defaults"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name, err := tf.CheckTargetName(req.Name)
	if err != nil {
		s.failHost(w, r, me, "proxmox.target.create", "proxmox "+strings.TrimSpace(req.Name), http.StatusBadRequest, err.Error())
		return
	}
	targetLabel := "proxmox " + name
	endpoint, err := tf.CheckEndpoint(req.Endpoint)
	if err != nil {
		s.failHost(w, r, me, "proxmox.target.create", targetLabel, http.StatusBadRequest, err.Error())
		return
	}
	tokenID, err := tf.CheckTokenID(req.TokenID)
	if err != nil {
		s.failHost(w, r, me, "proxmox.target.create", targetLabel, http.StatusBadRequest, err.Error())
		return
	}
	secret := strings.TrimSpace(req.TokenSecret)
	if err := tf.CheckTokenSecret(secret); err != nil {
		s.failHost(w, r, me, "proxmox.target.create", targetLabel, http.StatusBadRequest, "Enter a valid API token secret (one line, no spaces).")
		return
	}
	var defaults store.ProxmoxDefaults
	if req.Defaults != nil {
		defaults, err = validateProxmoxDefaults(*req.Defaults)
		if err != nil {
			s.failHost(w, r, me, "proxmox.target.create", targetLabel, http.StatusBadRequest, err.Error())
			return
		}
	}

	created, err := store.CreateProxmoxTarget(s.db, store.ProxmoxTarget{
		Name:      name,
		Endpoint:  endpoint,
		TokenID:   tokenID,
		Insecure:  req.Insecure,
		Defaults:  defaults,
		IsDefault: req.IsDefault,
	}, s.now())
	if errors.Is(err, store.ErrTargetNameTaken) {
		s.failHost(w, r, me, "proxmox.target.create", targetLabel, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create Proxmox target", err)
		return
	}
	if err := tf.SaveTokenSecret(s.secretPathForTarget(created.ID), secret); err != nil {
		_ = store.DeleteProxmoxTarget(s.db, created.ID)
		serverError(w, "save Proxmox target token secret", err)
		return
	}

	s.record(r, me, "proxmox.target.create", targetLabel, store.ResultOK, endpoint+" ("+tokenID+")")
	view := s.targetView(created, map[int64]int{})
	writeJSON(w, http.StatusCreated, map[string]any{"target": view})
}

func (s *Server) loadProxmoxTargetParam(w http.ResponseWriter, r *http.Request) (store.ProxmoxTarget, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
		return store.ProxmoxTarget{}, false
	}
	t, err := store.GetProxmoxTarget(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
		return store.ProxmoxTarget{}, false
	}
	if err != nil {
		serverError(w, "read Proxmox target", err)
		return store.ProxmoxTarget{}, false
	}
	return t, true
}

func (s *Server) updateProxmoxTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	existing, ok := s.loadProxmoxTargetParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Name        string                 `json:"name"`
		Endpoint    string                 `json:"endpoint"`
		TokenID     string                 `json:"token_id"`
		TokenSecret string                 `json:"token_secret"`
		Insecure    bool                   `json:"insecure"`
		IsDefault   *bool                  `json:"is_default"`
		Defaults    *store.ProxmoxDefaults `json:"defaults"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := existing.Name
	if strings.TrimSpace(req.Name) != "" {
		var err error
		name, err = tf.CheckTargetName(req.Name)
		if err != nil {
			s.failHost(w, r, me, "proxmox.target.update", "proxmox "+existing.Name, http.StatusBadRequest, err.Error())
			return
		}
	}
	targetLabel := "proxmox " + name
	endpoint, err := tf.CheckEndpoint(req.Endpoint)
	if err != nil {
		s.failHost(w, r, me, "proxmox.target.update", targetLabel, http.StatusBadRequest, err.Error())
		return
	}
	tokenID, err := tf.CheckTokenID(req.TokenID)
	if err != nil {
		s.failHost(w, r, me, "proxmox.target.update", targetLabel, http.StatusBadRequest, err.Error())
		return
	}
	defaults := existing.Defaults
	if req.Defaults != nil {
		defaults, err = validateProxmoxDefaults(*req.Defaults)
		if err != nil {
			s.failHost(w, r, me, "proxmox.target.update", targetLabel, http.StatusBadRequest, err.Error())
			return
		}
	}

	prevEndpoint, _ := tf.CheckEndpoint(existing.Endpoint)
	secretPath := s.secretPathForTarget(existing.ID)
	hasSecret := tf.HasTokenSecret(secretPath)
	secret := strings.TrimSpace(req.TokenSecret)
	if secret != "" {
		if err := tf.CheckTokenSecret(secret); err != nil {
			s.failHost(w, r, me, "proxmox.target.update", targetLabel, http.StatusBadRequest, err.Error())
			return
		}
		if err := tf.SaveTokenSecret(secretPath, secret); err != nil {
			serverError(w, "save Proxmox token secret", err)
			return
		}
	} else if !hasSecret {
		s.failHost(w, r, me, "proxmox.target.update", targetLabel, http.StatusBadRequest, "Enter the API token secret.")
		return
	} else if prevEndpoint == "" || endpoint != prevEndpoint {
		s.failHost(w, r, me, "proxmox.target.update", targetLabel, http.StatusBadRequest, "Changing the Proxmox endpoint requires re-entering the API token secret.")
		return
	}

	disc := existing.DiscoveryJSON
	if existing.Endpoint != "" && existing.Endpoint != endpoint {
		disc = ""
	}
	isDefault := existing.IsDefault
	if req.IsDefault != nil && *req.IsDefault {
		isDefault = true
	}

	existing.Name = name
	existing.Endpoint = endpoint
	existing.TokenID = tokenID
	existing.Insecure = req.Insecure
	existing.DiscoveryJSON = disc
	existing.Defaults = defaults
	existing.IsDefault = isDefault

	if err := store.UpdateProxmoxTarget(s.db, existing); err != nil {
		if errors.Is(err, store.ErrTargetNameTaken) {
			s.failHost(w, r, me, "proxmox.target.update", targetLabel, http.StatusConflict, err.Error())
			return
		}
		serverError(w, "update Proxmox target", err)
		return
	}
	s.clearPendingPlan(existing.ID)

	detail := endpoint + " (" + tokenID + ")"
	if secret != "" {
		detail += "; token secret updated"
	}
	s.record(r, me, "proxmox.target.update", targetLabel, store.ResultOK, detail)
	count, _ := store.CountMachinesByTarget(s.db, existing.ID)
	writeJSON(w, http.StatusOK, map[string]any{"target": s.targetView(existing, map[int64]int{existing.ID: count})})
}

func (s *Server) testProxmoxTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	saved, ok := s.loadProxmoxTargetParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Endpoint    string `json:"endpoint"`
		TokenID     string `json:"token_id"`
		TokenSecret string `json:"token_secret"`
		Insecure    *bool  `json:"insecure"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	s.runProxmoxDiscoveryTest(w, r, saved, req.Endpoint, req.TokenID, req.TokenSecret, req.Insecure)
}

func (s *Server) saveProxmoxTargetDefaults(w http.ResponseWriter, r *http.Request, me store.User) {
	t, ok := s.loadProxmoxTargetParam(w, r)
	if !ok {
		return
	}
	var req store.ProxmoxDefaults
	if !readJSON(w, r, &req) {
		return
	}
	targetLabel := "proxmox " + t.Name
	clean, err := validateProxmoxDefaults(req)
	if err != nil {
		s.failHost(w, r, me, "proxmox.target.defaults", targetLabel, http.StatusBadRequest, err.Error())
		return
	}
	if err := store.SetProxmoxTargetDefaults(s.db, t.ID, clean); err != nil {
		serverError(w, "save Proxmox target defaults", err)
		return
	}
	t.Defaults = clean
	s.record(r, me, "proxmox.target.defaults", targetLabel, store.ResultOK, formatDefaultsSummary(clean))
	count, _ := store.CountMachinesByTarget(s.db, t.ID)
	writeJSON(w, http.StatusOK, map[string]any{"target": s.targetView(t, map[int64]int{t.ID: count})})
}

func formatDefaultsSummary(d store.ProxmoxDefaults) string {
	var parts []string
	if d.DefaultPoolID != "" {
		parts = append(parts, "pool="+d.DefaultPoolID)
	}
	if d.DefaultStorage != "" {
		parts = append(parts, "lxc_storage="+d.DefaultStorage)
	}
	if d.DefaultVMStorage != "" {
		parts = append(parts, "vm_storage="+d.DefaultVMStorage)
	}
	if d.DefaultBridge != "" {
		parts = append(parts, "bridge="+d.DefaultBridge)
	}
	if d.NamingPrefix != "" {
		parts = append(parts, "prefix="+d.NamingPrefix)
	}
	if d.DefaultSSHUser != "" {
		parts = append(parts, "ssh_user="+d.DefaultSSHUser)
	}
	if d.DefaultDNS != "" {
		parts = append(parts, "dns="+d.DefaultDNS)
	}
	if d.DefaultTags != "" {
		parts = append(parts, "tags="+d.DefaultTags)
	}
	if len(parts) == 0 {
		return "cleared"
	}
	return strings.Join(parts, ", ")
}

func (s *Server) setDefaultProxmoxTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	t, ok := s.loadProxmoxTargetParam(w, r)
	if !ok {
		return
	}
	if err := store.SetProxmoxTargetDefault(s.db, t.ID); err != nil {
		serverError(w, "set default Proxmox target", err)
		return
	}
	s.record(r, me, "proxmox.target.default", "proxmox "+t.Name, store.ResultOK, "set as default target")
	s.listProxmoxTargets(w, r, me)
}

func (s *Server) deleteProxmoxTarget(w http.ResponseWriter, r *http.Request, me store.User) {
	t, ok := s.loadProxmoxTargetParam(w, r)
	if !ok {
		return
	}
	targetLabel := "proxmox " + t.Name
	rt := s.targetState(t.ID)
	if !rt.tfMu.TryLock() {
		s.failHost(w, r, me, "proxmox.target.delete", targetLabel, http.StatusConflict, "A Terraform job is running on this target. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	if err := store.DeleteProxmoxTarget(s.db, t.ID); err != nil {
		if errors.Is(err, store.ErrTargetInUse) {
			s.failHost(w, r, me, "proxmox.target.delete", targetLabel, http.StatusConflict, err.Error())
			return
		}
		serverError(w, "delete Proxmox target", err)
		return
	}
	s.clearPendingPlan(t.ID)
	_ = os.Remove(s.secretPathForTarget(t.ID))
	if s.remote != nil {
		_ = os.Remove(tf.PasswordSecretPathForTarget(s.remote.DataDir(), t.ID))
		_ = os.RemoveAll(tf.WorkspaceDirForTarget(s.remote.DataDir(), t.ID))
	}
	s.deleteTargetState(t.ID)
	s.record(r, me, "proxmox.target.delete", targetLabel, store.ResultOK, fmt.Sprintf("removed target %s (%s)", t.Name, t.Endpoint))
	w.WriteHeader(http.StatusNoContent)
}

func scrubSecret(text, secret string) string {
	if secret != "" {
		return strings.ReplaceAll(text, secret, "…")
	}
	return text
}

func scrubSecrets(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "…")
		}
	}
	return text
}

// streamSecrets returns control-plane secrets (all Proxmox, Cloudflare, and
// AWS target credentials and Ansible vault password) that must be scrubbed from
// live streams, error responses, and History.
func (s *Server) streamSecrets() []string {
	var out []string
	seen := map[string]bool{}
	add := func(sec string) {
		if sec != "" && !seen[sec] {
			seen[sec] = true
			out = append(out, sec)
		}
	}
	if secret, err := tf.LoadTokenSecret(s.tf.SecretFile); err == nil {
		add(secret)
	}
	if s.remote != nil {
		if pws, err := tf.LoadLXCPasswords(tf.PasswordSecretPathForTarget(s.remote.DataDir(), 0)); err == nil {
			for _, pw := range pws {
				add(pw)
			}
		}
	}
	if targets, err := store.ListProxmoxTargets(s.db); err == nil {
		for _, t := range targets {
			if secret, err := tf.LoadTokenSecret(s.secretPathForTarget(t.ID)); err == nil {
				add(secret)
			}
			if s.remote != nil {
				if pws, err := tf.LoadLXCPasswords(tf.PasswordSecretPathForTarget(s.remote.DataDir(), t.ID)); err == nil {
					for _, pw := range pws {
						add(pw)
					}
				}
			}
		}
	}
	if s.remote != nil {
		if pTargets, err := store.ListProviderTargets(s.db, ""); err == nil {
			for _, pt := range pTargets {
				switch pt.Kind {
				case tf.ProviderCloudflare:
					if tok, err := tf.LoadCloudflareSecret(tf.CloudflareSecretPath(s.remote.DataDir(), pt.ID)); err == nil {
						add(tok)
					}
				case tf.ProviderAWS:
					if creds, err := tf.LoadAWSSecrets(tf.AWSSecretPath(s.remote.DataDir(), pt.ID)); err == nil {
						add(creds.AccessKeyID)
						add(creds.SecretAccessKey)
						add(creds.SessionToken)
					}
				}
			}
		}
	}
	if s.remote != nil {
		if r2Sec, err := tf.LoadR2Secrets(tf.R2SecretPath(s.remote.DataDir())); err == nil {
			add(r2Sec.AccessKeyID)
			add(r2Sec.SecretAccessKey)
		}
		if deployKey, err := os.ReadFile(filepath.Join(s.remote.DataDir(), "secrets", "git_deploy_key")); err == nil {
			rawKey := strings.TrimSpace(string(deployKey))
			add(rawKey)
			for _, line := range strings.Split(rawKey, "\n") {
				line = strings.TrimSpace(line)
				if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
					add(line)
				}
			}
		}
	}
	if raw, err := os.ReadFile(s.vaultPasswordPath()); err == nil {
		add(strings.TrimSpace(string(raw)))
	}
	if s.telegram != nil {
		add(s.telegram.currentToken())
	}
	return out
}
