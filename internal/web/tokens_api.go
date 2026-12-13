package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/store"
)

func bearerTokenFromRequest(r *http.Request) (string, bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, me store.User) {
	tokens, err := store.ListAPITokens(s.db)
	if err != nil {
		serverError(w, "list api tokens", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tokens": tokens,
		"scopes": []string{store.ScopeReadInventory, store.ScopeTriggerGitSync, store.ScopeTriggerPlaybook},
	})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, me store.User) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Name    string   `json:"name"`
		Scopes  []string `json:"scopes"`
		TTLDays int      `json:"ttl_days"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ttl := req.TTLDays
	if ttl == 0 {
		ttl = 30
	}
	if ttl < 1 || ttl > 365 {
		writeError(w, http.StatusBadRequest, store.ErrBadTokenExpiry.Error())
		return
	}
	now := s.now()
	expiresAt := now.Add(time.Duration(ttl) * 24 * time.Hour)
	tok, plaintext, err := store.CreateAPIToken(s.db, req.Name, req.Scopes, me.Username, expiresAt, now)
	if errors.Is(err, store.ErrTokenNameTaken) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, store.ErrBadTokenName) || errors.Is(err, store.ErrBadTokenScope) || errors.Is(err, store.ErrBadTokenExpiry) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create api token", err)
		return
	}
	s.record(r, me, "token.create", tok.Name, store.ResultOK, "scopes="+strings.Join(tok.Scopes, ",")+"; expires_days="+strconv.Itoa(ttl))
	writeJSON(w, http.StatusCreated, map[string]any{
		"api_token": tok,
		"token":     plaintext,
	})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "There is no such API token.")
		return
	}
	if err := store.RevokeAPIToken(s.db, id, s.now()); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such API token.")
		return
	} else if err != nil {
		serverError(w, "revoke api token", err)
		return
	}
	s.record(r, me, "token.revoke", "token #"+strconv.FormatInt(id, 10), store.ResultOK, "revoked")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "There is no such API token.")
		return
	}
	if err := store.DeleteAPIToken(s.db, id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such API token.")
		return
	} else if err != nil {
		serverError(w, "delete api token", err)
		return
	}
	s.record(r, me, "token.delete", "token #"+strconv.FormatInt(id, 10), store.ResultOK, "deleted")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// inventoryAPI serves read:inventory consumers (and browser UI) with host and
// group inventory metadata, strictly respecting user group scopes without any secrets.
func (s *Server) inventoryAPI(w http.ResponseWriter, r *http.Request, me store.User) {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "check user scope", err)
		return
	}
	hosts, err := store.ListHosts(s.db)
	if err != nil {
		serverError(w, "list hosts", err)
		return
	}
	groups, err := store.ListGroups(s.db)
	if err != nil {
		serverError(w, "list groups", err)
		return
	}
	hostGroups, err := store.HostGroupNames(s.db)
	if err != nil {
		serverError(w, "list host groups", err)
		return
	}
	type invHost struct {
		ID          int64    `json:"id"`
		Name        string   `json:"name"`
		Address     string   `json:"address"`
		Port        int      `json:"port"`
		User        string   `json:"user"`
		Environment string   `json:"environment"`
		Status      string   `json:"status"`
		JumpHost    string   `json:"jump_host,omitempty"`
		JumpUser    string   `json:"jump_user,omitempty"`
		JumpPort    int      `json:"jump_port,omitempty"`
		Notes       string   `json:"notes,omitempty"`
		Groups      []string `json:"groups"`
	}
	type invGroup struct {
		ID          int64    `json:"id"`
		Name        string   `json:"name"`
		Environment string   `json:"environment"`
		Notes       string   `json:"notes,omitempty"`
		Hosts       []string `json:"hosts"`
	}
	hostNames := map[int64]string{}
	outHosts := []invHost{}
	for _, h := range hosts {
		hostNames[h.ID] = h.Name
		if !sc.canHost(h.ID, ActionView) {
			continue
		}
		grps := hostGroups[h.ID]
		if grps == nil {
			grps = []string{}
		}
		outHosts = append(outHosts, invHost{
			ID: h.ID, Name: h.Name, Address: h.Address, Port: h.Port, User: h.User,
			Environment: h.EffectiveEnvironment(), Status: h.Status,
			JumpHost: h.JumpHost, JumpUser: h.JumpUser, JumpPort: h.JumpPort,
			Notes: h.Notes, Groups: grps,
		})
	}
	outGroups := []invGroup{}
	for _, g := range groups {
		if !sc.canGroup(g.ID, ActionView) {
			continue
		}
		members := []string{}
		for _, hid := range g.HostIDs {
			if n := hostNames[hid]; n != "" {
				members = append(members, n)
			}
		}
		outGroups = append(outGroups, invGroup{
			ID: g.ID, Name: g.Name, Environment: g.EffectiveEnvironment(), Notes: g.Notes, Hosts: members,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hosts":  outHosts,
		"groups": outGroups,
	})
}
