package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/ansible"
	"infra-node/internal/store"
)

// Groups, and the variables of groups and hosts. What is written here is the
// source of the generated Ansible files (ansible.go renders them).

type groupHost struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type groupView struct {
	ID          int64       `json:"id"`
	Name        string      `json:"name"`
	Environment string      `json:"environment"`
	Notes       string      `json:"notes"`
	Hosts       []groupHost `json:"hosts"`
	CreatedAt   int64       `json:"created_at"`
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request, me store.User) {
	groups, err := store.ListGroups(s.db)
	if err != nil {
		serverError(w, "list groups", err)
		return
	}
	hosts, err := store.ListHosts(s.db)
	if err != nil {
		serverError(w, "list hosts", err)
		return
	}
	names := map[int64]string{}
	for _, h := range hosts {
		names[h.ID] = h.Name
	}
	views := make([]groupView, len(groups))
	for i, g := range groups {
		views[i] = groupView{
			ID: g.ID, Name: g.Name, Environment: g.EffectiveEnvironment(), Notes: g.Notes,
			CreatedAt: g.CreatedAt, Hosts: []groupHost{},
		}
		for _, id := range g.HostIDs {
			views[i].Hosts = append(views[i].Hosts, groupHost{ID: id, Name: names[id]})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": views})
}

func (s *Server) loadGroup(w http.ResponseWriter, r *http.Request) (store.Group, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "There is no such group.")
		return store.Group{}, false
	}
	g, err := store.GetGroup(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such group.")
		return store.Group{}, false
	}
	if err != nil {
		serverError(w, "read the group", err)
		return store.Group{}, false
	}
	return g, true
}

// groupFailed answers a group change that did not happen, and writes it to History.
func (s *Server) groupFailed(w http.ResponseWriter, r *http.Request, me store.User, action, target string, err error) {
	status := http.StatusBadRequest
	var refused ansible.CheckError
	switch {
	case errors.Is(err, store.ErrGroupNameTaken), errors.Is(err, store.ErrNameIsHost), errors.Is(err, store.ErrNameIsGroup), errors.Is(err, store.ErrNameIsMachine):
		status = http.StatusConflict
	case errors.Is(err, store.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, store.ErrInvalidEnvironment), errors.Is(err, ansible.ErrBadGroupName), errors.Is(err, ansible.ErrReservedName), errors.Is(err, ansible.ErrBadVarKey), errors.Is(err, ansible.ErrVarValue), errors.As(err, &refused):
		// something the person typed: 400, and the sentence says what
	default:
		s.record(r, me, action, target, store.ResultFailed, "an internal error")
		serverError(w, action, err)
		return
	}
	s.failHost(w, r, me, action, target, status, err.Error())
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Name        string `json:"name"`
		Environment string `json:"environment"`
		Notes       string `json:"notes"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	target := "group " + name
	if err := ansible.CheckGroupName(name); err != nil {
		s.groupFailed(w, r, me, "group.create", target, err)
		return
	}
	env, err := store.CheckEnvironment(req.Environment)
	if err != nil {
		s.groupFailed(w, r, me, "group.create", target, err)
		return
	}
	notes := strings.TrimSpace(req.Notes)
	if len(notes) > 1000 || strings.ContainsRune(notes, 0) {
		s.failHost(w, r, me, "group.create", target, http.StatusBadRequest, "Notes must be at most 1000 characters with no NUL byte.")
		return
	}
	g, err := store.CreateGroupWithMeta(s.db, name, env, notes, time.Now())
	if err != nil {
		s.groupFailed(w, r, me, "group.create", target, err)
		return
	}
	s.record(r, me, "group.create", target, store.ResultOK, env)
	writeJSON(w, http.StatusCreated, groupView{ID: g.ID, Name: g.Name, Environment: g.EffectiveEnvironment(), Notes: g.Notes, CreatedAt: g.CreatedAt, Hosts: []groupHost{}})
}

func (s *Server) updateGroup(w http.ResponseWriter, r *http.Request, me store.User) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	var req struct {
		Name        string  `json:"name"`
		Environment string  `json:"environment"`
		Notes       *string `json:"notes"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	target := "group " + g.Name
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		name = g.Name
	}
	if err := ansible.CheckGroupName(name); err != nil {
		s.groupFailed(w, r, me, "group.edit", target, err)
		return
	}
	env := g.EffectiveEnvironment()
	if req.Environment != "" {
		var err error
		env, err = store.CheckEnvironment(req.Environment)
		if err != nil {
			s.groupFailed(w, r, me, "group.edit", target, err)
			return
		}
	}
	notes := g.Notes
	if req.Notes != nil {
		notes = strings.TrimSpace(*req.Notes)
		if len(notes) > 1000 || strings.ContainsRune(notes, 0) {
			s.failHost(w, r, me, "group.edit", target, http.StatusBadRequest, "Notes must be at most 1000 characters with no NUL byte.")
			return
		}
	}
	if name != g.Name {
		if err := store.RenameGroup(s.db, g.ID, name); err != nil {
			s.groupFailed(w, r, me, "group.edit", target, err)
			return
		}
	}
	if err := store.UpdateGroupMeta(s.db, g.ID, env, notes); err != nil {
		s.groupFailed(w, r, me, "group.edit", target, err)
		return
	}
	var changes []string
	if name != g.Name {
		changes = append(changes, g.Name+" → "+name)
	}
	if env != g.EffectiveEnvironment() {
		changes = append(changes, "env "+g.EffectiveEnvironment()+" → "+env)
	}
	if notes != g.Notes {
		changes = append(changes, "notes updated")
	}
	s.record(r, me, "group.edit", target, store.ResultOK, strings.Join(changes, "; "))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) renameGroup(w http.ResponseWriter, r *http.Request, me store.User) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	target := "group " + g.Name
	if err := ansible.CheckGroupName(name); err != nil {
		s.groupFailed(w, r, me, "group.rename", target, err)
		return
	}
	if err := store.RenameGroup(s.db, g.ID, name); err != nil {
		s.groupFailed(w, r, me, "group.rename", target, err)
		return
	}
	s.record(r, me, "group.rename", target, store.ResultOK, g.Name+" → "+name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request, me store.User) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	if err := store.DeleteGroup(s.db, g.ID); err != nil {
		s.groupFailed(w, r, me, "group.delete", "group "+g.Name, err)
		return
	}
	s.record(r, me, "group.delete", "group "+g.Name, store.ResultOK, fmt.Sprintf("%d hosts were in it (they are not touched)", len(g.HostIDs)))
	w.WriteHeader(http.StatusNoContent)
}

// changeGroupHosts adds and removes several hosts at once, all or none.
func (s *Server) changeGroupHosts(w http.ResponseWriter, r *http.Request, me store.User) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	var req struct {
		Add    []int64 `json:"add"`
		Remove []int64 `json:"remove"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	target := "group " + g.Name
	if len(req.Add)+len(req.Remove) > 500 {
		s.failHost(w, r, me, "group.hosts", target, http.StatusBadRequest, "That is too many hosts at once.")
		return
	}
	if err := store.ChangeGroupHosts(s.db, g.ID, req.Add, req.Remove); err != nil {
		s.groupFailed(w, r, me, "group.hosts", target, err)
		return
	}
	s.record(r, me, "group.hosts", target, store.ResultOK,
		fmt.Sprintf("%d added, %d removed", len(req.Add), len(req.Remove)))
	w.WriteHeader(http.StatusNoContent)
}

// ------------------------------------------------------------------ variables

type varEntryReq struct {
	Key        string `json:"key"`
	Value      string `json:"value"`
	IsSecret   bool   `json:"is_secret"`
	KeepSecret bool   `json:"keep_secret"`
}

type varsBody struct {
	Vars []varEntryReq `json:"vars"`
}

// toAnsibleVars is for plain variable checks and export.
func toAnsibleVars(vars []store.Var) []ansible.Var {
	out := make([]ansible.Var, len(vars))
	for i, v := range vars {
		out[i] = ansible.Var{Key: v.Key, Value: v.Value}
	}
	return out
}

func splitVaultVars(vv []store.VaultVar) ([]ansible.Var, map[string]string) {
	var plain []ansible.Var
	enc := map[string]string{}
	for _, v := range vv {
		if v.IsSecret {
			enc[v.Key] = v.Ciphertext
		} else {
			plain = append(plain, ansible.Var{Key: v.Key, Value: v.Value})
		}
	}
	return plain, enc
}

func splitVaultVarsForExport(vv []store.VaultVar) ([]ansible.Var, []string) {
	var plain []ansible.Var
	var encKeys []string
	for _, v := range vv {
		if v.IsSecret {
			encKeys = append(encKeys, v.Key)
		} else {
			plain = append(plain, ansible.Var{Key: v.Key, Value: v.Value})
		}
	}
	return plain, encKeys
}

// vaultKeyList is what Audit log says about a change of variables: the names
// (and whether encrypted), never the values.
func vaultKeyList(vars []store.VaultVar) string {
	if len(vars) == 0 {
		return "no variables"
	}
	keys := make([]string, len(vars))
	for i, v := range vars {
		if v.IsSecret {
			keys[i] = v.Key + " (encrypted)"
		} else {
			keys[i] = v.Key
		}
	}
	return fmt.Sprintf("%d variables: %s", len(vars), strings.Join(keys, ", "))
}

func (s *Server) resolveScopedVars(w http.ResponseWriter, r *http.Request, me store.User, action, target string, reqVars []varEntryReq, existing []store.VaultVar, inherited []store.InheritedVar) ([]store.VaultVar, bool) {
	if len(reqVars) > 100 {
		s.failHost(w, r, me, action, target, http.StatusBadRequest, "A group or host has at most 100 variables.")
		return nil, false
	}
	prev := map[string]store.VaultVar{}
	for _, ev := range existing {
		prev[ev.Key] = ev
	}
	parentSecret := map[string]bool{}
	for _, iv := range inherited {
		if iv.IsSecret {
			parentSecret[iv.Key] = true
		}
	}
	seen := map[string]bool{}
	var plainRefs []string
	out := make([]store.VaultVar, 0, len(reqVars))
	for _, item := range reqVars {
		if err := ansible.CheckVarKey(item.Key); err != nil {
			s.groupFailed(w, r, me, action, target, err)
			return nil, false
		}
		if seen[item.Key] {
			s.groupFailed(w, r, me, action, target, ansible.CheckError(fmt.Sprintf("The variable %s is there twice.", item.Key)))
			return nil, false
		}
		seen[item.Key] = true

		if !item.IsSecret {
			if parentSecret[item.Key] {
				s.groupFailed(w, r, me, action, target, ansible.CheckError(fmt.Sprintf("%s is encrypted in a parent scope and overrides must also be encrypted.", item.Key)))
				return nil, false
			}
			if ex, ok := prev[item.Key]; ok && ex.IsSecret {
				s.groupFailed(w, r, me, action, target, ansible.CheckError(fmt.Sprintf("Encrypted variable %s is one-way; replace its value or remove the variable.", item.Key)))
				return nil, false
			}
		}

		if item.IsSecret {
			if item.KeepSecret && item.Value == "" {
				ex, ok := prev[item.Key]
				if !ok || !ex.IsSecret || ex.Ciphertext == "" {
					s.groupFailed(w, r, me, action, target, ansible.CheckError(fmt.Sprintf("Enter a value for encrypted variable %s.", item.Key)))
					return nil, false
				}
				out = append(out, store.VaultVar{
					Key:        item.Key,
					IsSecret:   true,
					Ciphertext: ex.Ciphertext,
					UpdatedAt:  ex.UpdatedAt,
				})
				continue
			}
			cipher, ok := s.encryptVaultSecret(w, r, me, action, target, item.Key, item.Value)
			if !ok {
				return nil, false
			}
			out = append(out, store.VaultVar{
				Key:        item.Key,
				IsSecret:   true,
				Ciphertext: cipher,
				UpdatedAt:  time.Now().Unix(),
			})
		} else {
			if err := ansible.CheckVar(item.Key, item.Value); err != nil {
				s.groupFailed(w, r, me, action, target, err)
				return nil, false
			}
			if ref, ok := ansible.SecretRef(item.Value); ok {
				plainRefs = append(plainRefs, ref)
			}
			out = append(out, store.VaultVar{
				Key:       item.Key,
				Value:     item.Value,
				UpdatedAt: time.Now().Unix(),
			})
		}
	}
	if err := s.checkSecretsExist(plainRefs); err != nil {
		s.groupFailed(w, r, me, action, target, err)
		return nil, false
	}
	return out, true
}

func (s *Server) groupVars(w http.ResponseWriter, r *http.Request, me store.User) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	if !s.requireGroupScope(w, r, me, g.ID, ActionOperate) {
		return
	}
	vars, err := store.GroupVaultVars(s.db, g.ID)
	if err != nil {
		serverError(w, "read the variables", err)
		return
	}
	inherited, err := store.GroupInheritedVars(s.db, g.ID)
	if err != nil {
		serverError(w, "read inherited variables", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vars": vars, "inherited": inherited})
}

func (s *Server) setGroupVars(w http.ResponseWriter, r *http.Request, me store.User) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	var req varsBody
	if !readJSON(w, r, &req) {
		return
	}
	target := "group " + g.Name
	existing, err := store.GroupVaultVars(s.db, g.ID)
	if err != nil {
		serverError(w, "read existing variables", err)
		return
	}
	inherited, err := store.GroupInheritedVars(s.db, g.ID)
	if err != nil {
		serverError(w, "read inherited variables", err)
		return
	}
	stored, ok := s.resolveScopedVars(w, r, me, "group.vars", target, req.Vars, existing, inherited)
	if !ok {
		return
	}
	if err := store.SetGroupVaultVars(s.db, g.ID, stored, time.Now()); err != nil {
		s.groupFailed(w, r, me, "group.vars", target, err)
		return
	}
	s.record(r, me, "group.vars", target, store.ResultOK, vaultKeyList(stored))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) hostVars(w http.ResponseWriter, r *http.Request, me store.User) {
	h, ok := s.loadHost(w, r)
	if !ok {
		return
	}
	if !s.requireHostScope(w, r, me, h.ID, ActionOperate) {
		return
	}
	vars, err := store.HostVaultVars(s.db, h.ID)
	if err != nil {
		serverError(w, "read the variables", err)
		return
	}
	inherited, err := store.HostInheritedVars(s.db, h.ID)
	if err != nil {
		serverError(w, "read inherited variables", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vars": vars, "inherited": inherited})
}

func (s *Server) setHostVars(w http.ResponseWriter, r *http.Request, me store.User) {
	h, ok := s.loadHost(w, r)
	if !ok {
		return
	}
	var req varsBody
	if !readJSON(w, r, &req) {
		return
	}
	target := "host " + h.Name
	existing, err := store.HostVaultVars(s.db, h.ID)
	if err != nil {
		serverError(w, "read existing variables", err)
		return
	}
	inherited, err := store.HostInheritedVars(s.db, h.ID)
	if err != nil {
		serverError(w, "read inherited variables", err)
		return
	}
	stored, ok := s.resolveScopedVars(w, r, me, "host.vars", target, req.Vars, existing, inherited)
	if !ok {
		return
	}
	if err := store.SetHostVaultVars(s.db, h.ID, stored, time.Now()); err != nil {
		s.groupFailed(w, r, me, "host.vars", target, err)
		return
	}
	s.record(r, me, "host.vars", target, store.ResultOK, vaultKeyList(stored))
	w.WriteHeader(http.StatusNoContent)
}
