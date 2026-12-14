package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"infra-node/internal/ansible"
	"infra-node/internal/gitops"
	"infra-node/internal/run"
	"infra-node/internal/store"
)

// Custom playbooks: Ansible written by hand for what the library does not cover.
// They are kept in the database like everything else, generated into custom/ on
// each run, and checked with --syntax-check before they are saved. A playbook can
// do anything as root on any host it is run against, so saving and running them
// is an admin's (ActionPlaybooks), and a run is a Preview first, like any other.

const (
	maxPlaybookBytes = 128 << 10
	maxPlaybooks     = 50
)

func (s *Server) listPlaybooks(w http.ResponseWriter, r *http.Request, me store.User) {
	list, err := store.ListPlaybooks(s.db)
	if err != nil {
		serverError(w, "list playbooks", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"playbooks": list})
}

func (s *Server) playbookCatalog(w http.ResponseWriter, r *http.Request, me store.User) {
	writeJSON(w, http.StatusOK, map[string]any{"tasks": ansible.TaskCatalog})
}

// renderPlaybookBuilder validates a Task Builder payload and returns live YAML
// plus guardrail warnings without modifying disk or database state.
func (s *Server) renderPlaybookBuilder(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Builder ansible.BuilderSpec `json:"builder"`
	}
	if !readJSONLimit(w, r, &req, 2*maxPlaybookBytes) {
		return
	}
	res, err := ansible.RenderBuilder(req.Builder)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, ref := range res.SecretRefs {
		ok, serr := store.SecretExists(s.db, ref)
		if serr != nil {
			serverError(w, "check secret", serr)
			return
		}
		if !ok {
			res.Warnings = append(res.Warnings, ansible.BuilderWarning{
				Code:    "missing_secret",
				Message: fmt.Sprintf("Secret %q does not exist yet. Add it on the Vault page before saving.", ref),
			})
		}
	}
	policy, _ := s.loadGuardrailPolicy()
	gr := GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
	var blocked, warns []string
	for _, w := range res.Warnings {
		if w.Code == "public_sensitive_port" && policy.PublicPortPolicy == "block" {
			blocked = append(blocked, w.Message)
		} else {
			warns = append(warns, w.Message)
		}
	}
	if len(blocked) > 0 {
		gr = GuardrailCheck{Status: guardrailStatusBlocked, Items: blocked}
	} else if len(warns) > 0 {
		gr = GuardrailCheck{Status: guardrailStatusWarning, Items: warns}
	}
	writeJSON(w, http.StatusOK, struct {
		ansible.BuilderResult
		Guardrails GuardrailCheck `json:"guardrails"`
	}{res, gr})
}

// checkPlaybookDraft runs live AST guardrail, YAML structure, and optional
// `ansible-playbook --syntax-check` validation for the Raw YAML editor without
// persisting anything to SQLite.
func (s *Server) checkPlaybookDraft(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if !readJSONLimit(w, r, &req, 2*maxPlaybookBytes) {
		return
	}
	name := strings.TrimSpace(req.Name)
	content := req.Content
	switch {
	case strings.TrimSpace(content) == "":
		writeError(w, http.StatusBadRequest, "The playbook is empty.")
		return
	case len(content) > maxPlaybookBytes || strings.ContainsRune(content, 0) || !utf8.ValidString(content):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("A playbook is text of at most %d KB.", maxPlaybookBytes>>10))
		return
	}
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}

	opts := ansible.CheckPlaybookOptions{}
	if src, ok := s.gitSourceForPlaybook(name); ok && src.Kind == "playbook" {
		opts = ansible.CheckPlaybookOptions{
			AllowRelativeRepoFiles: true,
			RepoRoot:               s.gitPlaybookDir(name),
		}
	}
	if err := ansible.CheckPlaybookContentWithOptions(content, opts); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var docs []any
	dec := yaml.NewDecoder(strings.NewReader(content))
	if err := dec.Decode(&docs); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  "YAML syntax error.",
			"detail": err.Error(),
		})
		return
	}

	warnings := []string{}
	if ansible.UsesShellOrRawModule(content) {
		warnings = append(warnings, "Playbook uses ansible.builtin.shell/raw; verify idempotency and Preview (--check --diff) before applying.")
	}

	// If Ansible is installed and name is valid, also run `ansible-playbook --syntax-check`.
	syntaxChecked := false
	var cmds []run.Shown
	if ansible.CheckPlaybookName(name) == nil && s.ansibleVersion() != "" {
		if _, err := exec.LookPath(s.ansible.PlaybookBin); err == nil {
			checkName := name
			if checkName == "" {
				checkName = "draft-check"
			}
			cmd, cerr := s.ansible.SyntaxCheckCmd("custom/" + checkName + ".yml")
			if cerr == nil {
				syntaxChecked = true
				unlock, lerr := s.lockMgr.Acquire(r.Context(), "playbook.check", "playbook "+checkName, me.Username, nil)
				if lerr == nil {
					s.genMu.Lock()
					if werr := s.generateWithLocked(genOptions{Playbooks: map[string]string{checkName: content}}); werr == nil {
						res, rerr := run.Output(cmd, 2*time.Minute)
						_ = s.generateWithLocked(genOptions{})
						s.genMu.Unlock()
						unlock()
						cmds = append(cmds, cmd.Shown())
						if rerr != nil {
							writeJSON(w, http.StatusBadGateway, map[string]any{"error": rerr.Error(), "commands": cmds})
							return
						}
						if res.Exit != 0 {
							detail := strings.TrimSpace(res.Stderr + "\n" + res.Stdout)
							if len(detail) > 4000 {
								detail = detail[:4000]
							}
							writeJSON(w, http.StatusBadRequest, map[string]any{
								"error":    "Ansible syntax check failed.",
								"detail":   detail,
								"commands": cmds,
							})
							return
						}
					} else {
						s.genMu.Unlock()
						unlock()
					}
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"syntax_checked": syntaxChecked,
		"warnings":       warnings,
		"commands":       cmds,
	})
}

func (s *Server) getPlaybook(w http.ResponseWriter, r *http.Request, me store.User) {
	name := r.PathValue("name")
	if ansible.CheckPlaybookName(name) != nil {
		writeError(w, http.StatusNotFound, "There is no such playbook.")
		return
	}
	p, err := store.GetPlaybook(s.db, name)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such playbook.")
		return
	}
	if err != nil {
		serverError(w, "read the playbook", err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// savePlaybook stores a playbook, either from the Task Builder (rendered on the
// server) or from raw YAML, but only if Ansible accepts it: the text is written
// into the generated directory and "ansible-playbook --syntax-check" is run on
// it first. A playbook that does not parse is never stored, so the list never
// holds one that cannot be run.
func (s *Server) savePlaybook(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Name    string               `json:"name"`
		Content string               `json:"content"`
		Builder *ansible.BuilderSpec `json:"builder"`
	}
	if !readJSONLimit(w, r, &req, 2*maxPlaybookBytes) {
		return
	}
	name := strings.TrimSpace(req.Name)
	target := "playbook " + name
	if err := ansible.CheckPlaybookName(name); err != nil {
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, err.Error())
		return
	}
	if name == "catalog" || name == "render" || name == "check" {
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, "That playbook name is reserved.")
		return
	}

	content := req.Content
	builderJSON := ""
	builderTaskCount := 0
	var warnings []ansible.BuilderWarning
	if req.Builder != nil {
		res, err := ansible.RenderBuilder(*req.Builder)
		if err != nil {
			s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, err.Error())
			return
		}
		policy, _ := s.loadGuardrailPolicy()
		if policy.PublicPortPolicy == "block" {
			for _, wmsg := range res.Warnings {
				if wmsg.Code == "public_sensitive_port" {
					s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, "Blocked by guardrail policy: "+wmsg.Message)
					return
				}
			}
		}
		if err := s.checkSecretsExist(res.SecretRefs); err != nil {
			var cerr ansible.CheckError
			if errors.As(err, &cerr) {
				s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, cerr.Error())
				return
			}
			serverError(w, "check secrets", err)
			return
		}
		rawJSON, err := ansible.MarshalBuilderSpec(res.Spec)
		if err != nil {
			serverError(w, "encode builder spec", err)
			return
		}
		content = res.YAML
		builderJSON = rawJSON
		builderTaskCount = len(res.Spec.Tasks)
		warnings = res.Warnings
	}

	switch {
	case strings.TrimSpace(content) == "":
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, "The playbook is empty.")
		return
	case len(content) > maxPlaybookBytes || strings.ContainsRune(content, 0) || !utf8.ValidString(content):
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest,
			fmt.Sprintf("A playbook is text of at most %d KB.", maxPlaybookBytes>>10))
		return
	}
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if err := ansible.CheckPlaybookContent(content); err != nil {
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := store.ListPlaybooks(s.db)
	if err != nil {
		serverError(w, "list playbooks", err)
		return
	}
	known := false
	for _, p := range existing {
		known = known || p.Name == name
	}
	if !known && len(existing) >= maxPlaybooks {
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, fmt.Sprintf("There are %d playbooks already, which is the most.", maxPlaybooks))
		return
	}

	if s.ansibleVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ansible.InstallHint, "missing": true})
		return
	}
	if _, err := exec.LookPath(s.ansible.PlaybookBin); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ansible.InstallHint, "missing": true})
		return
	}
	cmd, err := s.ansible.SyntaxCheckCmd("custom/" + name + ".yml")
	if err != nil {
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadRequest, err.Error())
		return
	}
	// The check writes and reads generated files in custom/, so serialize both
	// target locks and file generation while validating.
	unlock, err := s.lockMgr.Acquire(r.Context(), "playbook.validate", target, me.Username, nil)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusRequestTimeout, "Validation canceled while waiting for target lock.")
		} else {
			writeError(w, http.StatusConflict, err.Error())
		}
		return
	}
	defer unlock()

	s.genMu.Lock()
	if err := s.generateWithLocked(genOptions{Playbooks: map[string]string{name: content}}); err != nil {
		s.genMu.Unlock()
		serverError(w, "write the Ansible files", err)
		return
	}
	res, err := run.Output(cmd, 2*time.Minute)
	if err != nil {
		_ = s.generateWithLocked(genOptions{})
		s.genMu.Unlock()
		s.failHost(w, r, me, "playbook.save", target, http.StatusBadGateway, err.Error())
		return
	}
	if res.Exit != 0 {
		// The text that was just tried must not stay in custom/: write what is stored.
		if gerr := s.generateWithLocked(genOptions{}); gerr != nil {
			s.recordFrom(clientIP(r), me, "playbook.save", target, store.ResultFailed, "could not restore the generated files")
		}
		s.genMu.Unlock()
		detail := strings.TrimSpace(res.Stderr + "\n" + res.Stdout)
		if len(detail) > 4000 {
			detail = detail[:4000]
		}
		s.record(r, me, "playbook.save", target, store.ResultFailed, "Ansible does not accept it: "+firstLine(detail))
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "Ansible does not accept this playbook. Nothing was saved.", "detail": detail,
			"commands": []run.Shown{cmd.Shown()},
		})
		return
	}
	s.genMu.Unlock()

	if err := store.SavePlaybookWithBuilder(s.db, name, content, builderJSON, time.Now()); err != nil {
		s.record(r, me, "playbook.save", target, store.ResultFailed, "an internal error")
		serverError(w, "store the playbook", err)
		return
	}
	auditDetail := fmt.Sprintf("%d bytes, syntax OK", len(content))
	if builderJSON != "" {
		auditDetail = fmt.Sprintf("builder (%d tasks), %d bytes, syntax OK", builderTaskCount, len(content))
	}
	s.record(r, me, "playbook.save", target, store.ResultOK, auditDetail)
	writeJSON(w, http.StatusOK, map[string]any{
		"name":        name,
		"has_builder": builderJSON != "",
		"warnings":    warnings,
		"commands":    []run.Shown{cmd.Shown()},
	})
}

func (s *Server) exportPlaybook(w http.ResponseWriter, r *http.Request, me store.User) {
	name := r.PathValue("name")
	if ansible.CheckPlaybookName(name) != nil {
		writeError(w, http.StatusNotFound, "There is no such playbook.")
		return
	}
	p, err := store.GetPlaybook(s.db, name)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such playbook.")
		return
	}
	if err != nil {
		serverError(w, "read the playbook", err)
		return
	}
	in, err := s.buildAnsibleExportInput("ansible-"+name, map[string]string{name: p.Content}, false)
	if err != nil {
		serverError(w, "prepare Ansible export", err)
		return
	}
	archive, err := ansible.ExportBundle(in)
	if err != nil {
		serverError(w, "pack Ansible export", err)
		return
	}
	s.record(r, me, "playbook.export", "playbook "+name, store.ResultOK, fmt.Sprintf("%d bytes (.zip)", len(archive)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ansible-%s.zip"`, name))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive) // #nosec G705 -- zip archive binary download with Content-Type: application/zip
}

func (s *Server) exportAnsibleBundle(w http.ResponseWriter, r *http.Request, me store.User) {
	playbooks, err := store.AllPlaybooks(s.db)
	if err != nil {
		serverError(w, "read playbooks", err)
		return
	}
	in, err := s.buildAnsibleExportInput("infra-node-ansible", playbooks, true)
	if err != nil {
		serverError(w, "prepare Ansible export", err)
		return
	}
	archive, err := ansible.ExportBundle(in)
	if err != nil {
		serverError(w, "pack Ansible export", err)
		return
	}
	s.record(r, me, "ansible.export", "ansible bundle", store.ResultOK, fmt.Sprintf("%d bytes (.zip)", len(archive)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="infra-node-ansible.zip"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive) // #nosec G705 -- zip archive binary download with Content-Type: application/zip
}

func (s *Server) buildAnsibleExportInput(bundleName string, playbooks map[string]string, includeRoles bool) (ansible.ExportInput, error) {
	hosts, err := store.ListHosts(s.db)
	if err != nil {
		return ansible.ExportInput{}, err
	}
	groups, err := store.ListGroups(s.db)
	if err != nil {
		return ansible.ExportInput{}, err
	}
	hostVars, err := store.AllHostVaultVars(s.db)
	if err != nil {
		return ansible.ExportInput{}, err
	}
	groupVars, err := store.AllGroupVaultVars(s.db)
	if err != nil {
		return ansible.ExportInput{}, err
	}
	globalVault, err := store.ListGlobalVaultVars(s.db)
	if err != nil {
		return ansible.ExportInput{}, err
	}

	plansByName := map[string]ansible.HostPlan{}
	if includeRoles {
		ps, err := s.planSet()
		if err != nil {
			return ansible.ExportInput{}, err
		}
		for _, h := range hosts {
			if plan, ok := ps.plans[h.ID]; ok {
				plansByName[h.Name] = plan
			}
		}
	}

	globalPlain, globalEncKeys := splitVaultVarsForExport(globalVault)
	in := ansible.ExportInput{
		BundleName:          bundleName,
		Playbooks:           playbooks,
		IncludeRoles:        includeRoles,
		Plans:               plansByName,
		GlobalVars:          globalPlain,
		GlobalEncryptedKeys: globalEncKeys,
	}
	names := map[int64]string{}
	for _, h := range hosts {
		names[h.ID] = h.Name
		hv, heKeys := splitVaultVarsForExport(hostVars[h.ID])
		in.Hosts = append(in.Hosts, ansible.Host{
			Name: h.Name, Address: h.Address, Port: h.Port, User: h.User,
			Vars: hv, EncryptedKeys: heKeys,
		})
	}
	for _, g := range groups {
		gv, geKeys := splitVaultVarsForExport(groupVars[g.ID])
		ag := ansible.Group{Name: g.Name, Vars: gv, EncryptedKeys: geKeys}
		for _, id := range g.HostIDs {
			ag.Hosts = append(ag.Hosts, names[id])
		}
		in.Groups = append(in.Groups, ag)
	}
	return in, nil
}

func (s *Server) deletePlaybook(w http.ResponseWriter, r *http.Request, me store.User) {
	name := r.PathValue("name")
	target := "playbook " + name
	if ansible.CheckPlaybookName(name) != nil {
		writeError(w, http.StatusNotFound, "There is no such playbook.")
		return
	}
	if err := store.DeletePlaybook(s.db, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such playbook.")
			return
		}
		s.record(r, me, "playbook.delete", target, store.ResultFailed, "an internal error")
		serverError(w, "delete the playbook", err)
		return
	}
	s.record(r, me, "playbook.delete", target, store.ResultOK, "")
	w.WriteHeader(http.StatusNoContent)
}

// runPlaybook is Plan, Preview and Apply of a custom playbook against a host or a
// group. The playbook's own "hosts:" line still applies: the run is limited to the
// chosen hosts, so it can only narrow, never widen.
func (s *Server) runPlaybook(w http.ResponseWriter, r *http.Request, me store.User) {
	name := r.PathValue("name")
	if ansible.CheckPlaybookName(name) != nil {
		writeError(w, http.StatusNotFound, "There is no such playbook.")
		return
	}
	var req configureReq
	if !readJSON(w, r, &req) {
		return
	}
	switch req.Mode {
	case "plan", "preview", "apply":
	default:
		writeError(w, http.StatusBadRequest, "The mode is plan, preview or apply.")
		return
	}
	if req.Serial != 0 {
		writeError(w, http.StatusBadRequest, "Set serial in the playbook itself to run a custom playbook one host at a time.")
		return
	}
	p, err := store.GetPlaybook(s.db, name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such playbook.")
			return
		}
		serverError(w, "read the playbook", err)
		return
	}
	checkOpts := ansible.CheckPlaybookOptions{}
	playbookRel := "custom/" + name + ".yml"
	if src, ok := s.gitSourceForPlaybook(name); ok && src.Kind == "playbook" {
		repoDir := s.gitPlaybookDir(name)
		checkOpts = ansible.CheckPlaybookOptions{
			AllowRelativeRepoFiles: true,
			RepoRoot:               repoDir,
		}
		if safeEntry, err := gitops.CleanRepoFilePath(src.FilePath); err == nil {
			if _, statErr := os.Stat(filepath.Join(repoDir, filepath.FromSlash(safeEntry))); statErr == nil {
				playbookRel = "git/" + name + "/" + safeEntry
			}
		}
	}
	if err := ansible.CheckPlaybookContentWithOptions(p.Content, checkOpts); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tags, terr := parseTagsInput(req.Tags, req.TagsExpr)
	if terr != nil {
		writeError(w, http.StatusBadRequest, terr.Error())
		return
	}
	if req.HostID > 0 || req.GroupID > 0 {
		if !s.requireTargetScope(w, r, me, req.GroupID, req.HostID, ActionPlaybooks) {
			return
		}
	}
	filter := runFilter{HostIDs: req.HostIDs, Environment: req.Environment, LimitHosts: req.LimitHosts, Tags: tags}
	label, targetName, env, hosts, rerr := s.candidatesFiltered(me, ActionPlaybooks, req.GroupID, req.HostID, filter)
	if rerr != nil {
		writeError(w, rerr.status, rerr.msg)
		return
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })

	policy, _ := s.loadGuardrailPolicy()
	gr := evaluatePlaybookGuardrails(policy, p)
	ts := targetSet{
		Label: name + " on " + label, TargetName: targetName, Environment: env, ConfirmTarget: req.ConfirmTarget, Hosts: hosts,
		Roles: map[string][]string{}, Hashes: map[int64]map[string]string{}, Overrides: map[string]ansible.HostPlan{},
		Playbook: playbookRel, Tags: tags, ActionPrefix: "playbook",
		Guardrails: &gr, AckWarnings: cleanAckWarnings(req.AcknowledgedWarnings), TakeSnapshot: req.TakeSnapshot,
		Meta: store.RunTargetMeta{
			Endpoint:    "/api/playbooks/" + name + "/run",
			Mode:        req.Mode,
			HostID:      req.HostID,
			GroupID:     req.GroupID,
			HostIDs:     req.HostIDs,
			Environment: env,
			TargetName:  targetName,
			Tags:        tags,
			Playbook:    name,
		},
	}
	for _, h := range hosts {
		ts.Roles[h.Name] = []string{}
	}
	s.execute(w, r, me, ts, req.Mode)
}
