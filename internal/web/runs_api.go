package web

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"infra-node/internal/ansible"
	"infra-node/internal/run"
	"infra-node/internal/store"
)

func (s *Server) startPersistedRun(me store.User, kind, action, target string, meta store.RunTargetMeta, dryRun bool, tags, limitHosts []string) string {
	if s.db == nil {
		return ""
	}
	rec, err := store.CreateRun(s.db, store.RunRecord{
		Kind:       kind,
		Action:     action,
		Target:     target,
		TargetMeta: meta,
		UserID:     me.ID,
		Username:   me.Username,
		Status:     store.RunStatusRunning,
		DryRun:     dryRun,
		Tags:       strings.Join(tags, ","),
		LimitExpr:  strings.Join(limitHosts, ","),
		StartedAt:  s.clock().Unix(),
	})
	if err != nil {
		slog.Warn("persist run start failed", "action", action, "err", err)
		return ""
	}
	return rec.ID
}

func (s *Server) finishPersistedRun(runID, status string, failedHosts []string, summary, logText string) {
	if s.db == nil || runID == "" {
		return
	}
	if err := store.FinishRun(s.db, runID, status, failedHosts, summary, logText, s.clock()); err != nil {
		slog.Warn("persist run finish failed", "run_id", runID, "err", err)
		return
	}
	_, _ = store.PruneOldRuns(s.db, store.DefaultMaxPersistedRuns)
}

func (s *Server) recordPreviewRun(me store.User, ts targetSet, cmd run.Command, logText string, failedHosts []string, summary string, ok bool) string {
	if s.db == nil {
		return ""
	}
	status := store.RunStatusOK
	if !ok {
		status = store.RunStatusFailed
	}
	names := make([]string, len(ts.Hosts))
	for i, h := range ts.Hosts {
		names[i] = h.Name
	}
	meta := ts.Meta
	meta.Mode = "preview"
	rec, err := store.CreateRun(s.db, store.RunRecord{
		Kind:        ts.ActionPrefix,
		Action:      ts.ActionPrefix + ".preview",
		Target:      ts.Label,
		TargetMeta:  meta,
		UserID:      me.ID,
		Username:    me.Username,
		Status:      status,
		DryRun:      true,
		Tags:        strings.Join(ts.Tags, ","),
		LimitExpr:   strings.Join(names, ","),
		FailedHosts: failedHosts,
		Summary:     summary,
		LogText:     "$ " + cmd.Shown().Command + "\n" + logText,
		StartedAt:   s.clock().Unix(),
		FinishedAt:  s.clock().Unix(),
	})
	if err != nil {
		slog.Warn("persist preview run failed", "err", err)
		return ""
	}
	_, _ = store.PruneOldRuns(s.db, store.DefaultMaxPersistedRuns)
	return rec.ID
}

func (s *Server) canViewRun(me store.User, rec store.RunRecord) (bool, error) {
	sc, err := s.loadUserScope(me)
	if err != nil {
		return false, err
	}
	if sc.admin || !sc.scoped || rec.UserID == me.ID {
		return true, nil
	}
	if rec.TargetMeta.HostID > 0 {
		return sc.canHost(rec.TargetMeta.HostID, ActionView), nil
	}
	if rec.TargetMeta.GroupID > 0 {
		return sc.canGroup(rec.TargetMeta.GroupID, ActionView), nil
	}
	return false, nil
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request, me store.User) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	filter := store.RunListFilter{
		Status: q.Get("status"),
		Kind:   q.Get("kind"),
		Limit:  limit,
	}
	if filter.Status != "" {
		switch filter.Status {
		case store.RunStatusRunning, store.RunStatusOK, store.RunStatusFailed, store.RunStatusCanceled:
		default:
			writeError(w, http.StatusBadRequest, "Invalid run status filter.")
			return
		}
	}
	runs, err := store.ListRuns(s.db, filter)
	if err != nil {
		serverError(w, "list runs", err)
		return
	}
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "check user scope", err)
		return
	}
	if sc.scoped && !sc.admin {
		visible := make([]store.RunRecord, 0, len(runs))
		for _, rec := range runs {
			ok, _ := s.canViewRun(me, rec)
			if ok {
				visible = append(visible, rec)
			}
		}
		runs = visible
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request, me store.User) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || len(id) > 64 {
		writeError(w, http.StatusNotFound, "There is no such run.")
		return
	}
	rec, err := store.GetRun(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such run.")
		return
	}
	if err != nil {
		serverError(w, "read run", err)
		return
	}
	ok, err := s.canViewRun(me, rec)
	if err != nil {
		serverError(w, "check user scope", err)
		return
	}
	if !ok {
		writeError(w, http.StatusForbidden, "You do not have permission to view this run.")
		return
	}
	sc, _ := s.loadUserScope(me)
	retryable := len(rec.FailedHosts) > 0 &&
		(rec.TargetMeta.Endpoint == "/api/configure" || rec.TargetMeta.Endpoint == "/api/patch" || strings.HasPrefix(rec.TargetMeta.Endpoint, "/api/playbooks/")) &&
		sc.canAction(me, ActionOperate)

	writeJSON(w, http.StatusOK, map[string]any{
		"run":       rec,
		"retryable": retryable,
	})
}

// retryRun re-runs only rec.FailedHosts from a partially failed persisted run,
// enforcing RBAC scope and Stage 13 Prod Typed Confirmation.
func (s *Server) retryRun(w http.ResponseWriter, r *http.Request, me store.User) {
	id := strings.TrimSpace(r.PathValue("id"))
	rec, err := store.GetRun(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such run.")
		return
	}
	if err != nil {
		serverError(w, "read run", err)
		return
	}
	if len(rec.FailedHosts) == 0 {
		writeError(w, http.StatusBadRequest, "This run has no failed hosts to retry.")
		return
	}

	var req struct {
		Mode                 string   `json:"mode"`
		ConfirmTarget        string   `json:"confirm_target"`
		TakeSnapshot         *bool    `json:"take_snapshot"`
		Tags                 []string `json:"tags"`
		TagsExpr             string   `json:"tags_expr"`
		Serial               int      `json:"serial"`
		AcknowledgedWarnings []string `json:"acknowledged_warnings"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "apply"
	}
	switch mode {
	case "plan", "preview", "apply":
	default:
		writeError(w, http.StatusBadRequest, "Mode must be plan, preview, or apply.")
		return
	}

	tags := rec.TargetMeta.Tags
	if len(req.Tags) > 0 || strings.TrimSpace(req.TagsExpr) != "" {
		var terr error
		tags, terr = parseTagsInput(req.Tags, req.TagsExpr)
		if terr != nil {
			writeError(w, http.StatusBadRequest, terr.Error())
			return
		}
	}
	serial := req.Serial
	if serial == 0 {
		serial = rec.TargetMeta.Serial
	}

	filter := runFilter{
		HostIDs:    rec.TargetMeta.HostIDs,
		LimitHosts: rec.FailedHosts,
		Tags:       tags,
	}

	switch {
	case rec.TargetMeta.Endpoint == "/api/configure" || rec.Kind == "config":
		if !s.requireTargetScope(w, r, me, rec.TargetMeta.GroupID, rec.TargetMeta.HostID, ActionOperate) {
			return
		}
		ts, rerr := s.targetsFiltered(me, ActionOperate, rec.TargetMeta.GroupID, rec.TargetMeta.HostID, filter, rec.TargetMeta.Role, mode == "apply")
		if rerr != nil {
			writeError(w, rerr.status, rerr.msg)
			return
		}
		ts.Playbook, ts.Role, ts.Tags, ts.Serial, ts.ActionPrefix = "site.yml", rec.TargetMeta.Role, tags, serial, "config"
		ts.TakeSnapshot = req.TakeSnapshot
		ts.ConfirmTarget = req.ConfirmTarget
		ts.Meta = rec.TargetMeta
		ts.Meta.Mode = mode
		ts.Meta.Tags = tags
		ts.Meta.Serial = serial
		gr := evaluateHostProfileGuardrails(ts.Hosts, ts.Roles)
		if len(gr.Items) > 0 {
			ts.Guardrails = &gr
		}
		ts.AckWarnings = cleanAckWarnings(req.AcknowledgedWarnings)
		s.execute(w, r, me, ts, mode)

	case rec.TargetMeta.Endpoint == "/api/patch" || rec.Kind == "patch":
		if !s.requireTargetScope(w, r, me, rec.TargetMeta.GroupID, rec.TargetMeta.HostID, ActionOperate) {
			return
		}
		if serial == 0 {
			serial = 1
		}
		label, targetName, env, hosts, rerr := s.candidatesFiltered(me, ActionOperate, rec.TargetMeta.GroupID, rec.TargetMeta.HostID, filter)
		if rerr != nil {
			writeError(w, rerr.status, rerr.msg)
			return
		}
		ts := targetSet{
			Label: label, TargetName: targetName, Environment: env, ConfirmTarget: req.ConfirmTarget,
			Roles: map[string][]string{}, Hashes: map[int64]map[string]string{}, Overrides: map[string]ansible.HostPlan{},
			Playbook: "patch.yml", Tags: tags, Serial: serial, ActionPrefix: "patch", TakeSnapshot: req.TakeSnapshot,
			Meta: rec.TargetMeta,
		}
		ts.Meta.Mode = mode
		ts.Meta.Tags = tags
		for _, h := range hosts {
			if !canRoot(h) {
				ts.Skipped = append(ts.Skipped, skip{h.Name, "the dashboard has no sudo on it"})
				continue
			}
			ts.Hosts = append(ts.Hosts, h)
			ts.Roles[h.Name] = []string{"update packages"}
		}
		sort.Slice(ts.Hosts, func(i, j int) bool { return ts.Hosts[i].Name < ts.Hosts[j].Name })
		if mode == "preview" {
			s.patchPreview(w, me, ts)
			return
		}
		s.execute(w, r, me, ts, mode)

	case strings.HasPrefix(rec.TargetMeta.Endpoint, "/api/playbooks/") || rec.Kind == "playbook":
		pbName := rec.TargetMeta.Playbook
		if ansible.CheckPlaybookName(pbName) != nil {
			writeError(w, http.StatusBadRequest, "Invalid playbook name on run record.")
			return
		}
		sc, _ := s.loadUserScope(me)
		if !sc.canAction(me, ActionPlaybooks) {
			writeError(w, http.StatusForbidden, "Only admins may retry custom playbooks.")
			return
		}
		p, perr := store.GetPlaybook(s.db, pbName)
		if errors.Is(perr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, fmt.Sprintf("Playbook %q no longer exists.", pbName))
			return
		}
		if perr != nil {
			serverError(w, "read playbook", perr)
			return
		}
		label, targetName, env, hosts, rerr := s.candidatesFiltered(me, ActionPlaybooks, rec.TargetMeta.GroupID, rec.TargetMeta.HostID, filter)
		if rerr != nil {
			writeError(w, rerr.status, rerr.msg)
			return
		}
		sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
		policy, _ := s.loadGuardrailPolicy()
		gr := evaluatePlaybookGuardrails(policy, p)
		ts := targetSet{
			Label: pbName + " on " + label, TargetName: targetName, Environment: env, ConfirmTarget: req.ConfirmTarget, Hosts: hosts,
			Roles: map[string][]string{}, Hashes: map[int64]map[string]string{}, Overrides: map[string]ansible.HostPlan{},
			Playbook: "custom/" + pbName + ".yml", Tags: tags, ActionPrefix: "playbook",
			Guardrails: &gr, AckWarnings: cleanAckWarnings(req.AcknowledgedWarnings), TakeSnapshot: req.TakeSnapshot,
			Meta: rec.TargetMeta,
		}
		ts.Meta.Mode = mode
		ts.Meta.Tags = tags
		for _, h := range hosts {
			ts.Roles[h.Name] = []string{}
		}
		s.execute(w, r, me, ts, mode)

	default:
		writeError(w, http.StatusBadRequest, "This run type does not support host retry.")
	}
}
