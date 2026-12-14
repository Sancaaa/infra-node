package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"time"

	"infra-node/internal/ansible"
	"infra-node/internal/run"
	"infra-node/internal/store"
)

// Configuring hosts: the same four steps every time, in plain words.
//
//	plan         who will be configured with what, and what the commands are
//	preview      ansible-playbook --check --diff: what would change, with the diffs
//	apply        ansible-playbook for real, with a live log, then a recap
//	check_again  a second real run, to see that it changes nothing

type configureReq struct {
	Mode                 string   `json:"mode"`
	HostID               int64    `json:"host_id"`
	GroupID              int64    `json:"group_id"`
	HostIDs              []int64  `json:"host_ids,omitempty"`
	Environment          string   `json:"environment,omitempty"`
	LimitHosts           []string `json:"limit_hosts,omitempty"`
	Role                 string   `json:"role"` // one role alone (--tags), or "" for the whole profile
	Tags                 []string `json:"tags,omitempty"`
	TagsExpr             string   `json:"tags_expr,omitempty"`
	Serial               int      `json:"serial"` // rolling: this many hosts at a time, stopping at a failure; 0 is all at once
	AcknowledgedWarnings []string `json:"acknowledged_warnings"`
	TakeSnapshot         *bool    `json:"take_snapshot"`
	ConfirmTarget        string   `json:"confirm_target"`
}

// maxSerial is the most hosts that may be done at a time in a rolling run.
const maxSerial = 50

func (s *Server) configure(w http.ResponseWriter, r *http.Request, me store.User) {
	var req configureReq
	if !readJSON(w, r, &req) {
		return
	}
	switch req.Mode {
	case "plan", "preview", "apply", "check_again":
	default:
		writeError(w, http.StatusBadRequest, "The mode is plan, preview, apply or check_again.")
		return
	}
	if req.Serial < 0 || req.Serial > maxSerial {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Rolling is 0 (all at once) to %d hosts at a time.", maxSerial))
		return
	}
	tags, terr := parseTagsInput(req.Tags, req.TagsExpr)
	if terr != nil {
		writeError(w, http.StatusBadRequest, terr.Error())
		return
	}
	if !s.requireTargetScope(w, r, me, req.GroupID, req.HostID, ActionOperate) {
		return
	}
	real := req.Mode == "apply" || req.Mode == "check_again"

	filter := runFilter{HostIDs: req.HostIDs, Environment: req.Environment, LimitHosts: req.LimitHosts, Tags: tags}
	ts, rerr := s.targetsFiltered(me, ActionOperate, req.GroupID, req.HostID, filter, req.Role, real)
	if rerr != nil {
		writeError(w, rerr.status, rerr.msg)
		return
	}
	ts.Playbook, ts.Role, ts.Tags, ts.Serial, ts.ActionPrefix = "site.yml", req.Role, tags, req.Serial, "config"
	ts.TakeSnapshot = req.TakeSnapshot
	ts.ConfirmTarget = req.ConfirmTarget
	ts.Meta = store.RunTargetMeta{
		Endpoint:    "/api/configure",
		Mode:        req.Mode,
		HostID:      req.HostID,
		GroupID:     req.GroupID,
		HostIDs:     req.HostIDs,
		Environment: ts.Environment,
		TargetName:  ts.TargetName,
		Role:        req.Role,
		Tags:        tags,
		Playbook:    "site.yml",
		Serial:      req.Serial,
	}
	gr := evaluateHostProfileGuardrails(ts.Hosts, ts.Roles)
	if len(gr.Items) > 0 {
		ts.Guardrails = &gr
	}
	ts.AckWarnings = cleanAckWarnings(req.AcknowledgedWarnings)
	s.execute(w, r, me, ts, req.Mode)
}

// execute runs a playbook on the hosts of a targetSet: says what it would be
// (plan), tries it without changing anything (preview), or does it with a live
// log (apply). Every kind of run goes through here, so the one-at-a-time rule and
// the writing of the files are in one place.
func (s *Server) execute(w http.ResponseWriter, r *http.Request, me store.User, ts targetSet, mode string) {
	if mode == "plan" {
		s.planAnswer(w, ts)
		return
	}
	if mode == "apply" && ts.Guardrails != nil {
		if ts.Guardrails.Status == guardrailStatusBlocked {
			s.failHost(w, r, me, ts.ActionPrefix+".apply", ts.Label, http.StatusBadRequest, strings.Join(ts.Guardrails.Items, "; "))
			return
		}
		if ts.Guardrails.Status == guardrailStatusWarning && len(ts.AckWarnings) == 0 {
			s.failHost(w, r, me, ts.ActionPrefix+".apply", ts.Label, http.StatusBadRequest, "Confirm the guardrail warnings before running this playbook.")
			return
		}
	}
	if (mode == "apply" || mode == "check_again") && ts.Environment == store.EnvProd && ts.TargetName != "" &&
		(ts.ActionPrefix == "config" || ts.ActionPrefix == "patch" || ts.ActionPrefix == "playbook") {
		if err := checkTypedConfirmation(ts.ConfirmTarget, ts.TargetName, "prod "+ts.Label); err != nil {
			s.failHost(w, r, me, ts.ActionPrefix+"."+mode, ts.Label, http.StatusBadRequest, err.Error())
			return
		}
	}
	if mode == "check_again" && ts.Playbook != "site.yml" {
		writeError(w, http.StatusBadRequest, "Check again is for the template config playbook only.")
		return
	}
	if len(ts.Hosts) == 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "There is nothing to configure.", "skipped": ts.Skipped, "notes": ts.Notes,
		})
		return
	}

	names := make([]string, len(ts.Hosts))
	hostIDs := make([]int64, len(ts.Hosts))
	for i, h := range ts.Hosts {
		names[i] = h.Name
		hostIDs[i] = h.ID
	}
	cmd, err := s.ansible.PlaybookRunWithOpts(ts.Playbook, ansible.RunOpts{
		Limit: names,
		Role:  ts.Role,
		Tags:  ts.Tags,
		Check: mode == "preview",
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
	unlock, err := s.lockMgr.Acquire(r.Context(), "ansible."+ts.ActionPrefix+"."+mode, ts.Label, me.Username, hostIDs)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusRequestTimeout, "Run was cancelled while waiting for target host locks.")
		} else {
			writeError(w, http.StatusConflict, "Run was cancelled while waiting for target host locks.")
		}
		return
	}
	defer unlock()

	if err := s.generateWith(genOptions{Overrides: ts.Overrides, Serial: ts.Serial, Access: ts.Access}); err != nil {
		serverError(w, "write the Ansible files", err)
		return
	}
	if mode == "preview" {
		s.runPreview(w, me, ts, cmd)
		return
	}
	if mode == "apply" && (ts.ActionPrefix == "config" || ts.ActionPrefix == "patch" || ts.ActionPrefix == "playbook") {
		policy, _ := s.loadSnapshotPolicy()
		if wantAutoSnapshot(policy, ts.TakeSnapshot) {
			if pveMachines, merr := s.proxmoxMachinesForHosts(ts.Hosts); merr == nil && len(pveMachines) > 0 {
				snapCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
				_, serr := s.takePreChangeSnapshots(snapCtx, r, me, policy, pveMachines, ts.ActionPrefix)
				cancel()
				if serr != nil {
					writeError(w, http.StatusBadGateway, serr.Error())
					return
				}
			}
		}
	}
	s.runForReal(w, r, me, ts, cmd, mode)
}

// planAnswer says what a run would be, without running anything: who is
// configured with which roles, who is left out and why, and the two commands.
func (s *Server) planAnswer(w http.ResponseWriter, ts targetSet) {
	role := ts.Role
	type target struct {
		Name  string   `json:"name"`
		Roles []string `json:"roles"`
	}
	hosts := make([]target, len(ts.Hosts))
	names := make([]string, len(ts.Hosts))
	for i, h := range ts.Hosts {
		hosts[i] = target{Name: h.Name, Roles: ts.Roles[h.Name]}
		names[i] = h.Name
	}
	answer := map[string]any{
		"label": ts.Label, "hosts": hosts, "skipped": ts.Skipped, "notes": ts.Notes, "serial": ts.Serial,
		"environment": ts.Environment, "target_name": ts.TargetName,
		"requires_confirm": ts.Environment == store.EnvProd && ts.TargetName != "" &&
			(ts.ActionPrefix == "config" || ts.ActionPrefix == "patch" || ts.ActionPrefix == "playbook"),
	}
	if ts.Guardrails != nil {
		answer["guardrails"] = ts.Guardrails
	}
	if ts.ActionPrefix == "config" || ts.ActionPrefix == "patch" || ts.ActionPrefix == "playbook" {
		policy, _ := s.loadSnapshotPolicy()
		answer["snapshot_policy"] = policy
		if pveMachines, merr := s.proxmoxMachinesForHosts(ts.Hosts); merr == nil && len(pveMachines) > 0 {
			pveHosts := make([]string, len(pveMachines))
			for i, pm := range pveMachines {
				pveHosts[i] = pm.Name
			}
			answer["proxmox_hosts"] = pveHosts
		} else {
			answer["proxmox_hosts"] = []string{}
		}
	}
	if len(names) > 0 {
		var commands []run.Shown
		for _, check := range []bool{true, false} {
			if c, err := s.ansible.PlaybookRunWithOpts(ts.Playbook, ansible.RunOpts{Limit: names, Role: role, Tags: ts.Tags, Check: check}); err == nil {
				commands = append(commands, c.Shown())
			}
		}
		answer["commands"] = commands // the dry run, then the real one
	}
	writeJSON(w, http.StatusOK, answer)
}

// ------------------------------------------------------------------ preview

type change struct {
	Role      string `json:"role"`
	Title     string `json:"title"`
	Diff      string `json:"diff,omitempty"`
	DiffLabel string `json:"diff_label,omitempty"`
}

type problem struct {
	Task    string `json:"task"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

type hostPreview struct {
	Name    string    `json:"name"`
	Roles   []string  `json:"roles"`
	Changes []change  `json:"changes"`
	Errors  []problem `json:"errors"`
	Down    string    `json:"down,omitempty"` // it could not be reached
}

// tasksOf reads the tasks of a run for one host: what changed, and what failed.
func tasksOf(parsed ansible.PlaybookResult, host string) (changes []change, errs []problem, down string) {
	changes, errs = []change{}, []problem{}
	for _, t := range parsed.Tasks {
		role, title := ansible.SplitTaskName(t.Name)
		switch t.Hosts[host] {
		case "changed":
			changes = append(changes, change{Role: role, Title: title, Diff: t.Diffs[host]})
		case "failed":
			msg := t.Errors[host]
			errs = append(errs, problem{Task: title, Message: msg, Hint: ansible.Explain(msg)})
		case "unreachable":
			down = t.Errors[host]
			if down == "" {
				down = "unreachable"
			}
		}
	}
	return changes, errs, down
}

// runPreview runs the dry run and says, host by host, what would change.
func (s *Server) runPreview(w http.ResponseWriter, me store.User, ts targetSet, cmd run.Command) {
	secrets := s.streamSecrets()
	res, err := run.Output(cmd, 15*time.Minute)
	if err != nil {
		msg := scrubSecrets(err.Error(), secrets)
		s.recordPreviewRun(me, ts, cmd, msg, nil, msg, false)
		writeError(w, http.StatusBadGateway, msg)
		return
	}
	res.Stdout = scrubSecrets(res.Stdout, secrets)
	res.Stderr = scrubSecrets(res.Stderr, secrets)
	parsed := ansible.ParsePlaybook(res.Stdout)
	if len(parsed.Recap) == 0 && res.Exit != 0 {
		s.recordPreviewRun(me, ts, cmd, strings.TrimSpace(res.Stdout+"\n"+res.Stderr), nil, "Ansible failed before preview completed", false)
		s.ansibleFailed(w, res, cmd)
		return
	}

	hosts := make([]hostPreview, len(ts.Hosts))
	var failedHosts []string
	changedCount := 0
	for i, h := range ts.Hosts {
		hp := hostPreview{Name: h.Name, Roles: ts.Roles[h.Name]}
		hp.Changes, hp.Errors, hp.Down = tasksOf(parsed, h.Name)
		changedCount += len(hp.Changes)
		if len(hp.Errors) > 0 || hp.Down != "" {
			failedHosts = append(failedHosts, h.Name)
		}
		if hp.Down != "" {
			hp.Down = ansibleSentence(hp.Down)
		}
		hosts[i] = hp
	}
	summary := fmt.Sprintf("Dry run (%d hosts, %d changes, %d failed)", len(ts.Hosts), changedCount, len(failedHosts))
	runID := s.recordPreviewRun(me, ts, cmd, strings.TrimSpace(res.Stdout+"\n"+res.Stderr), failedHosts, summary, len(failedHosts) == 0)
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id": runID, "label": ts.Label, "hosts": hosts, "skipped": ts.Skipped, "notes": ts.Notes,
		"commands": []run.Shown{cmd.Shown()},
	})
}

// ansibleSentence is Ansible's message with, when it is a known one, the sentence
// that says what to do first.
func ansibleSentence(msg string) string {
	if sentence := ansible.Explain(msg); sentence != "" {
		return sentence
	}
	return msg
}

// ------------------------------------------------------------- apply (a log)

type hostRun struct {
	Name    string            `json:"name"`
	OK      bool              `json:"ok"`
	Recap   *ansible.RecapRow `json:"recap,omitempty"`
	Changed []string          `json:"changed"` // the tasks that changed something
	Failure string            `json:"failure,omitempty"`
	// NotReached: a rolling run stopped at an earlier host and never got here.
	// The host was left exactly as it was, so it is neither a success nor a
	// failure, and nothing is recorded about it.
	NotReached bool `json:"not_reached,omitempty"`
}

// reached says whether the run did anything on a host: the recap has a row for it
// with something in it.
func reached(row *ansible.RecapRow) bool {
	return row != nil && row.Ok+row.Changed+row.Failed+row.Unreachable+row.Skipped+row.Rescued+row.Ignored > 0
}

// runForReal streams an Ansible run to the page as it happens (Server-Sent
// Events: a line for each line of output, then one "result", then "done"). It is
// a POST, never a GET: it changes hosts. It does not stop when the person closes
// the window: an apply half way would be worse than one that finishes.
func (s *Server) runForReal(w http.ResponseWriter, r *http.Request, me store.User, ts targetSet, cmd run.Command, mode string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "Streaming is not supported here.")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	out := &sseWriter{w: w, flusher: flusher}

	action := ts.ActionPrefix + ".apply"
	if mode == "check_again" {
		action = ts.ActionPrefix + ".check_again"
	}
	hostNames := make([]string, len(ts.Hosts))
	for i, h := range ts.Hosts {
		hostNames[i] = h.Name
	}
	runID := s.startPersistedRun(me, ts.ActionPrefix, action, ts.Label, ts.Meta, false, ts.Tags, hostNames)

	// The log starts with "$ command" (run.Stream), and is kept to be read again.
	secrets := s.streamSecrets()
	var log bytes.Buffer
	sw := newScrubWriter(io.MultiWriter(out, &log), secrets...)
	exit, err := run.Stream(cmd, sw, run.DefaultStreamTimeout)
	_ = sw.Flush()
	if err != nil {
		msg := scrubSecrets(err.Error(), secrets)
		s.finishPersistedRun(runID, store.RunStatusFailed, hostNames, msg, log.String())
		s.record(r, me, action, ts.Label, store.ResultFailed, msg)
		hostIDs := make([]int64, 0, len(ts.Hosts))
		for _, h := range ts.Hosts {
			hostIDs = append(hostIDs, h.ID)
		}
		s.notify(telegramAlert{
			Severity: "critical",
			Title:    "Run failed: " + ts.Label,
			Detail:   msg,
			LinkHash: "#/audit",
			HostIDs:  hostIDs,
		})
		out.finish(errors.New(msg))
		return
	}

	parsed := ansible.ParsePlaybook(log.String())
	answer, failedHosts, summary, failures := s.recordRunWithMeta(r, me, ts, parsed, mode, action)
	if runID != "" {
		answer["run_id"] = runID
	}
	out.result(answer)

	if len(parsed.Recap) == 0 && exit != 0 {
		// Ansible stopped before it reached any host: a syntax error, a missing
		// collection, an inventory it could not read.
		msg := ansibleSentence(log.String())
		if msg == log.String() {
			msg = "the log above says why"
		}
		s.finishPersistedRun(runID, store.RunStatusFailed, failedHosts, firstLine(msg), log.String())
		hostIDs := make([]int64, 0, len(ts.Hosts))
		for _, h := range ts.Hosts {
			hostIDs = append(hostIDs, h.ID)
		}
		s.notify(telegramAlert{
			Severity: "critical",
			Title:    "Run failed: " + ts.Label,
			Detail:   firstLine(msg),
			LinkHash: "#/audit",
			HostIDs:  hostIDs,
		})
		out.finish(fmt.Errorf("Ansible stopped before it configured anything (exit %d): %s", exit, firstLine(msg)))
		return
	}
	status := store.RunStatusOK
	if failures > 0 || exit != 0 {
		status = store.RunStatusFailed
	}
	s.finishPersistedRun(runID, status, failedHosts, summary, log.String())
	out.finish(nil)
}

// recordRun turns a finished run into what is stored and what the page shows:
// the state of each host, and a line of History for the run.
func (s *Server) recordRun(r *http.Request, me store.User, ts targetSet, parsed ansible.PlaybookResult, mode, action string) map[string]any {
	answer, _, _, _ := s.recordRunWithMeta(r, me, ts, parsed, mode, action)
	return answer
}

func (s *Server) recordRunWithMeta(r *http.Request, me store.User, ts targetSet, parsed ansible.PlaybookResult, mode, action string) (map[string]any, []string, string, int) {
	now := time.Now()
	hosts := make([]hostRun, len(ts.Hosts))
	failures, changedTotal, notReached := 0, 0, 0

	for i, h := range ts.Hosts {
		changes, errs, down := tasksOf(parsed, h.Name)
		hr := hostRun{Name: h.Name, Changed: []string{}}
		for _, c := range changes {
			hr.Changed = append(hr.Changed, c.Title)
		}
		for _, row := range parsed.Recap {
			if row.Host == h.Name {
				row := row
				hr.Recap = &row
			}
		}

		switch {
		case !reached(hr.Recap) && ts.Serial > 0:
			hr.NotReached = true
		case hr.Recap == nil:
			hr.Failure = "Ansible stopped before it reached this host."
		case hr.Recap.Unreachable > 0:
			hr.Failure = "It could not be reached: " + ansibleSentence(firstNonEmpty(down, "unreachable"))
		case hr.Recap.Failed > 0 && len(errs) > 0:
			hr.Failure = errs[0].Task + ": " + ansibleSentence(errs[0].Message)
		case hr.Recap.Failed > 0:
			hr.Failure = "A task failed."
		}
		hr.OK = hr.Failure == "" && !hr.NotReached
		if !hr.OK && !hr.NotReached {
			failures++
		}
		if hr.NotReached {
			notReached++
		}
		changedTotal += len(hr.Changed)

		switch {
		case ts.Playbook != "site.yml" || hr.NotReached:
			// Only the profiles' playbook writes to a host's configuration record.
			// Update packages, Access and custom playbooks report through Done.
		case mode == "check_again" && hr.OK:
			// A second run is a check, not a configuration: it only says whether
			// anything would change again.
			if err := store.SetIdempotent(s.db, h.ID, len(hr.Changed) == 0); err != nil && !errors.Is(err, store.ErrNotFound) {
				slog.Error("record the verdict", "host", h.Name, "err", err)
			}
			if len(hr.Changed) == 0 {
				s.clearHostCompliance(h.ID)
				s.clearAnsibleDriftAlert(h.ID)
			}
		default:
			detail := hr.Failure
			if hr.OK {
				detail = fmt.Sprintf("%d changes", len(hr.Changed))
				s.clearHostCompliance(h.ID)
				s.clearAnsibleDriftAlert(h.ID)
			}
			if err := store.RecordRun(s.db, h.ID, hr.OK, detail, ts.Hashes[h.ID], now); err != nil {
				slog.Error("record the run", "host", h.Name, "err", err)
			}
		}
		hosts[i] = hr
	}

	result := store.ResultOK
	var failedHostNames []string
	if failures > 0 {
		result = store.ResultFailed
		var failedIDs []int64
		var failLines []string
		for i, hr := range hosts {
			if !hr.OK && !hr.NotReached {
				failedIDs = append(failedIDs, ts.Hosts[i].ID)
				failedHostNames = append(failedHostNames, hr.Name)
				failLines = append(failLines, hr.Name+": "+hr.Failure)
			}
		}
		s.notify(telegramAlert{
			Severity: "critical",
			Title:    "Run failed: " + ts.Label,
			Detail:   strings.Join(failLines, "\n"),
			LinkHash: "#/audit",
			HostIDs:  failedIDs,
		})
	}
	roles := map[string]bool{}
	for _, rs := range ts.Roles {
		for _, role := range rs {
			roles[role] = true
		}
	}
	names := make([]string, 0, len(roles))
	for role := range roles {
		names = append(names, role)
	}
	detail := fmt.Sprintf("%d hosts, %d failed, %d changes", len(hosts), failures, changedTotal)
	if notReached > 0 {
		detail += fmt.Sprintf(", %d not reached (left as they were)", notReached)
	}
	if ts.Serial > 0 {
		detail += fmt.Sprintf(", %d at a time", ts.Serial)
	}
	if ts.ActionPrefix == "config" {
		detail += "; roles: " + strings.Join(slices.Sorted(slices.Values(names)), ", ")
	}
	if len(ts.AckWarnings) > 0 {
		detail += " [acknowledged: " + strings.Join(ts.AckWarnings, "; ") + "]"
	}
	s.record(r, me, action, ts.Label, result, detail)

	idem, changedAgain := ansible.Idempotent(parsed)
	answer := map[string]any{
		"mode": mode, "label": ts.Label, "hosts": hosts, "skipped": ts.Skipped, "notes": ts.Notes,
		"serial": ts.Serial, "not_reached": notReached,
	}
	if ts.Done != nil && mode == "apply" {
		for k, v := range ts.Done(hosts) {
			answer[k] = v
		}
	}
	if mode == "check_again" {
		again := []string{}
		for _, t := range changedAgain {
			_, title := ansible.SplitTaskName(t.Name)
			again = append(again, title)
		}
		answer["idempotent"] = idem
		answer["changed_again"] = again
	}
	return answer, failedHostNames, detail, failures
}

func (s *Server) clearAnsibleDriftAlert(hostID int64) {
	s.alertMu.Lock()
	prevName, ok := s.ansDriftAlerted[hostID]
	if ok {
		delete(s.ansDriftAlerted, hostID)
	}
	s.alertMu.Unlock()
	if ok {
		s.notify(telegramAlert{
			Resolved: true,
			Title:    "Ansible drift resolved: " + prevName,
			LinkHash: "#/",
			HostIDs:  []int64{hostID},
		})
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
