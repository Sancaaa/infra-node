package web

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/run"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Drift check, Adopt and State backups / Restore (IM8, OD-46 Stage 6).
// Every Terraform command uses the target's own workspace and tfMu so
// independent Proxmox targets do not block each other while preserving strict
// single-job serialization per workspace.

// ---------------------------------------------------------------------- drift

type driftReport struct {
	TargetID   int64            `json:"target_id,omitempty"`
	TargetName string           `json:"target_name,omitempty"`
	CheckedAt  int64            `json:"checked_at"`
	Items      []tf.DriftDetail `json:"items"`
}

func (s *Server) getLastDrift(targetID int64) *driftReport {
	rt := s.targetState(targetID)
	rt.driftMu.Lock()
	defer rt.driftMu.Unlock()
	if rt.lastDrift == nil {
		return nil
	}
	cp := *rt.lastDrift
	cp.Items = append([]tf.DriftDetail{}, rt.lastDrift.Items...)
	return &cp
}

func (s *Server) setLastDrift(targetID int64, r *driftReport) {
	rt := s.targetState(targetID)
	rt.driftMu.Lock()
	defer rt.driftMu.Unlock()
	rt.lastDrift = r
}

// allTargetDrifts combines the cached drift reports across all targets (and
// fallback target 0) for Overview and combined Machines display.
func (s *Server) allTargetDrifts() *driftReport {
	s.targetsMu.Lock()
	ids := make([]int64, 0, len(s.targetRuntimes))
	for tid := range s.targetRuntimes {
		ids = append(ids, tid)
	}
	s.targetsMu.Unlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	var latestAt int64
	var items []tf.DriftDetail
	hasAny := false
	for _, tid := range ids {
		d := s.getLastDrift(tid)
		if d == nil {
			continue
		}
		hasAny = true
		if d.CheckedAt > latestAt {
			latestAt = d.CheckedAt
		}
		items = append(items, d.Items...)
	}
	if !hasAny {
		return nil
	}
	if items == nil {
		items = []tf.DriftDetail{}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].TargetID != items[j].TargetID {
			return items[i].TargetID < items[j].TargetID
		}
		return items[i].Machine < items[j].Machine
	})
	return &driftReport{CheckedAt: latestAt, Items: items}
}

// runDriftCheckForTarget runs `terraform plan -refresh-only` in targetID's
// workspace and reads resource_drift. Caller must hold s.targetState(targetID).tfMu.
func (s *Server) runDriftCheckForTarget(targetID int64) (driftReport, []run.Shown, int, string, string) {
	if _, err := s.generateTerraformForTarget(targetID); err != nil {
		s.recordJobOutcome("drift", "failed", "could not write Terraform files")
		return driftReport{}, nil, http.StatusInternalServerError, "Could not write Terraform files.", ""
	}
	var targetName string
	if targetID > 0 {
		if t, err := store.GetProxmoxTarget(s.db, targetID); err == nil {
			targetName = t.Name
		}
	}

	s.markJobStart("drift")
	plan, planPath, cmds, status, msg, detail := s.runPlanForTarget(targetID, "drift-", "-refresh-only")
	if status != 0 {
		s.recordJobOutcome("drift", "failed", firstLine(msg))
		return driftReport{}, cmds, status, msg, detail
	}
	_ = os.Remove(planPath)

	items := make([]tf.DriftDetail, 0, len(plan.Drift))
	for _, c := range plan.Drift {
		dd := tf.ExplainDrift(c)
		dd.TargetID = targetID
		dd.TargetName = targetName
		items = append(items, dd)
	}
	rep := driftReport{
		TargetID:   targetID,
		TargetName: targetName,
		CheckedAt:  time.Now().Unix(),
		Items:      items,
	}
	s.setLastDrift(targetID, &rep)
	s.handleTerraformDriftAlerts(targetID, items)
	driftDetail := "no drift"
	if len(items) > 0 {
		driftDetail = plural(len(items), "container") + " drifted"
	}
	s.recordJobOutcome("drift", "ok", driftDetail)
	return rep, cmds, 0, "", ""
}

func (s *Server) handleTerraformDriftAlerts(targetID int64, items []tf.DriftDetail) {
	machines, _ := store.ListMachinesByTarget(s.db, targetID)
	byName := make(map[string]store.Machine, len(machines))
	for _, m := range machines {
		byName[m.Name] = m
	}
	prefix := fmt.Sprintf("%d:", targetID)
	now := s.now()
	active := make(map[string]bool, len(items))
	var toSend []telegramAlert

	for _, dd := range items {
		k := prefix + dd.Machine
		active[k] = true
		snoozed, _ := store.IsDriftSnoozed(s.db, "terraform", dd.Machine, now)

		s.alertMu.Lock()
		_, already := s.tfDriftAlerted[k]
		if !already && !snoozed {
			s.tfDriftAlerted[k] = byName[dd.Machine]
			var scoped []store.Machine
			if m, ok := byName[dd.Machine]; ok {
				scoped = []store.Machine{m}
			}
			toSend = append(toSend, telegramAlert{
				Severity: "warn",
				Title:    "Terraform drift detected: " + dd.Machine,
				Detail:   dd.Sentence,
				LinkHash: "#/machines",
				Machines: scoped,
			})
		}
		s.alertMu.Unlock()
	}

	s.alertMu.Lock()
	for k, prevM := range s.tfDriftAlerted {
		if strings.HasPrefix(k, prefix) && !active[k] {
			delete(s.tfDriftAlerted, k)
			name := strings.TrimPrefix(k, prefix)
			var scoped []store.Machine
			if prevM.ID > 0 {
				scoped = []store.Machine{prevM}
			}
			toSend = append(toSend, telegramAlert{
				Resolved: true,
				Title:    "Terraform drift resolved: " + name,
				LinkHash: "#/machines",
				Machines: scoped,
			})
		}
	}
	s.alertMu.Unlock()

	for _, a := range toSend {
		s.notify(a)
	}
}

// driftRound is the scheduled check called from RunMonitor. It checks every
// configured Proxmox target that has applied machines, using each target's own lock.
func (s *Server) driftRound() {
	if s.terraformVersion() == "" {
		return
	}
	targets, err := store.ListProxmoxTargets(s.db)
	if err != nil || len(targets) == 0 {
		return
	}
	machines, err := store.ListMachines(s.db)
	if err != nil {
		return
	}
	hasAppliedByTarget := map[int64]bool{}
	for _, m := range machines {
		if m.AppliedAt > 0 {
			hasAppliedByTarget[m.TargetID] = true
		}
	}
	for _, t := range targets {
		if !hasAppliedByTarget[t.ID] {
			continue
		}
		_, _, configured, err := s.proxmoxClientForTarget(t.ID)
		if err != nil || !configured {
			continue
		}
		rt := s.targetState(t.ID)
		if !rt.tfMu.TryLock() {
			continue
		}
		tfUnlock, acquired := s.lockMgr.TryAcquire("terraform.drift", "proxmox:"+t.Name, "scheduler", nil)
		if !acquired {
			rt.tfMu.Unlock()
			continue
		}
		_, _, status, msg, _ := s.runDriftCheckForTarget(t.ID)
		tfUnlock()
		rt.tfMu.Unlock()
		if status != 0 {
			slog.Warn("scheduled drift check failed", "target", t.Name, "msg", msg)
		}
	}
}

func (s *Server) checkDrift(w http.ResponseWriter, r *http.Request, me store.User) {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return
	}
	if sc.scoped {
		writeError(w, http.StatusForbidden, "Scoped users cannot run global drift checks.")
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}

	if req.TargetID > 0 {
		_, _, configured, err := s.proxmoxClientForTarget(req.TargetID)
		if err != nil {
			serverError(w, "read Proxmox settings", err)
			return
		}
		if !configured {
			writeError(w, http.StatusBadRequest, "Configure this Proxmox target in Settings first.")
			return
		}
		rt := s.targetState(req.TargetID)
		if !rt.tfMu.TryLock() {
			writeError(w, http.StatusConflict, "Another Terraform job is running on this Proxmox target. Wait for it to finish.")
			return
		}
		defer rt.tfMu.Unlock()

		tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.drift", "proxmox:"+s.proxmoxTargetLabel(req.TargetID), me.Username, nil)
		if lerr != nil {
			writeError(w, http.StatusRequestTimeout, "Drift check canceled while waiting for worker slot.")
			return
		}
		defer tfUnlock()

		rep, cmds, status, msg, detail := s.runDriftCheckForTarget(req.TargetID)
		if status != 0 {
			writePlanError(w, status, msg, detail, cmds)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"drift": rep, "commands": cmds})
		return
	}

	// Check all configured targets with applied machines (or the default target if none applied yet).
	views, err := s.listTargetViews()
	if err != nil {
		serverError(w, "read Proxmox targets", err)
		return
	}
	var configuredTargets []proxmoxTargetView
	for _, tv := range views {
		if tv.Configured {
			configuredTargets = append(configuredTargets, tv)
		}
	}
	if len(configuredTargets) == 0 {
		writeError(w, http.StatusBadRequest, "Configure Proxmox in Settings first.")
		return
	}

	machines, _ := store.ListMachines(s.db)
	hasApplied := map[int64]bool{}
	for _, m := range machines {
		if m.AppliedAt > 0 {
			hasApplied[m.TargetID] = true
		}
	}
	var toCheck []proxmoxTargetView
	for _, tv := range configuredTargets {
		if hasApplied[tv.ID] {
			toCheck = append(toCheck, tv)
		}
	}
	if len(toCheck) == 0 {
		toCheck = configuredTargets[:1]
	}

	combined := driftReport{CheckedAt: time.Now().Unix(), Items: []tf.DriftDetail{}}
	var allCmds []run.Shown
	for _, tv := range toCheck {
		rt := s.targetState(tv.ID)
		if !rt.tfMu.TryLock() {
			writeError(w, http.StatusConflict, fmt.Sprintf("Another Terraform job is running on target %s. Wait for it to finish.", tv.Name))
			return
		}
		tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.drift", "proxmox:"+tv.Name, me.Username, nil)
		if lerr != nil {
			rt.tfMu.Unlock()
			writeError(w, http.StatusRequestTimeout, "Drift check canceled while waiting for worker slot.")
			return
		}
		rep, cmds, status, msg, detail := s.runDriftCheckForTarget(tv.ID)
		tfUnlock()
		rt.tfMu.Unlock()
		allCmds = append(allCmds, cmds...)
		if status != 0 {
			writePlanError(w, status, msg, detail, allCmds)
			return
		}
		combined.Items = append(combined.Items, rep.Items...)
	}
	writeJSON(w, http.StatusOK, map[string]any{"drift": combined, "commands": allCmds})
}

// acceptDrift writes the drifted size values from Proxmox into SQLite and
// refreshes Terraform state so dashboard, state and Proxmox match again.
func (s *Server) acceptDrift(w http.ResponseWriter, r *http.Request, me store.User) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	target := "machine " + m.Name
	last := s.getLastDrift(m.TargetID)
	var found *tf.DriftDetail
	if last != nil {
		for i := range last.Items {
			if last.Items[i].Machine == m.Name {
				found = &last.Items[i]
				break
			}
		}
	}
	if found == nil {
		s.failHost(w, r, me, "machine.accept_drift", target, http.StatusConflict, "No drift is recorded for this machine. Run a drift check first.")
		return
	}
	if found.Action == "destroy" {
		s.failHost(w, r, me, "machine.accept_drift", target, http.StatusConflict, "This machine was deleted outside the dashboard. Use Put it back to recreate it, or Remove to forget it.")
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	rt := s.targetState(m.TargetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Proxmox target. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.accept_drift", "machine "+m.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Accept drift canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	cores, mem, disk := m.Cores, m.MemoryMB, m.DiskGB
	if found.Cores > 0 {
		cores = found.Cores
	}
	if found.MemoryMB > 0 {
		mem = found.MemoryMB
	}
	if found.DiskGB > 0 {
		disk = found.DiskGB
	}
	if err := tf.CheckMachineSize(cores, mem, disk); err != nil {
		s.failHost(w, r, me, "machine.accept_drift", target, http.StatusBadRequest, err.Error())
		return
	}

	runner := s.runnerForTarget(m.TargetID)
	// Backup and refresh Terraform state for ONLY this machine (refresh-only apply never touches Proxmox).
	if _, berr := tf.BackupState(runner.Dir, time.Now()); berr != nil {
		slog.Error("backup state before accept drift", "err", berr)
	}
	targetFlag := "-target=" + tf.ResourceAddress(m.EffectiveKind(), m.Name)
	_, planPath, _, status, msg, _ := s.runPlanForTarget(m.TargetID, "accept-", "-refresh-only", targetFlag)
	if status != 0 {
		s.failHost(w, r, me, "machine.accept_drift", target, status, msg)
		return
	}
	defer os.Remove(planPath)

	secrets := s.streamSecrets()
	if res, err := run.Output(runner.ApplyCmd(planPath), 5*time.Minute); err != nil || res.Exit != 0 {
		errMsg := "Could not update Terraform state."
		if err != nil {
			errMsg = scrubSecrets(err.Error(), secrets)
		}
		s.failHost(w, r, me, "machine.accept_drift", target, http.StatusBadGateway, errMsg)
		return
	}

	if err := store.UpdateMachineSize(s.db, m.ID, cores, mem, disk); err != nil {
		serverError(w, "update machine size", err)
		return
	}
	m.Cores, m.MemoryMB, m.DiskGB = cores, mem, disk
	if err := store.MarkMachineApplied(s.db, m.ID, m.VMID, m.IPResolved, m.SizeSpec(), time.Now()); err != nil {
		serverError(w, "mark machine applied", err)
		return
	}
	_, _ = s.generateTerraformForTarget(m.TargetID)
	s.clearPendingPlan(m.TargetID)

	// Remove this machine from the cached drift report.
	if last != nil {
		var rest []tf.DriftDetail
		for _, item := range last.Items {
			if item.Machine != m.Name {
				rest = append(rest, item)
			}
		}
		if rest == nil {
			rest = []tf.DriftDetail{}
		}
		s.setLastDrift(m.TargetID, &driftReport{
			TargetID: last.TargetID, TargetName: last.TargetName,
			CheckedAt: last.CheckedAt, Items: rest,
		})
	}
	s.record(r, me, "machine.accept_drift", target, store.ResultOK, found.Sentence)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------- adopt

// adoptPreview writes a temporary import block + candidate machine into the
// target's workspace and runs `terraform plan`. Adopt is allowed ONLY when the
// plan shows zero changes; otherwise the mismatches are returned and nothing is kept.
func (s *Server) adoptPreview(w http.ResponseWriter, r *http.Request, me store.User) {
	var req machineInputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	if req.VMID < 100 {
		writeError(w, http.StatusBadRequest, "VM ID must be 100 or higher.")
		return
	}
	targetID, pTarget, hasTarget, err := s.resolveTargetForMachineInput(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Proxmox target", err)
		return
	}
	if hasTarget {
		applyTargetDefaultsToReq(&req, pTarget.Defaults)
	}
	candidate, staticIP, err := parseAndCheckMachineInput(req, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	candidate.TargetID = targetID
	if err := store.MachineConflict(s.db, candidate.Name, staticIP); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	_, _, configured, err := s.proxmoxClientForTarget(targetID)
	if err != nil {
		serverError(w, "read Proxmox settings", err)
		return
	}
	if !configured {
		writeError(w, http.StatusBadRequest, "Configure Proxmox in Settings first.")
		return
	}
	rt := s.targetState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Proxmox target. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.adopt_preview", "proxmox:"+s.proxmoxTargetLabel(targetID), me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Adopt preview canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	groups, err := store.ListGroups(s.db)
	if err != nil {
		serverError(w, "list groups", err)
		return
	}
	known := map[int64]bool{}
	for _, g := range groups {
		known[g.ID] = true
	}
	cleanGroups := []int64{}
	seen := map[int64]bool{}
	for _, gid := range candidate.GroupIDs {
		if !known[gid] {
			writeError(w, http.StatusBadRequest, "One of the selected groups does not exist.")
			return
		}
		if !seen[gid] {
			seen[gid] = true
			cleanGroups = append(cleanGroups, gid)
		}
	}
	candidate.GroupIDs = cleanGroups

	runner := s.runnerForTarget(targetID)
	cleanup := func() {
		tf.ClearImport(runner.Dir)
		_, _ = s.generateTerraformForTarget(targetID)
	}

	snap, err := s.generateTerraformWithForTarget(targetID, &candidate)
	if err != nil {
		serverError(w, "write Terraform files", err)
		return
	}
	if err := tf.WriteImportForKind(runner.Dir, candidate.EffectiveKind(), candidate.Name, candidate.Node, req.VMID); err != nil {
		cleanup()
		serverError(w, "write import block", err)
		return
	}

	plan, planPath, cmds, status, msg, detail := s.runPlanForTarget(targetID, "adopt-")
	if status != 0 {
		cleanup()
		writePlanError(w, status, msg, detail, cmds)
		return
	}

	// Roadmap rule: review must show NO changes before Adopt is allowed.
	if len(plan.Changes) > 0 {
		_ = os.Remove(planPath)
		cleanup()
		writeJSON(w, http.StatusOK, map[string]any{
			"ready":         false,
			"plain_summary": "Cannot adopt yet: the settings do not match Proxmox. Fix the differences below and check again.",
			"changes":       toChangeViews(plan.Changes),
			"commands":      cmds,
		})
		return
	}

	s.setPendingPlan(targetID, &savedPlan{
		ID: plan.ID, TargetID: targetID, File: planPath, Created: plan.Created, Snapshot: snap,
		Summary: fmt.Sprintf("Adopt %s (VM %d on %s)", candidate.Name, req.VMID, candidate.Node),
		Actions: map[string]string{candidate.Name: "adopt"},
		Adopt:   &candidate,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ready":         true,
		"target_id":     targetID,
		"plan_id":       plan.ID,
		"plain_summary": fmt.Sprintf("No changes: %s (VM %d) matches Proxmox and is ready to adopt.", candidate.Name, req.VMID),
		"changes":       []planChangeView{},
		"commands":      cmds,
	})
}

func (s *Server) finishAdopt(r *http.Request, me store.User, candidate store.Machine, stateMap map[string]tf.StateMachine, out *sseWriter) applyOutcome {
	res := applyOutcome{
		Created: []string{}, Updated: []string{}, Replaced: []string{}, Destroyed: []string{},
		HostsAdded: []string{}, Configured: []string{}, Warnings: []string{},
	}
	now := time.Now()
	m, err := store.CreateMachine(s.db, candidate, now)
	if err != nil {
		res.Error = "Adopted in Terraform, but could not save machine: " + err.Error()
		s.record(r, me, "machine.adopt", "machine "+candidate.Name, store.ResultFailed, err.Error())
		return res
	}
	sm := stateMap[m.Name]
	vmid := m.VMID
	if sm.VMID > 0 {
		vmid = sm.VMID
	}
	client, _, _, _ := s.proxmoxClientForTarget(m.TargetID)
	ip := s.resolveMachineIP(m, sm, client, out)
	_ = store.MarkMachineApplied(s.db, m.ID, vmid, ip, m.SizeSpec(), now)
	m.VMID, m.IPResolved = vmid, ip
	res.Created = append(res.Created, m.Name)

	if ip != "" {
		host, warn := s.enrollMachineHost(m, ip, out)
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		if host.ID > 0 {
			res.HostsAdded = append(res.HostsAdded, host.Name)
		}
	} else {
		res.Warnings = append(res.Warnings, m.Name+" was adopted, but no IP address could be read from Proxmox yet.")
	}
	s.record(r, me, "machine.adopt", "machine "+m.Name, store.ResultOK, fmt.Sprintf("VM %d on %s", vmid, m.Node))
	return res
}

// --------------------------------------------------- state backups & restore

func (s *Server) resolveTargetIDParam(r *http.Request, bodyTargetID int64) (int64, error) {
	if bodyTargetID > 0 {
		if _, err := store.GetProxmoxTarget(s.db, bodyTargetID); err != nil {
			return 0, err
		}
		return bodyTargetID, nil
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("target_id")); raw != "" {
		tid, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || tid <= 0 {
			return 0, tf.CheckError("Invalid Proxmox target ID.")
		}
		if _, err := store.GetProxmoxTarget(s.db, tid); err != nil {
			return 0, err
		}
		return tid, nil
	}
	return s.defaultTargetID()
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request, me store.User) {
	targetID, err := s.resolveTargetIDParam(r, 0)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
			return
		}
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Proxmox target", err)
		return
	}
	runner := s.runnerForTarget(targetID)
	list, err := tf.ListBackups(runner.Dir)
	if err != nil {
		serverError(w, "list state backups", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target_id": targetID, "backups": list})
}

// previewRestore runs `terraform plan -state=<backup>` to show what restoring
// this backup would lead to without touching the live terraform.tfstate.
func (s *Server) previewRestore(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	targetID, err := s.resolveTargetIDParam(r, req.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
			return
		}
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Proxmox target", err)
		return
	}
	runner := s.runnerForTarget(targetID)
	id := r.PathValue("id")
	backupPath, err := tf.BackupPath(runner.Dir, id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := os.Stat(backupPath); errors.Is(err, fs.ErrNotExist) { // #nosec G703 -- id validated via tf.BackupPath
		writeError(w, http.StatusNotFound, "There is no such state backup.")
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	rt := s.targetState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Proxmox target. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.preview_restore", "proxmox:"+s.proxmoxTargetLabel(targetID), me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Restore preview canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	if _, err := s.generateTerraformForTarget(targetID); err != nil {
		serverError(w, "write Terraform files", err)
		return
	}
	plan, planPath, cmds, status, msg, detail := s.runPlanForTarget(targetID, "restore-", "-state="+backupPath)
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}
	_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir

	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":     targetID,
		"backup_id":     id,
		"plain_summary": tf.PlainSummary(plan),
		"summary":       plan.Summary,
		"changes":       toChangeViews(plan.Changes),
		"commands":      cmds,
	})
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	targetID, err := s.resolveTargetIDParam(r, req.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
			return
		}
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Proxmox target", err)
		return
	}
	id := r.PathValue("id")
	if err := tf.CheckBackupID(id); err != nil {
		s.failHost(w, r, me, "terraform.restore", "state "+id, http.StatusBadRequest, err.Error())
		return
	}
	rt := s.targetState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Proxmox target. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.restore", "proxmox:"+s.proxmoxTargetLabel(targetID), me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Restore canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	runner := s.runnerForTarget(targetID)
	err = tf.RestoreBackup(runner.Dir, id, time.Now())
	if errors.Is(err, fs.ErrNotExist) {
		s.failHost(w, r, me, "terraform.restore", "state "+id, http.StatusNotFound, "There is no such state backup.")
		return
	}
	if err != nil {
		serverError(w, "restore state backup", err)
		return
	}
	s.clearPendingPlan(targetID)
	s.setLastDrift(targetID, nil)
	s.record(r, me, "terraform.restore", "state "+id, store.ResultOK, "current state backed up before restore")
	w.WriteHeader(http.StatusNoContent)
}
