package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/remote"
	"infra-node/internal/run"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Custom Terraform Stacks (OD-47 Stage 9): each stack runs in an isolated
// directory (<data>/terraform/stacks/<id>/) with locked versions.tf/provider.tf
// and static HCL guardrails, completely separated from Blueprint Machines state.

func (s *Server) stackState(stackID int64) *targetRuntime {
	s.stacksMu.Lock()
	defer s.stacksMu.Unlock()
	if s.stackRuntimes == nil {
		s.stackRuntimes = map[int64]*targetRuntime{}
	}
	rt := s.stackRuntimes[stackID]
	if rt == nil {
		rt = &targetRuntime{}
		s.stackRuntimes[stackID] = rt
	}
	return rt
}

func (s *Server) runnerForStackDir(dir, providerKind string, targetID int64) tf.Runner {
	r := tf.Runner{
		Bin:            s.tf.Bin,
		Dir:            dir,
		PluginCacheDir: tf.PluginCacheDir(s.remote.DataDir()),
	}
	switch providerKind {
	case tf.ProviderCloudflare:
		if s.remote != nil && targetID > 0 {
			if tok, err := tf.LoadCloudflareSecret(tf.CloudflareSecretPath(s.remote.DataDir(), targetID)); err == nil {
				r.Env = tf.CloudflareEnv(tok)
			}
		}
	case tf.ProviderAWS:
		if s.remote != nil && targetID > 0 {
			var region string
			if pt, err := store.GetProviderTarget(s.db, targetID); err == nil {
				var cfg tf.AWSTargetConfig
				_ = json.Unmarshal([]byte(pt.ConfigJSON), &cfg)
				region = cfg.Region
			}
			if creds, err := tf.LoadAWSSecrets(tf.AWSSecretPath(s.remote.DataDir(), targetID)); err == nil {
				r.Env = tf.AWSEnv(creds, region)
			}
		}
	default:
		r.SecretFile = s.secretPathForTarget(targetID)
	}
	return r
}

func (s *Server) runnerForStack(st store.TFStack) tf.Runner {
	r := s.runnerForStackDir(tf.StackWorkspaceDir(s.remote.DataDir(), st.ID), st.EffectiveProviderKind(), st.TargetID)
	r.WorkspaceKey = tf.WorkspaceStateKey("stacks", st.ID)
	return r
}

func (s *Server) stackRenderInput(providerKind string, targetID int64, hclContent string) (tf.StackRenderInput, error) {
	kind := providerKind
	if kind == "" {
		kind = tf.ProviderProxmox
	}
	in := tf.StackRenderInput{
		ProviderKind: kind,
		SSHPubKey:    s.remote.PublicKey(),
		HCLContent:   hclContent,
	}
	switch kind {
	case tf.ProviderCloudflare:
		// No non-secret vars required in stack.auto.tfvars.json.
	case tf.ProviderAWS:
		if targetID > 0 {
			pt, err := store.GetProviderTarget(s.db, targetID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return tf.StackRenderInput{}, err
			}
			var cfg tf.AWSTargetConfig
			if pt.ConfigJSON != "" {
				_ = json.Unmarshal([]byte(pt.ConfigJSON), &cfg)
			}
			in.AWSRegion = cfg.Region
		}
	default:
		var t store.ProxmoxTarget
		var err error
		if targetID > 0 {
			t, err = store.GetProxmoxTarget(s.db, targetID)
		} else {
			t, err = store.GetDefaultProxmoxTarget(s.db)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return tf.StackRenderInput{}, err
		}
		in.Endpoint, in.TokenID, in.Insecure = t.Endpoint, t.TokenID, t.Insecure
	}
	return in, nil
}

func (s *Server) stackSnapshot(st store.TFStack, in tf.StackRenderInput) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%s:%t:%s\n%s",
		in.ProviderKind, st.TargetID, in.Endpoint, in.TokenID, in.Insecure, in.AWSRegion, st.HCLContent)))
	return hex.EncodeToString(h[:])
}

func (s *Server) writeStackFilesToDir(dir, providerKind string, targetID int64, hclContent string) (tf.StackRenderInput, error) {
	in, err := s.stackRenderInput(providerKind, targetID, hclContent)
	if err != nil {
		return tf.StackRenderInput{}, err
	}
	if err := tf.WriteStackForProvider(dir, in); err != nil {
		return in, err
	}
	return in, nil
}

func (s *Server) writeStackFiles(st store.TFStack) (string, error) {
	runner := s.runnerForStack(st)
	in, err := s.writeStackFilesToDir(runner.Dir, st.EffectiveProviderKind(), st.TargetID, st.HCLContent)
	if err != nil {
		return "", err
	}
	return s.stackSnapshot(st, in), nil
}

func (s *Server) loadStack(w http.ResponseWriter, r *http.Request) (store.TFStack, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such Terraform stack.")
		return store.TFStack{}, false
	}
	st, err := store.GetStack(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such Terraform stack.")
		return store.TFStack{}, false
	}
	if err != nil {
		serverError(w, "read Terraform stack", err)
		return store.TFStack{}, false
	}
	return st, true
}

type stackView struct {
	store.TFStack
	TargetName      string `json:"target_name,omitempty"`
	Configured      bool   `json:"configured"`
	ActiveResources int    `json:"active_resources"`
}

func (s *Server) stackTargetConfigured(kind string, targetID int64) (bool, error) {
	if kind == "" || kind == tf.ProviderProxmox {
		_, _, configured, err := s.proxmoxClientForTarget(targetID)
		return configured, err
	}
	if targetID <= 0 {
		return false, nil
	}
	pt, err := store.GetProviderTarget(s.db, targetID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, configured := s.providerTargetConfigured(pt)
	return configured, nil
}

func (s *Server) listStacks(w http.ResponseWriter, _ *http.Request, _ store.User) {
	stacks, err := store.ListStacks(s.db)
	if err != nil {
		serverError(w, "list Terraform stacks", err)
		return
	}
	pxTargets, _ := store.ListProxmoxTargets(s.db)
	pxNames := map[int64]string{}
	for _, t := range pxTargets {
		pxNames[t.ID] = t.Name
	}
	provTargets, _ := store.ListProviderTargets(s.db, "")
	provNames := map[int64]string{}
	for _, pt := range provTargets {
		provNames[pt.ID] = pt.Name
	}
	views := make([]stackView, len(stacks))
	for i, st := range stacks {
		kind := st.EffectiveProviderKind()
		configured, _ := s.stackTargetConfigured(kind, st.TargetID)
		targetName := pxNames[st.TargetID]
		if kind != tf.ProviderProxmox {
			targetName = provNames[st.TargetID]
		}
		resCount := tf.CountStateFileResources(tf.StackWorkspaceDir(s.remote.DataDir(), st.ID))
		st.ProviderKind = kind
		views[i] = stackView{
			TFStack:         st,
			TargetName:      targetName,
			Configured:      configured,
			ActiveResources: resCount,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stacks":    views,
		"terraform": s.terraformStatusMap(),
	})
}

func (s *Server) getStack(w http.ResponseWriter, r *http.Request, _ store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	_, _ = s.writeStackFiles(st)
	files, _ := tf.ReadStackFiles(s.runnerForStack(st).Dir)
	fileList := make([]map[string]string, 0, len(files))
	for _, f := range files {
		fileList = append(fileList, map[string]string{"path": f[0], "content": f[1]})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stack":            st,
		"files":            fileList,
		"active_resources": tf.CountStateFileResources(s.runnerForStack(st).Dir),
	})
}

type stackInputReq struct {
	Name         string `json:"name"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	ProviderKind string `json:"provider_kind"`
	Environment  string `json:"environment"`
	TargetID     int64  `json:"target_id"`
	HCLContent   string `json:"hcl_content"`
}

func (s *Server) resolveProviderTargetForStack(kind string, reqTargetID int64) (int64, bool, error) {
	if reqTargetID > 0 {
		t, err := store.GetProviderTarget(s.db, reqTargetID)
		if errors.Is(err, store.ErrNotFound) {
			return 0, false, tf.CheckError("The selected provider target does not exist.")
		}
		if err != nil {
			return 0, false, err
		}
		if t.Kind != kind {
			return 0, false, tf.CheckError("The selected target does not match the stack provider kind.")
		}
		return t.ID, true, nil
	}
	t, err := store.GetDefaultProviderTarget(s.db, kind)
	if errors.Is(err, store.ErrNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return t.ID, true, nil
}

func (s *Server) parseAndCheckStackInput(req stackInputReq) (store.TFStack, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if err := tf.CheckMachineName(name); err != nil {
		return store.TFStack{}, err
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = name
	}
	if len(title) > 80 {
		return store.TFStack{}, tf.CheckError("Stack title must be at most 80 characters.")
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 300 {
		return store.TFStack{}, tf.CheckError("Stack description must be at most 300 characters.")
	}
	kind, err := tf.CheckProviderKind(req.ProviderKind)
	if err != nil {
		return store.TFStack{}, err
	}
	env := store.EnvProd
	if strings.TrimSpace(req.Environment) != "" {
		var eerr error
		env, eerr = store.CheckEnvironment(req.Environment)
		if eerr != nil {
			return store.TFStack{}, tf.CheckError(eerr.Error())
		}
	}
	if err := tf.CheckTerraformContent(req.HCLContent, kind); err != nil {
		return store.TFStack{}, err
	}

	var targetID int64
	var hasTarget bool
	if kind == tf.ProviderProxmox {
		targetID, _, hasTarget, err = s.resolveTargetForMachineInput(req.TargetID)
	} else {
		targetID, hasTarget, err = s.resolveProviderTargetForStack(kind, req.TargetID)
	}
	if err != nil {
		return store.TFStack{}, err
	}
	if !hasTarget {
		return store.TFStack{}, tf.CheckError(fmt.Sprintf("Configure a %s target first before saving a Terraform stack.", kind))
	}
	return store.TFStack{
		Name:         name,
		Title:        title,
		Description:  desc,
		ProviderKind: kind,
		Environment:  env,
		TargetID:     targetID,
		HCLContent:   req.HCLContent,
	}, nil
}

// validateStackHCL runs `terraform init` (if uninitialized) and `terraform validate -json`
// inside dir cleanly using the shared plugin cache.
func (s *Server) validateStackHCL(runner tf.Runner, providerKind string, targetID int64, hclContent string) ([]run.Shown, int, string, string) {
	if _, err := s.writeStackFilesToDir(runner.Dir, providerKind, targetID, hclContent); err != nil {
		return nil, http.StatusInternalServerError, "Could not write stack Terraform files.", ""
	}
	secrets := s.streamSecrets()
	cmds, status, msg, detail := s.ensureRunnerInitialized(runner, false)
	if status != 0 {
		return cmds, status, msg, detail
	}
	valCmd := runner.ValidateCmd()
	cmds = append(cmds, valCmd.Shown())
	vres, err := run.Output(valCmd, 2*time.Minute)
	if err != nil {
		return cmds, http.StatusUnprocessableEntity, scrubSecrets(err.Error(), secrets), ""
	}
	raw := scrubSecrets(strings.TrimSpace(vres.Stdout+"\n"+vres.Stderr), secrets)
	valid, diags := tf.ParseValidateJSON([]byte(vres.Stdout))
	if vres.Exit != 0 || !valid {
		detail := strings.Join(diags, "\n")
		if detail == "" {
			detail = raw
		}
		return cmds, http.StatusBadRequest, "Terraform validate rejected the HCL configuration. Nothing was saved.", detail
	}
	return cmds, 0, "", ""
}

func (s *Server) createStack(w http.ResponseWriter, r *http.Request, me store.User) {
	var req stackInputReq
	if !readJSONLimit(w, r, &req, 2*tf.MaxStackBytes) {
		return
	}
	in, err := s.parseAndCheckStackInput(req)
	if err != nil {
		s.failHost(w, r, me, "stack.save", "stack "+req.Name, http.StatusBadRequest, err.Error())
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "stack.validate", "stack "+in.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Stack validation canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	tmpDir, err := os.MkdirTemp("", "infra-node-stack-val-*")
	if err != nil {
		serverError(w, "create temporary validation directory", err)
		return
	}
	defer os.RemoveAll(tmpDir)
	tmpRunner := s.runnerForStackDir(tmpDir, in.EffectiveProviderKind(), in.TargetID)
	cmds, status, msg, detail := s.validateStackHCL(tmpRunner, in.EffectiveProviderKind(), in.TargetID, in.HCLContent)
	if status != 0 {
		if status == http.StatusBadRequest {
			s.record(r, me, "stack.save", "stack "+in.Name, store.ResultFailed, firstLine(detail))
		} else {
			s.record(r, me, "stack.save", "stack "+in.Name, store.ResultFailed, msg)
		}
		writeJSON(w, status, map[string]any{"error": msg, "detail": detail, "commands": cmds})
		return
	}

	saved, err := store.CreateStack(s.db, in, time.Now())
	if errors.Is(err, store.ErrStackNameTaken) {
		s.failHost(w, r, me, "stack.save", "stack "+in.Name, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create Terraform stack", err)
		return
	}
	_, _ = s.writeStackFiles(saved)
	s.record(r, me, "stack.save", "stack "+saved.Name, store.ResultOK, saved.Title)
	writeJSON(w, http.StatusCreated, map[string]any{"stack": saved, "commands": cmds})
}

func (s *Server) updateStack(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	var req stackInputReq
	if !readJSONLimit(w, r, &req, 2*tf.MaxStackBytes) {
		return
	}
	in, err := s.parseAndCheckStackInput(req)
	if err != nil {
		s.failHost(w, r, me, "stack.save", "stack "+st.Name, http.StatusBadRequest, err.Error())
		return
	}
	in.ID = st.ID
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}

	rt := s.stackState(st.ID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this stack. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "stack.validate", "stack "+st.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Stack validation canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	runner := s.runnerForStackDir(tf.StackWorkspaceDir(s.remote.DataDir(), st.ID), in.EffectiveProviderKind(), in.TargetID)
	runner.WorkspaceKey = tf.WorkspaceStateKey("stacks", st.ID)
	if in.EffectiveProviderKind() != st.EffectiveProviderKind() {
		if tf.CountStateFileResources(runner.Dir) > 0 {
			s.failHost(w, r, me, "stack.save", "stack "+st.Name, http.StatusConflict, "Cannot change stack provider while active resources exist in state. Destroy resources first.")
			return
		}
		_ = os.RemoveAll(runner.Dir + "/.terraform")
		_ = os.Remove(runner.Dir + "/.terraform.lock.hcl")
	}
	cmds, status, msg, detail := s.validateStackHCL(runner, in.EffectiveProviderKind(), in.TargetID, in.HCLContent)
	if status != 0 {
		// Restore previously valid files on disk.
		_, _ = s.writeStackFiles(st)
		s.record(r, me, "stack.save", "stack "+st.Name, store.ResultFailed, firstLine(firstNonEmpty(detail, msg)))
		writeJSON(w, status, map[string]any{"error": msg, "detail": detail, "commands": cmds})
		return
	}

	saved, err := store.UpdateStack(s.db, in, time.Now())
	if errors.Is(err, store.ErrStackNameTaken) {
		_, _ = s.writeStackFiles(st)
		s.failHost(w, r, me, "stack.save", "stack "+in.Name, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "update Terraform stack", err)
		return
	}
	rt.clearPlan()
	s.record(r, me, "stack.save", "stack "+saved.Name, store.ResultOK, "updated "+saved.Title)
	writeJSON(w, http.StatusOK, map[string]any{"stack": saved, "commands": cmds})
}

func (s *Server) planStack(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	var req struct {
		Mode string `json:"mode"` // plan (default) | drift | destroy
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "plan"
	}
	if mode != "plan" && mode != "drift" && mode != "destroy" {
		writeError(w, http.StatusBadRequest, "Stack plan mode must be plan, drift, or destroy.")
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	configured, err := s.stackTargetConfigured(st.EffectiveProviderKind(), st.TargetID)
	if err != nil {
		serverError(w, "read provider target", err)
		return
	}
	if !configured {
		writeError(w, http.StatusBadRequest, "Configure this stack's provider target first.")
		return
	}

	rt := s.stackState(st.ID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this stack. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "stack.plan", "stack "+st.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Stack plan canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	snap, err := s.writeStackFiles(st)
	if err != nil {
		serverError(w, "write Terraform stack files", err)
		return
	}
	var flags []string
	prefix := "stack-"
	switch mode {
	case "drift":
		flags = append(flags, "-refresh-only")
		prefix = "stack-drift-"
	case "destroy":
		flags = append(flags, "-destroy")
		prefix = "stack-destroy-"
	}
	runner := s.runnerForStack(st)
	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, prefix, flags...)
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}

	if mode == "drift" {
		_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir
		driftItems := make([]tf.DriftDetail, 0, len(plan.Drift))
		for _, c := range plan.Drift {
			driftItems = append(driftItems, tf.ExplainDrift(c))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":          "drift",
			"drift":         driftItems,
			"plain_summary": fmt.Sprintf("%d drifted resource(s).", len(driftItems)),
			"commands":      cmds,
		})
		return
	}

	var warnings []string
	var billedAWS []string
	for _, c := range plan.Changes {
		if c.Action == "replace" || c.Action == "destroy" {
			warnings = append(warnings, fmt.Sprintf("%s will be %sed.", c.Address, c.Action))
			continue
		}
		if strings.HasPrefix(c.Address, "aws_instance.") ||
			strings.HasPrefix(c.Address, "aws_eip.") ||
			strings.HasPrefix(c.Address, "aws_nat_gateway.") ||
			strings.HasPrefix(c.Address, "aws_db_instance.") ||
			strings.HasPrefix(c.Address, "aws_lb.") ||
			strings.HasPrefix(c.Address, "aws_rds_cluster.") {
			billedAWS = append(billedAWS, c.Address)
		}
	}
	if len(billedAWS) > 0 {
		warnings = append(warnings, fmt.Sprintf("AWS billing applies while paid resources run (%s).", strings.Join(billedAWS, ", ")))
	}
	gr := GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
	if len(warnings) > 0 {
		gr = GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	summary := tf.PlainSummary(plan)
	applicable := len(plan.Changes) > 0
	if !applicable {
		_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir
		rt.clearPlan()
	} else {
		actions := map[string]string{}
		for _, c := range plan.Changes {
			actions[c.Address] = c.Action
		}
		rt.planMu.Lock()
		if rt.pendingPlan != nil && rt.pendingPlan.File != "" {
			_ = os.Remove(rt.pendingPlan.File)
		}
		rt.pendingPlan = &savedPlan{
			ID: plan.ID, TargetID: st.TargetID, File: planPath, Created: plan.Created,
			Snapshot: snap, Summary: summary, PlanSummary: plan.Summary, Actions: actions, Guardrails: gr,
		}
		rt.planMu.Unlock()
	}
	requiresConfirm := st.EffectiveEnvironment() == store.EnvProd || plan.Summary.Destroy > 0 || plan.Summary.Replace > 0
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":             mode,
		"environment":      st.EffectiveEnvironment(),
		"target_name":      st.Name,
		"requires_confirm": requiresConfirm,
		"plan":             plan,
		"plain_summary":    summary,
		"changes":          toChangeViews(plan.Changes),
		"guardrails":       gr,
		"applicable":       applicable,
		"commands":         cmds,
	})
}

type stackApplyOutcome struct {
	RunID              string                     `json:"run_id,omitempty"`
	Applied            bool                       `json:"applied"`
	ActiveResources    int                        `json:"active_resources"`
	EnrolledCandidates []tf.EnrolledHostCandidate `json:"enrolled_candidates"`
	Error              string                     `json:"error,omitempty"`
}

func (s *Server) applyStack(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	var req struct {
		PlanID               string   `json:"plan_id"`
		AcknowledgedWarnings []string `json:"acknowledged_warnings"`
		ConfirmTarget        string   `json:"confirm_target"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	if st.EffectiveEnvironment() == store.EnvProd {
		if cerr := checkTypedConfirmation(req.ConfirmTarget, st.Name, "Terraform apply on a production stack"); cerr != nil {
			s.failHost(w, r, me, "stack.apply", "stack "+st.Name, http.StatusBadRequest, cerr.Error())
			return
		}
	}

	rt := s.stackState(st.ID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this stack. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	ackWarnings := cleanAckWarnings(req.AcknowledgedWarnings)
	rt.planMu.Lock()
	if rt.pendingPlan != nil && rt.pendingPlan.ID == strings.TrimSpace(req.PlanID) {
		if rt.pendingPlan.Guardrails.Status == guardrailStatusWarning && len(ackWarnings) == 0 {
			rt.planMu.Unlock()
			s.failHost(w, r, me, "stack.apply", "stack "+st.Name, http.StatusBadRequest, "Confirm the guardrail warnings before applying this stack plan.")
			return
		}
		if rt.pendingPlan.PlanSummary.Destroy > 0 || rt.pendingPlan.PlanSummary.Replace > 0 {
			if cerr := checkTypedConfirmation(req.ConfirmTarget, st.Name, "Terraform stack apply includes destroy or replace actions"); cerr != nil {
				rt.planMu.Unlock()
				s.failHost(w, r, me, "stack.apply", "stack "+st.Name, http.StatusBadRequest, cerr.Error())
				return
			}
		}
	}
	rt.planMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "stack.apply", "stack "+st.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Stack apply canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	snap, err := s.writeStackFiles(st)
	if err != nil {
		serverError(w, "write stack Terraform files", err)
		return
	}

	rt.planMu.Lock()
	plan := rt.pendingPlan
	var refusal string
	switch {
	case plan == nil:
		refusal = "No stack plan is waiting. Click Plan / Destroy first."
	case plan.ID != strings.TrimSpace(req.PlanID):
		refusal = "That stack plan is out of date. Run Plan again."
	case s.now().Sub(plan.Created) > s.provision.planTTL:
		_ = os.Remove(plan.File)
		rt.pendingPlan = nil
		refusal = "This plan is older than 15 minutes. Run Plan again."
	case plan.Snapshot != snap:
		_ = os.Remove(plan.File)
		rt.pendingPlan = nil
		refusal = "Stack HCL or target settings changed after the plan was made. Run Plan again."
	default:
		rt.pendingPlan = nil
	}
	rt.planMu.Unlock()
	if refusal != "" {
		s.failHost(w, r, me, "stack.apply", "stack "+st.Name, http.StatusConflict, refusal)
		return
	}
	defer os.Remove(plan.File)

	runner := s.runnerForStack(st)
	if _, berr := tf.BackupState(runner.Dir, time.Now()); berr != nil {
		slog.Error("backup stack state", "err", berr)
	}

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

	runID := s.startPersistedRun(me, "stack", "stack.apply", "stack "+st.Name, store.RunTargetMeta{
		Endpoint:    fmt.Sprintf("/api/stacks/%d/apply", st.ID),
		Environment: st.EffectiveEnvironment(),
		TargetName:  st.Name,
	}, false, nil, nil)

	secrets := s.streamSecrets()
	var logBuf bytes.Buffer
	sw := newScrubWriter(io.MultiWriter(out, &logBuf), secrets...)
	exit, err := run.Stream(runner.ApplyCmd(plan.File), sw, run.DefaultStreamTimeout)
	_ = sw.Flush()
	if err != nil || exit != 0 {
		msg := ""
		if err != nil {
			msg = scrubSecrets(err.Error(), secrets)
		} else {
			msg = firstNonEmpty(tf.Explain(scrubSecrets(logBuf.String(), secrets)), fmt.Sprintf("Terraform apply failed (exit %d).", exit))
		}
		s.finishPersistedRun(runID, store.RunStatusFailed, nil, firstLine(msg), logBuf.String())
		s.record(r, me, "stack.apply", "stack "+st.Name, store.ResultFailed, firstLine(msg))
		s.notify(telegramAlert{
			Severity: "critical",
			Title:    "Terraform stack apply failed: " + st.Name,
			Detail:   firstLine(msg),
			LinkHash: "#/machines?tab=stacks",
		})
		out.result(stackApplyOutcome{RunID: runID, Error: msg})
		out.finish(errors.New(msg))
		return
	}

	_ = store.MarkStackApplied(s.db, st.ID, time.Now())
	activeRes := tf.CountStateFileResources(runner.Dir)
	candidates := []tf.EnrolledHostCandidate{}
	if showRes, serr := run.Output(runner.ShowStateCmd(), 2*time.Minute); serr == nil && showRes.Exit == 0 {
		if cnt, cands, perr := tf.ParseStackStateOutputs([]byte(showRes.Stdout)); perr == nil {
			activeRes = cnt
			candidates = cands
		}
	}
	detail := plan.Summary
	if len(ackWarnings) > 0 {
		detail += " [acknowledged: " + strings.Join(ackWarnings, "; ") + "]"
	}
	s.finishPersistedRun(runID, store.RunStatusOK, nil, detail, logBuf.String())
	s.record(r, me, "stack.apply", "stack "+st.Name, store.ResultOK, detail)
	out.result(stackApplyOutcome{RunID: runID, Applied: true, ActiveResources: activeRes, EnrolledCandidates: candidates})
	out.finish(nil)
}

func (s *Server) enrollStackHosts(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	var req struct {
		Hosts []tf.EnrolledHostCandidate `json:"hosts"`
	}
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	candidates := req.Hosts
	if len(candidates) == 0 {
		runner := s.runnerForStack(st)
		if showRes, err := run.Output(runner.ShowStateCmd(), time.Minute); err == nil && showRes.Exit == 0 {
			_, candidates, _ = tf.ParseStackStateOutputs([]byte(showRes.Stdout))
		}
	}
	if len(candidates) == 0 {
		writeError(w, http.StatusBadRequest, "No enroll_hosts outputs or host entries were found for this stack.")
		return
	}

	added := []string{}
	skipped := []string{}
	now := time.Now()
	for _, c := range candidates {
		name := strings.ToLower(strings.TrimSpace(c.Name))
		addr := strings.TrimSpace(c.Address)
		user := firstNonEmpty(strings.TrimSpace(c.SSHUser), "root")
		if err := store.HostConflict(s.db, name, addr, 22, 0); err != nil {
			skipped = append(skipped, name+": "+err.Error())
			continue
		}
		t := remote.Target{Address: addr, Port: 22, User: user}
		_ = s.remote.Forget(t)
		er, err := s.remote.Enroll(remote.EnrollRequest{Target: t}, true)
		if err != nil {
			skipped = append(skipped, name+": "+remote.Classify(err).Message)
			continue
		}
		factsJSON, _ := json.Marshal(er.Facts)
		healthJSON, _ := mergeHealth(er.Health, "", now)
		if _, err := store.CreateHost(s.db, store.Host{
			Name: name, Address: addr, Port: 22, User: user,
			SudoOK: er.SudoOK, SudoersInstalled: er.SudoersInstalled,
			Status: remote.StatusOnline, StatusAt: now.Unix(),
			HostKeyFP: er.HostKeyFP, FactsJSON: string(factsJSON), FactsAt: now.Unix(),
			HealthJSON: healthJSON, HealthAt: now.Unix(), LastSeen: now.Unix(),
		}, now); err != nil {
			skipped = append(skipped, name+": "+err.Error())
			continue
		}
		s.record(r, me, "stack.enroll", "host "+name, store.ResultOK, fmt.Sprintf("enrolled from stack %s (%s)", st.Name, addr))
		added = append(added, name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "skipped": skipped})
}

func (s *Server) deleteStack(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	var req struct {
		Unmanage bool `json:"unmanage"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	rt := s.stackState(st.ID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this stack. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "stack.validate", "stack "+st.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Stack validation canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	dir := tf.StackWorkspaceDir(s.remote.DataDir(), st.ID)
	active := tf.CountStateFileResources(dir)
	if active > 0 && !req.Unmanage {
		s.failHost(w, r, me, "stack.delete", "stack "+st.Name, http.StatusConflict,
			fmt.Sprintf("This stack still manages %d active resource(s) in state. Run Destroy first or confirm Unmanage.", active))
		return
	}
	if err := store.DeleteStack(s.db, st.ID); err != nil {
		serverError(w, "delete Terraform stack", err)
		return
	}
	rt.clearPlan()
	_ = os.RemoveAll(dir)
	s.record(r, me, "stack.delete", "stack "+st.Name, store.ResultOK,
		map[bool]string{true: "unmanaged with active state", false: "deleted"}[active > 0])
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) exportStack(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	in, err := s.stackRenderInput(st.EffectiveProviderKind(), st.TargetID, st.HCLContent)
	if err != nil {
		serverError(w, "read stack target", err)
		return
	}
	archive, err := tf.ExportStackBundleForProvider(st.Name, in)
	if err != nil {
		serverError(w, "pack stack Terraform export", err)
		return
	}
	s.record(r, me, "stack.export", "stack "+st.Name, store.ResultOK, fmt.Sprintf("%d bytes (.zip)", len(archive)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="terraform-stack-%s.zip"`, st.Name))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive) // #nosec G705 -- zip archive binary download with Content-Type: application/zip
}

func (s *Server) listStackBackups(w http.ResponseWriter, r *http.Request, _ store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	list, err := tf.ListBackups(s.runnerForStack(st).Dir)
	if err != nil {
		serverError(w, "list stack backups", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stack_id": st.ID, "backups": list})
}

func (s *Server) previewStackRestore(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	bid := r.PathValue("bid")
	runner := s.runnerForStack(st)
	backupPath, err := tf.BackupPath(runner.Dir, bid)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := os.Stat(backupPath); errors.Is(err, fs.ErrNotExist) { // #nosec G703 -- bid validated via tf.BackupPath
		writeError(w, http.StatusNotFound, "There is no such state backup.")
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	rt := s.stackState(st.ID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this stack.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "stack.preview_restore", "stack "+st.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Stack restore preview canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	if _, err := s.writeStackFiles(st); err != nil {
		serverError(w, "write stack Terraform files", err)
		return
	}
	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "stack-restore-", "-state="+backupPath)
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}
	_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir
	writeJSON(w, http.StatusOK, map[string]any{
		"backup_id":     bid,
		"plain_summary": tf.PlainSummary(plan),
		"summary":       plan.Summary,
		"changes":       toChangeViews(plan.Changes),
		"commands":      cmds,
	})
}

func (s *Server) restoreStackBackup(w http.ResponseWriter, r *http.Request, me store.User) {
	st, ok := s.loadStack(w, r)
	if !ok {
		return
	}
	bid := r.PathValue("bid")
	if err := tf.CheckBackupID(bid); err != nil {
		s.failHost(w, r, me, "stack.restore", "stack "+st.Name, http.StatusBadRequest, err.Error())
		return
	}
	rt := s.stackState(st.ID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this stack.")
		return
	}
	defer rt.tfMu.Unlock()

	runner := s.runnerForStack(st)
	err := tf.RestoreBackup(runner.Dir, bid, time.Now())
	if errors.Is(err, fs.ErrNotExist) {
		s.failHost(w, r, me, "stack.restore", "stack "+st.Name, http.StatusNotFound, "There is no such state backup.")
		return
	}
	if err != nil {
		serverError(w, "restore stack state backup", err)
		return
	}
	rt.clearPlan()
	s.record(r, me, "stack.restore", "stack "+st.Name, store.ResultOK, "restored backup "+bid)
	w.WriteHeader(http.StatusNoContent)
}
