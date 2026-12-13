package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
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

// Guided Cloudflare DNS provisioning (OD-49 Stage 11): each Cloudflare target
// runs in an isolated workspace (<data>/terraform/cloudflare/<target_id>/) with
// CLOUDFLARE_API_TOKEN injected exclusively via Runner.Env, per-target mutex,
// single-use 15-minute plans, 30-deep state backups, Drift check, and Adopt.

func (s *Server) dnsState(targetID int64) *targetRuntime {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	if s.dnsRuntimes == nil {
		s.dnsRuntimes = map[int64]*targetRuntime{}
	}
	rt := s.dnsRuntimes[targetID]
	if rt == nil {
		rt = &targetRuntime{}
		s.dnsRuntimes[targetID] = rt
	}
	return rt
}

func (s *Server) deleteDNSState(targetID int64) {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	delete(s.dnsRuntimes, targetID)
}

func (s *Server) clearPendingDNSPlan(targetID int64) {
	rt := s.dnsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil {
		if rt.pendingPlan.File != "" {
			_ = os.Remove(rt.pendingPlan.File)
		}
		if rt.pendingPlan.AdoptDNS != nil && s.remote != nil {
			tf.ClearDNSImport(tf.DNSWorkspaceDir(s.remote.DataDir(), targetID))
		}
		rt.pendingPlan = nil
	}
}

func (s *Server) setPendingDNSPlan(targetID int64, p *savedPlan) {
	p.TargetID = targetID
	rt := s.dnsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && rt.pendingPlan.File != p.File {
		_ = os.Remove(rt.pendingPlan.File)
		if rt.pendingPlan.AdoptDNS != nil && p.AdoptDNS == nil && s.remote != nil {
			tf.ClearDNSImport(tf.DNSWorkspaceDir(s.remote.DataDir(), targetID))
		}
	}
	rt.pendingPlan = p
}

func (s *Server) findPendingDNSPlanTarget(id string) int64 {
	if id == "" {
		return 0
	}
	s.dnsMu.Lock()
	ids := make([]int64, 0, len(s.dnsRuntimes))
	for tid := range s.dnsRuntimes {
		ids = append(ids, tid)
	}
	s.dnsMu.Unlock()
	for _, tid := range ids {
		rt := s.dnsState(tid)
		rt.planMu.Lock()
		match := rt.pendingPlan != nil && rt.pendingPlan.ID == id
		rt.planMu.Unlock()
		if match {
			return tid
		}
	}
	return 0
}

func (s *Server) pendingDNSGuardrails(targetID int64, id string) (GuardrailCheck, bool) {
	rt := s.dnsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && id != "" && rt.pendingPlan.ID == id {
		return rt.pendingPlan.Guardrails, true
	}
	return GuardrailCheck{}, false
}

func (s *Server) pendingDNSPlanSummary(targetID int64, id string) (tf.Summary, bool) {
	rt := s.dnsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && id != "" && rt.pendingPlan.ID == id {
		return rt.pendingPlan.PlanSummary, true
	}
	return tf.Summary{}, false
}

func (s *Server) takePendingDNSPlan(targetID int64, id, currentSnapshot string) (*savedPlan, string) {
	rt := s.dnsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan == nil || id == "" || rt.pendingPlan.ID != id {
		return nil, "That DNS plan is no longer available (already applied, replaced, or cleared). Review changes again."
	}
	p := rt.pendingPlan
	rt.pendingPlan = nil
	dir := tf.DNSWorkspaceDir(s.remote.DataDir(), targetID)
	if s.now().Sub(p.Created) > s.provision.planTTL {
		_ = os.Remove(p.File)
		if p.AdoptDNS != nil {
			tf.ClearDNSImport(dir)
		}
		return nil, "This DNS plan is older than 15 minutes. Review changes again."
	}
	if p.Snapshot != currentSnapshot {
		_ = os.Remove(p.File)
		if p.AdoptDNS != nil {
			tf.ClearDNSImport(dir)
		}
		return nil, "DNS records changed since this plan was made. Review changes again."
	}
	return p, ""
}

func (s *Server) getLastDNSDrift(targetID int64) *driftReport {
	rt := s.dnsState(targetID)
	rt.driftMu.Lock()
	defer rt.driftMu.Unlock()
	if rt.lastDrift == nil {
		return nil
	}
	cp := *rt.lastDrift
	cp.Items = append([]tf.DriftDetail{}, rt.lastDrift.Items...)
	return &cp
}

func (s *Server) setLastDNSDrift(targetID int64, r *driftReport) {
	rt := s.dnsState(targetID)
	rt.driftMu.Lock()
	defer rt.driftMu.Unlock()
	rt.lastDrift = r
}

func (s *Server) allDNSTargetDrifts() *driftReport {
	s.dnsMu.Lock()
	ids := make([]int64, 0, len(s.dnsRuntimes))
	for tid := range s.dnsRuntimes {
		ids = append(ids, tid)
	}
	s.dnsMu.Unlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	var latestAt int64
	var items []tf.DriftDetail
	hasAny := false
	for _, tid := range ids {
		d := s.getLastDNSDrift(tid)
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
	return &driftReport{CheckedAt: latestAt, Items: items}
}

func (s *Server) dnsRunnerForTarget(targetID int64) tf.Runner {
	r := tf.Runner{
		Bin:            s.tf.Bin,
		Dir:            tf.DNSWorkspaceDir(s.remote.DataDir(), targetID),
		WorkspaceKey:   tf.WorkspaceStateKey(tf.ProviderCloudflare, targetID),
		PluginCacheDir: tf.PluginCacheDir(s.remote.DataDir()),
	}
	if s.remote != nil && targetID > 0 {
		if tok, err := tf.LoadCloudflareSecret(tf.CloudflareSecretPath(s.remote.DataDir(), targetID)); err == nil {
			r.Env = tf.CloudflareEnv(tok)
		}
	}
	return r
}

func (s *Server) resolveCloudflareTarget(reqTargetID int64) (int64, store.ProviderTarget, bool, error) {
	var t store.ProviderTarget
	var err error
	if reqTargetID > 0 {
		t, err = store.GetProviderTarget(s.db, reqTargetID)
		if errors.Is(err, store.ErrNotFound) {
			return 0, store.ProviderTarget{}, false, tf.CheckError("The selected Cloudflare target does not exist.")
		}
		if err == nil && t.Kind != tf.ProviderCloudflare {
			return 0, store.ProviderTarget{}, false, tf.CheckError("The selected target is not a Cloudflare target.")
		}
	} else {
		t, err = store.GetDefaultProviderTarget(s.db, tf.ProviderCloudflare)
		if errors.Is(err, store.ErrNotFound) {
			return 0, store.ProviderTarget{}, false, nil
		}
	}
	if err != nil {
		return 0, store.ProviderTarget{}, false, err
	}
	return t.ID, t, true, nil
}

func (s *Server) resolveCloudflareTargetIDParam(r *http.Request, bodyTargetID int64) (int64, error) {
	if bodyTargetID > 0 {
		tid, _, ok, err := s.resolveCloudflareTarget(bodyTargetID)
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, store.ErrNotFound
		}
		return tid, nil
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("target_id")); raw != "" {
		tid, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || tid <= 0 {
			return 0, tf.CheckError("Invalid Cloudflare target ID.")
		}
		id, _, ok, err := s.resolveCloudflareTarget(tid)
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, store.ErrNotFound
		}
		return id, nil
	}
	tid, _, ok, err := s.resolveCloudflareTarget(0)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, store.ErrNotFound
	}
	return tid, nil
}

func toDNSRecordSpec(r store.DNSRecord) tf.DNSRecordSpec {
	spec := tf.DNSRecordSpec{
		ZoneID:  r.ZoneID,
		Name:    r.Name,
		Type:    r.Type,
		Content: r.Content,
		TTL:     r.TTL,
		Comment: r.Comment,
	}
	if r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" {
		p := r.Proxied
		spec.Proxied = &p
	}
	if r.Type == "MX" {
		prio := r.Priority
		spec.Priority = &prio
	}
	return spec
}

func buildDNSSpecs(records []store.DNSRecord, extra *store.DNSRecord) (map[string]tf.DNSRecordSpec, []string) {
	specs := map[string]tf.DNSRecordSpec{}
	var deletes []string
	for _, r := range records {
		if r.PendingDelete {
			deletes = append(deletes, r.TFKey)
			continue
		}
		specs[r.TFKey] = toDNSRecordSpec(r)
	}
	if extra != nil {
		specs[extra.TFKey] = toDNSRecordSpec(*extra)
	}
	sort.Strings(deletes)
	return specs, deletes
}

func (s *Server) generateDNSWithForTarget(targetID int64, extra *store.DNSRecord) (string, error) {
	rt := s.dnsState(targetID)
	rt.tfGenMu.Lock()
	defer rt.tfGenMu.Unlock()

	records, err := store.ListDNSRecordsByTarget(s.db, targetID)
	if err != nil {
		return "", err
	}
	specs, deletes := buildDNSSpecs(records, extra)
	files, err := tf.RenderDNS(specs)
	if err != nil {
		return "", err
	}
	dir := tf.DNSWorkspaceDir(s.remote.DataDir(), targetID)
	if err := tf.WriteDNS(dir, files); err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(files["dns.auto.tfvars.json"] + "\ndelete:" + strings.Join(deletes, ",")))
	return hex.EncodeToString(h[:]), nil
}

func (s *Server) generateDNSForTarget(targetID int64) (string, error) {
	return s.generateDNSWithForTarget(targetID, nil)
}

// ------------------------------------------------------------------ Guardrails

var nonHTTPProxyLabels = map[string]bool{
	"ssh": true, "sftp": true, "ftp": true, "smtp": true, "mail": true,
	"imap": true, "pop": true, "pop3": true, "mx": true, "db": true,
	"postgres": true, "pg": true, "mysql": true, "redis": true, "mongo": true,
	"rdp": true, "vnc": true, "mqtt": true, "vpn": true, "wg": true,
	"git": true, "ldap": true, "tcp": true, "udp": true,
}

func isNonHTTPSubdomain(fqdn, zoneName string) bool {
	label := strings.ToLower(strings.TrimSpace(fqdn))
	z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zoneName), "."))
	if z != "" && strings.HasSuffix(label, "."+z) {
		label = strings.TrimSuffix(label, "."+z)
	}
	for _, part := range strings.Split(label, ".") {
		if nonHTTPProxyLabels[part] {
			return true
		}
	}
	return false
}

func isApexRecord(fqdn, zoneName string) bool {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zoneName), "."))
	return n == "@" || (z != "" && n == z)
}

func evaluateDNSRecordGuardrails(r store.DNSRecord) GuardrailCheck {
	var warnings []string
	if r.Proxied && isNonHTTPSubdomain(r.Name, r.ZoneName) {
		warnings = append(warnings, fmt.Sprintf("Cloudflare proxy only forwards HTTP/HTTPS on standard ports; proxying %q may break SSH or non-HTTP TCP access.", r.Name))
	}
	if r.Type == "MX" {
		warnings = append(warnings, fmt.Sprintf("MX record %q routes inbound email for the domain; verify priority (%d) and target hostname.", r.Name, r.Priority))
	} else if isApexRecord(r.Name, r.ZoneName) {
		warnings = append(warnings, fmt.Sprintf("Apex (@) record %q affects root domain traffic.", r.Name))
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

func evaluateDNSTerraformGuardrails(plan *tf.Plan, records []store.DNSRecord) GuardrailCheck {
	byKey := make(map[string]store.DNSRecord, len(records))
	for _, r := range records {
		byKey[r.TFKey] = r
	}
	var warnings []string
	for _, c := range plan.Changes {
		key := tf.MachineName(c.Address)
		rec, hasRec := byKey[key]
		label := key
		if hasRec {
			label = fmt.Sprintf("%s (%s)", rec.Name, rec.Type)
		}
		if c.Action == "replace" || c.Action == "destroy" {
			if hasRec && (rec.Type == "MX" || isApexRecord(rec.Name, rec.ZoneName)) {
				warnings = append(warnings, fmt.Sprintf("Apex (@) / MX record %s will be %sed — confirm root or email routing before applying.", label, c.Action))
			} else {
				warnings = append(warnings, fmt.Sprintf("DNS record %s will be %sed.", label, c.Action))
			}
		}
		if c.Action != "destroy" && hasRec && rec.Proxied && isNonHTTPSubdomain(rec.Name, rec.ZoneName) {
			warnings = append(warnings, fmt.Sprintf("DNS record %s enables Cloudflare proxy on a non-HTTP/SSH subdomain.", label))
		}
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

// ------------------------------------------------------------------ Input & IP Picker Helpers

type dnsRecordInputReq struct {
	TargetID   int64  `json:"target_id"`
	ZoneID     string `json:"zone_id"`
	ZoneName   string `json:"zone_name"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Content    string `json:"content"`
	TTL        int    `json:"ttl"`
	Proxied    *bool  `json:"proxied"`
	Priority   int    `json:"priority"`
	Comment    string `json:"comment"`
	CFRecordID string `json:"cf_record_id"`
}

func zoneNameFromTargetDiscovery(t store.ProviderTarget, zoneID string) string {
	if t.DiscoveryJSON == "" || zoneID == "" {
		return ""
	}
	var d tf.CloudflareDiscovery
	if json.Unmarshal([]byte(t.DiscoveryJSON), &d) != nil {
		return ""
	}
	for _, z := range d.Zones {
		if z.ID == zoneID {
			return z.Name
		}
	}
	return ""
}

func applyCloudflareDefaults(req *dnsRecordInputReq, t store.ProviderTarget) {
	if t.DefaultsJSON == "" {
		return
	}
	var def tf.CloudflareDefaults
	if json.Unmarshal([]byte(t.DefaultsJSON), &def) != nil {
		return
	}
	if strings.TrimSpace(req.ZoneID) == "" && def.DefaultZoneID != "" {
		req.ZoneID = def.DefaultZoneID
	}
	if req.TTL == 0 && def.DefaultTTL != 0 {
		req.TTL = def.DefaultTTL
	}
	if req.Proxied == nil && def.DefaultProxied != nil {
		typ := strings.ToUpper(strings.TrimSpace(req.Type))
		if typ == "" || typ == "A" || typ == "AAAA" || typ == "CNAME" {
			v := *def.DefaultProxied
			req.Proxied = &v
		}
	}
}

func parseAndCheckDNSInput(req dnsRecordInputReq, t store.ProviderTarget) (store.DNSRecord, error) {
	applyCloudflareDefaults(&req, t)
	zoneName := strings.TrimSpace(req.ZoneName)
	if zoneName == "" {
		zoneName = zoneNameFromTargetDiscovery(t, strings.TrimSpace(req.ZoneID))
	}
	proxied := false
	if req.Proxied != nil {
		proxied = *req.Proxied
	}
	clean, err := tf.ValidateDNSRecord(tf.DNSRecordInput{
		ZoneID:   req.ZoneID,
		ZoneName: zoneName,
		Name:     req.Name,
		Type:     req.Type,
		Content:  req.Content,
		TTL:      req.TTL,
		Proxied:  proxied,
		Priority: req.Priority,
		Comment:  req.Comment,
	})
	if err != nil {
		return store.DNSRecord{}, err
	}
	return store.DNSRecord{
		TargetID: t.ID,
		ZoneID:   clean.ZoneID,
		ZoneName: clean.ZoneName,
		Name:     clean.Name,
		Type:     clean.Type,
		Content:  clean.Content,
		TTL:      clean.TTL,
		Proxied:  clean.Proxied,
		Priority: clean.Priority,
		Comment:  clean.Comment,
	}, nil
}

type ipCandidateView struct {
	Source    string `json:"source"` // "host" | "machine"
	Name      string `json:"name"`
	Address   string `json:"address"`
	IPVersion int    `json:"ip_version"` // 4 or 6
}

func (s *Server) collectIPCandidates() []ipCandidateView {
	out := []ipCandidateView{}
	seen := map[string]bool{}
	add := func(source, name, rawAddr string) {
		addr := strings.TrimSpace(rawAddr)
		if idx := strings.IndexByte(addr, '/'); idx >= 0 {
			addr = addr[:idx]
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			return
		}
		ver := 6
		if ip.To4() != nil {
			ver = 4
		}
		norm := ip.String()
		k := source + ":" + name + ":" + norm
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, ipCandidateView{Source: source, Name: name, Address: norm, IPVersion: ver})
	}
	if hosts, err := store.ListHosts(s.db); err == nil {
		for _, h := range hosts {
			add("host", h.Name, h.Address)
		}
	}
	if machines, err := store.ListMachines(s.db); err == nil {
		for _, m := range machines {
			add("machine", m.Name, firstNonEmpty(m.IPResolved, m.StaticIP()))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ------------------------------------------------------------------ Handlers

type dnsRecordView struct {
	store.DNSRecord
	TargetName string `json:"target_name,omitempty"`
	Status     string `json:"status"` // will_be_created, active, will_change, will_be_removed
}

type dnsTargetSummary struct {
	ID          int64                   `json:"id"`
	Name        string                  `json:"name"`
	Configured  bool                    `json:"configured"`
	IsDefault   bool                    `json:"is_default"`
	HasPending  bool                    `json:"has_pending"`
	HasApplied  bool                    `json:"has_applied"`
	RecordCount int                     `json:"record_count"`
	Discovery   *tf.CloudflareDiscovery `json:"discovery,omitempty"`
	Defaults    tf.CloudflareDefaults   `json:"defaults"`
	Drift       *driftReport            `json:"drift,omitempty"`
}

func (s *Server) listDNS(w http.ResponseWriter, _ *http.Request, _ store.User) {
	cfTargets, err := store.ListProviderTargets(s.db, tf.ProviderCloudflare)
	if err != nil {
		serverError(w, "list Cloudflare targets", err)
		return
	}
	records, err := store.ListDNSRecords(s.db)
	if err != nil {
		serverError(w, "list DNS records", err)
		return
	}
	targetNames := map[int64]string{}
	for _, t := range cfTargets {
		targetNames[t.ID] = t.Name
	}

	views := make([]dnsRecordView, len(records))
	hasPending := false
	pendingByTarget := map[int64]bool{}
	appliedByTarget := map[int64]bool{}
	countByTarget := map[int64]int{}
	for i, r := range records {
		countByTarget[r.TargetID]++
		if r.HasPendingChange() {
			hasPending = true
			pendingByTarget[r.TargetID] = true
		}
		if r.AppliedAt > 0 {
			appliedByTarget[r.TargetID] = true
		}
		st := "active"
		switch {
		case r.AppliedAt == 0:
			st = "will_be_created"
		case r.PendingDelete:
			st = "will_be_removed"
		case r.SpecString() != r.AppliedSpec:
			st = "will_change"
		}
		views[i] = dnsRecordView{
			DNSRecord:  r,
			TargetName: targetNames[r.TargetID],
			Status:     st,
		}
	}

	anyConfigured := false
	targetSummaries := make([]dnsTargetSummary, len(cfTargets))
	for i, t := range cfTargets {
		_, configured := s.providerTargetConfigured(t)
		if configured {
			anyConfigured = true
		}
		var disc *tf.CloudflareDiscovery
		if t.DiscoveryJSON != "" {
			var d tf.CloudflareDiscovery
			if json.Unmarshal([]byte(t.DiscoveryJSON), &d) == nil {
				disc = &d
			}
		}
		var def tf.CloudflareDefaults
		if t.DefaultsJSON != "" {
			_ = json.Unmarshal([]byte(t.DefaultsJSON), &def)
		}
		targetSummaries[i] = dnsTargetSummary{
			ID:          t.ID,
			Name:        t.Name,
			Configured:  configured,
			IsDefault:   t.IsDefault,
			HasPending:  pendingByTarget[t.ID],
			HasApplied:  appliedByTarget[t.ID],
			RecordCount: countByTarget[t.ID],
			Discovery:   disc,
			Defaults:    def,
			Drift:       s.getLastDNSDrift(t.ID),
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"records":       views,
		"targets":       targetSummaries,
		"configured":    anyConfigured,
		"has_pending":   hasPending,
		"terraform":     s.terraformStatusMap(),
		"drift":         s.allDNSTargetDrifts(),
		"ip_candidates": s.collectIPCandidates(),
	})
}

func (s *Server) listZoneDNSRecords(w http.ResponseWriter, r *http.Request, _ store.User) {
	t, ok := s.loadProviderTargetParam(w, r)
	if !ok {
		return
	}
	if t.Kind != tf.ProviderCloudflare {
		writeError(w, http.StatusBadRequest, "Zone DNS record listing is only available for Cloudflare targets.")
		return
	}
	client, _, configured, err := s.cloudflareClientForTarget(t.ID)
	if err != nil {
		serverError(w, "read Cloudflare credentials", err)
		return
	}
	if !configured || client == nil {
		writeError(w, http.StatusBadRequest, "Configure this Cloudflare target's API token first.")
		return
	}
	zoneID := strings.TrimSpace(r.PathValue("zone_id"))
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	records, err := client.ListDNSRecords(ctx, zoneID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": records})
}

func (s *Server) previewDNSRecord(w http.ResponseWriter, r *http.Request, _ store.User) {
	var req dnsRecordInputReq
	if !readJSON(w, r, &req) {
		return
	}
	_, t, hasTarget, err := s.resolveCloudflareTarget(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Cloudflare target", err)
		return
	}
	var rec store.DNSRecord
	var valMsg string
	valid := false
	if hasTarget {
		rec, err = parseAndCheckDNSInput(req, t)
		if err == nil {
			valid = true
		} else {
			valMsg = err.Error()
		}
	} else {
		valMsg = "Configure a Cloudflare target first."
	}
	if !valid {
		applyCloudflareDefaults(&req, t)
		typ := strings.ToUpper(strings.TrimSpace(req.Type))
		if typ == "" {
			typ = "A"
		}
		zoneName := firstNonEmpty(strings.TrimSpace(req.ZoneName), zoneNameFromTargetDiscovery(t, req.ZoneID), "example.com")
		name := strings.TrimSpace(req.Name)
		if name == "" || name == "@" {
			name = zoneName
		} else if !strings.Contains(name, ".") {
			name = name + "." + zoneName
		}
		ttl := req.TTL
		if ttl == 0 {
			ttl = 1
		}
		proxied := req.Proxied != nil && *req.Proxied
		rec = store.DNSRecord{
			ZoneID:   firstNonEmpty(strings.TrimSpace(req.ZoneID), "ZONE_ID"),
			ZoneName: zoneName,
			Name:     name,
			Type:     typ,
			Content:  firstNonEmpty(strings.TrimSpace(req.Content), "203.0.113.10"),
			TTL:      ttl,
			Proxied:  proxied && (typ == "A" || typ == "AAAA" || typ == "CNAME"),
			Priority: req.Priority,
			Comment:  strings.TrimSpace(req.Comment),
		}
	}
	gr := evaluateDNSRecordGuardrails(rec)
	hcl, tfvars := tf.RenderDNSRecordPreview("record_1", toDNSRecordSpec(rec))
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":            valid,
		"validation_error": valMsg,
		"hcl":              hcl,
		"tfvars":           tfvars,
		"guardrails":       gr,
	})
}

func (s *Server) createDNSRecord(w http.ResponseWriter, r *http.Request, me store.User) {
	var req dnsRecordInputReq
	if !readJSON(w, r, &req) {
		return
	}
	targetID, t, hasTarget, err := s.resolveCloudflareTarget(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			s.failHost(w, r, me, "dns.create", "dns", http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Cloudflare target", err)
		return
	}
	if !hasTarget {
		s.failHost(w, r, me, "dns.create", "dns", http.StatusBadRequest, "Configure a Cloudflare target in Targets / Providers first.")
		return
	}
	rec, err := parseAndCheckDNSInput(req, t)
	if err != nil {
		s.failHost(w, r, me, "dns.create", "dns "+strings.TrimSpace(req.Name), http.StatusBadRequest, err.Error())
		return
	}
	targetLabel := fmt.Sprintf("dns %s (%s)", rec.Name, rec.Type)

	if err := store.DNSRecordConflict(s.db, targetID, rec.ZoneID, rec.Name, rec.Type, rec.Content, 0); err != nil {
		s.failHost(w, r, me, "dns.create", targetLabel, http.StatusConflict, err.Error())
		return
	}

	// Live-zone conflict check against Cloudflare API when reachable.
	if client, _, configured, _ := s.cloudflareClientForTarget(targetID); configured && client != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		liveRecs, lerr := client.ListDNSRecords(ctx, rec.ZoneID)
		cancel()
		if lerr == nil {
			for _, lr := range liveRecs {
				if lr.Name != rec.Name {
					continue
				}
				if rec.Type == "CNAME" || lr.Type == "CNAME" {
					s.failHost(w, r, me, "dns.create", targetLabel, http.StatusConflict,
						fmt.Sprintf("Live Cloudflare zone already has a %s record for %s (%s). Remove or Adopt it first.", lr.Type, lr.Name, lr.Content))
					return
				}
				if lr.Type == rec.Type && lr.Content == rec.Content {
					s.failHost(w, r, me, "dns.create", targetLabel, http.StatusConflict,
						fmt.Sprintf("This record (%s %s → %s) already exists in Cloudflare. Use Adopt DNS record… instead.", lr.Type, lr.Name, lr.Content))
					return
				}
			}
		}
	}

	saved, err := store.CreateDNSRecord(s.db, rec, s.now())
	if err != nil {
		serverError(w, "create DNS record", err)
		return
	}
	s.clearPendingDNSPlan(targetID)
	s.record(r, me, "dns.create", targetLabel, store.ResultOK, fmt.Sprintf("%s → %s (ttl=%d, proxied=%t)", saved.Name, saved.Content, saved.TTL, saved.Proxied))
	writeJSON(w, http.StatusCreated, map[string]any{"record": saved})
}

func (s *Server) loadDNSRecordParam(w http.ResponseWriter, r *http.Request) (store.DNSRecord, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such DNS record.")
		return store.DNSRecord{}, false
	}
	rec, err := store.GetDNSRecord(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such DNS record.")
		return store.DNSRecord{}, false
	}
	if err != nil {
		serverError(w, "read DNS record", err)
		return store.DNSRecord{}, false
	}
	return rec, true
}

func (s *Server) editDNSRecord(w http.ResponseWriter, r *http.Request, me store.User) {
	existing, ok := s.loadDNSRecordParam(w, r)
	if !ok {
		return
	}
	targetLabel := fmt.Sprintf("dns %s (%s)", existing.Name, existing.Type)
	if existing.PendingDelete {
		s.failHost(w, r, me, "dns.edit", targetLabel, http.StatusConflict, "This DNS record is marked for removal. Cancel the removal first.")
		return
	}
	var req dnsRecordInputReq
	if !readJSON(w, r, &req) {
		return
	}
	req.TargetID = existing.TargetID
	if strings.TrimSpace(req.ZoneID) == "" {
		req.ZoneID = existing.ZoneID
	}
	if strings.TrimSpace(req.ZoneName) == "" {
		req.ZoneName = existing.ZoneName
	}
	_, t, hasTarget, err := s.resolveCloudflareTarget(existing.TargetID)
	if err != nil || !hasTarget {
		serverError(w, "read Cloudflare target", err)
		return
	}
	updated, err := parseAndCheckDNSInput(req, t)
	if err != nil {
		s.failHost(w, r, me, "dns.edit", targetLabel, http.StatusBadRequest, err.Error())
		return
	}
	updated.ID = existing.ID
	if err := store.DNSRecordConflict(s.db, existing.TargetID, updated.ZoneID, updated.Name, updated.Type, updated.Content, existing.ID); err != nil {
		s.failHost(w, r, me, "dns.edit", targetLabel, http.StatusConflict, err.Error())
		return
	}
	if err := store.UpdateDNSRecord(s.db, updated, s.now()); err != nil {
		serverError(w, "update DNS record", err)
		return
	}
	s.clearPendingDNSPlan(existing.TargetID)
	s.record(r, me, "dns.edit", fmt.Sprintf("dns %s (%s)", updated.Name, updated.Type), store.ResultOK,
		fmt.Sprintf("%s → %s (ttl=%d, proxied=%t)", updated.Name, updated.Content, updated.TTL, updated.Proxied))
	fresh, _ := store.GetDNSRecord(s.db, existing.ID)
	writeJSON(w, http.StatusOK, map[string]any{"record": fresh})
}

func (s *Server) removeDNSRecord(w http.ResponseWriter, r *http.Request, me store.User) {
	rec, ok := s.loadDNSRecordParam(w, r)
	if !ok {
		return
	}
	targetLabel := fmt.Sprintf("dns %s (%s)", rec.Name, rec.Type)
	if rec.AppliedAt == 0 {
		if err := store.DeleteDNSRecord(s.db, rec.ID); err != nil {
			serverError(w, "delete DNS record", err)
			return
		}
		s.clearPendingDNSPlan(rec.TargetID)
		s.record(r, me, "dns.remove", targetLabel, store.ResultOK, "discarded before apply")
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
		return
	}
	if err := store.SetDNSRecordPendingDelete(s.db, rec.ID, true); err != nil {
		serverError(w, "mark DNS record for removal", err)
		return
	}
	s.clearPendingDNSPlan(rec.TargetID)
	s.record(r, me, "dns.remove", targetLabel, store.ResultOK, "marked for removal")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": false})
}

func (s *Server) cancelDNSRecord(w http.ResponseWriter, r *http.Request, me store.User) {
	rec, ok := s.loadDNSRecordParam(w, r)
	if !ok {
		return
	}
	targetLabel := fmt.Sprintf("dns %s (%s)", rec.Name, rec.Type)
	if rec.AppliedAt == 0 {
		s.failHost(w, r, me, "dns.cancel", targetLabel, http.StatusConflict, "This DNS record has not been applied yet.")
		return
	}
	if err := store.RevertDNSRecord(s.db, rec.ID, s.now()); err != nil {
		serverError(w, "revert DNS record", err)
		return
	}
	s.clearPendingDNSPlan(rec.TargetID)
	s.record(r, me, "dns.cancel", targetLabel, store.ResultOK, "reverted unapplied changes")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) planDNS(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	targetID, err := s.resolveCloudflareTargetIDParam(r, req.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "Configure a Cloudflare target in Targets / Providers first.")
			return
		}
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Cloudflare target", err)
		return
	}
	_, _, configured, err := s.cloudflareClientForTarget(targetID)
	if err != nil {
		serverError(w, "read Cloudflare credentials", err)
		return
	}
	if !configured {
		writeError(w, http.StatusBadRequest, "Configure this Cloudflare target's API token first.")
		return
	}
	rt := s.dnsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Cloudflare DNS workspace. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	targetName := s.providerTargetLabel(targetID)
	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "dns.plan", "cloudflare:"+targetName, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Cloudflare DNS plan canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	runner := s.dnsRunnerForTarget(targetID)
	tf.ClearDNSImport(runner.Dir)
	snap, err := s.generateDNSForTarget(targetID)
	if err != nil {
		serverError(w, "write Cloudflare DNS Terraform files", err)
		return
	}

	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "dns-")
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}

	records, _ := store.ListDNSRecordsByTarget(s.db, targetID)
	byKey := map[string]store.DNSRecord{}
	for _, rec := range records {
		byKey[rec.TFKey] = rec
	}
	actions := map[string]string{}
	changes := make([]planChangeView, len(plan.Changes))
	for i, c := range plan.Changes {
		key := tf.MachineName(c.Address)
		actions[key] = c.Action
		label := key
		if rec, ok := byKey[key]; ok {
			label = fmt.Sprintf("%s (%s)", rec.Name, rec.Type)
		}
		changes[i] = planChangeView{
			Machine: label, Action: c.Action, PlainAction: tf.PlainAction(c.Action),
			Reason: c.Reason, Attributes: c.Attributes,
		}
	}
	summary := tf.PlainSummary(plan)
	gr := evaluateDNSTerraformGuardrails(plan, records)
	applicable := len(plan.Changes) > 0

	if !applicable {
		_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir
		s.clearPendingDNSPlan(targetID)
	} else {
		s.setPendingDNSPlan(targetID, &savedPlan{
			ID: plan.ID, TargetID: targetID, File: planPath, Created: plan.Created,
			Snapshot: snap, Summary: summary, PlanSummary: plan.Summary, Actions: actions, Guardrails: gr,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":        targetID,
		"target_name":      targetName,
		"plan":             plan,
		"plain_summary":    summary,
		"changes":          changes,
		"guardrails":       gr,
		"applicable":       applicable,
		"requires_confirm": plan.Summary.Destroy > 0 || plan.Summary.Replace > 0,
		"commands":         cmds,
	})
}

type dnsApplyOutcome struct {
	RunID     string   `json:"run_id,omitempty"`
	Created   []string `json:"created"`
	Updated   []string `json:"updated"`
	Destroyed []string `json:"destroyed"`
	Warnings  []string `json:"warnings"`
	Error     string   `json:"error,omitempty"`
}

func (s *Server) applyDNS(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID             int64    `json:"target_id"`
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
	planID := strings.TrimSpace(req.PlanID)
	targetID := req.TargetID
	if targetID == 0 {
		targetID = s.findPendingDNSPlanTarget(planID)
	}
	if targetID == 0 {
		targetID, _, _, _ = s.resolveCloudflareTarget(0)
	}

	rt := s.dnsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Cloudflare DNS workspace. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	targetName := s.providerTargetLabel(targetID)
	ackWarnings := cleanAckWarnings(req.AcknowledgedWarnings)
	if gr, ok := s.pendingDNSGuardrails(targetID, planID); ok {
		if gr.Status == guardrailStatusWarning && len(ackWarnings) == 0 {
			s.failHost(w, r, me, "dns.apply", "dns", http.StatusBadRequest, "Confirm the guardrail warnings before applying this DNS plan.")
			return
		}
	}
	if sum, ok := s.pendingDNSPlanSummary(targetID, planID); ok && (sum.Destroy > 0 || sum.Replace > 0) {
		if cerr := checkTypedConfirmation(req.ConfirmTarget, targetName, "Terraform DNS apply includes destroy or replace actions"); cerr != nil {
			s.failHost(w, r, me, "dns.apply", "dns", http.StatusBadRequest, cerr.Error())
			return
		}
	}
	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "dns.apply", "cloudflare:"+targetName, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Cloudflare DNS apply canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	var adoptCandidate *store.DNSRecord
	rt.planMu.Lock()
	if rt.pendingPlan != nil && rt.pendingPlan.ID == planID && rt.pendingPlan.AdoptDNS != nil {
		cp := *rt.pendingPlan.AdoptDNS
		adoptCandidate = &cp
	}
	rt.planMu.Unlock()

	snap, err := s.generateDNSWithForTarget(targetID, adoptCandidate)
	if err != nil {
		serverError(w, "write Cloudflare DNS Terraform files", err)
		return
	}
	plan, refusal := s.takePendingDNSPlan(targetID, planID, snap)
	if refusal != "" {
		s.failHost(w, r, me, "dns.apply", "dns", http.StatusConflict, refusal)
		return
	}
	defer os.Remove(plan.File)

	runner := s.dnsRunnerForTarget(targetID)
	if plan.AdoptDNS != nil {
		defer tf.ClearDNSImport(runner.Dir)
	}
	if _, berr := tf.BackupState(runner.Dir, time.Now()); berr != nil {
		slog.Error("backup dns state", "err", berr)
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

	runID := s.startPersistedRun(me, "dns", "dns.apply", targetName, store.RunTargetMeta{
		Endpoint:   "/api/dns/apply",
		TargetName: targetName,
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
		if plan.AdoptDNS != nil {
			tf.ClearDNSImport(runner.Dir)
			_, _ = s.generateDNSForTarget(targetID)
		}
		s.finishPersistedRun(runID, store.RunStatusFailed, nil, firstLine(msg), logBuf.String())
		s.record(r, me, "dns.apply", "dns", store.ResultFailed, firstLine(msg))
		s.notify(telegramAlert{
			Severity: "critical",
			Title:    "Cloudflare DNS apply failed (" + targetName + ")",
			Detail:   firstLine(msg),
			LinkHash: "#/machines?tab=dns",
		})
		out.result(dnsApplyOutcome{RunID: runID, Error: msg})
		out.finish(errors.New(msg))
		return
	}

	stateMap := map[string]tf.StateDNSRecord{}
	if showRes, serr := run.Output(runner.ShowStateCmd(), 2*time.Minute); serr == nil && showRes.Exit == 0 {
		if parsed, perr := tf.ParseDNSState([]byte(showRes.Stdout)); perr == nil {
			stateMap = parsed
		}
	}

	outcome := dnsApplyOutcome{Created: []string{}, Updated: []string{}, Destroyed: []string{}, Warnings: []string{}}
	now := s.now()
	if plan.AdoptDNS != nil {
		tf.ClearDNSImport(runner.Dir)
		cand := *plan.AdoptDNS
		if stRec, ok := stateMap[cand.TFKey]; ok && stRec.ID != "" {
			cand.CFRecordID = stRec.ID
		}
		cand.AppliedSpec = cand.SpecString()
		cand.AppliedAt = now.Unix()
		created, cerr := store.CreateDNSRecord(s.db, cand, now)
		if cerr != nil {
			outcome.Error = "Imported in Terraform, but could not save DNS record: " + cerr.Error()
			s.record(r, me, "dns.adopt", "dns "+cand.Name, store.ResultFailed, cerr.Error())
		} else {
			outcome.Created = append(outcome.Created, created.Name+" ("+created.Type+")")
			s.record(r, me, "dns.adopt", fmt.Sprintf("dns %s (%s)", created.Name, created.Type), store.ResultOK, created.Content)
		}
		_, _ = s.generateDNSForTarget(targetID)
		s.setLastDNSDrift(targetID, nil)
		out.result(outcome)
		out.finish(nil)
		return
	}

	records, _ := store.ListDNSRecordsByTarget(s.db, targetID)
	for _, rec := range records {
		stRec, inState := stateMap[rec.TFKey]
		label := fmt.Sprintf("%s (%s)", rec.Name, rec.Type)
		if rec.PendingDelete && !inState {
			_ = store.DeleteDNSRecord(s.db, rec.ID)
			outcome.Destroyed = append(outcome.Destroyed, label)
			continue
		}
		if !inState {
			continue
		}
		switch plan.Actions[rec.TFKey] {
		case "create":
			outcome.Created = append(outcome.Created, label)
		case "update", "replace":
			outcome.Updated = append(outcome.Updated, label)
		}
		cfID := firstNonEmpty(stRec.ID, rec.CFRecordID)
		_ = store.MarkDNSRecordApplied(s.db, rec.ID, cfID, rec.SpecString(), now)
	}
	s.setLastDNSDrift(targetID, nil)

	detail := plan.Summary
	if len(ackWarnings) > 0 {
		detail += " [acknowledged: " + strings.Join(ackWarnings, "; ") + "]"
	}
	s.record(r, me, "dns.apply", "dns", store.ResultOK, detail)
	outcome.RunID = runID
	s.finishPersistedRun(runID, store.RunStatusOK, nil, detail, logBuf.String())
	out.result(outcome)
	out.finish(nil)
}

func (s *Server) driftDNS(w http.ResponseWriter, r *http.Request, me store.User) {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return
	}
	if sc.scoped {
		writeError(w, http.StatusForbidden, "Scoped users cannot run global DNS drift checks.")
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
	targetID, err := s.resolveCloudflareTargetIDParam(r, req.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "Configure a Cloudflare target in Targets / Providers first.")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, t, configured, err := s.cloudflareClientForTarget(targetID)
	if err != nil {
		serverError(w, "read Cloudflare credentials", err)
		return
	}
	if !configured {
		writeError(w, http.StatusBadRequest, "Configure this Cloudflare target's API token first.")
		return
	}

	rt := s.dnsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Cloudflare DNS workspace.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "dns.drift", "cloudflare:"+t.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Cloudflare DNS drift check canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	if _, err := s.generateDNSForTarget(targetID); err != nil {
		serverError(w, "write Cloudflare DNS Terraform files", err)
		return
	}
	runner := s.dnsRunnerForTarget(targetID)
	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "dns-drift-", "-refresh-only")
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}
	_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir

	records, _ := store.ListDNSRecordsByTarget(s.db, targetID)
	byKey := map[string]store.DNSRecord{}
	for _, rec := range records {
		byKey[rec.TFKey] = rec
	}

	items := make([]tf.DriftDetail, 0, len(plan.Drift))
	for _, c := range plan.Drift {
		dd := tf.ExplainDrift(c)
		if rec, ok := byKey[dd.Machine]; ok {
			label := fmt.Sprintf("%s (%s)", rec.Name, rec.Type)
			dd.Sentence = strings.Replace(dd.Sentence, dd.Machine, label, 1)
			dd.Machine = label
		}
		dd.TargetID = targetID
		dd.TargetName = t.Name
		items = append(items, dd)
	}
	rep := driftReport{
		TargetID:   targetID,
		TargetName: t.Name,
		CheckedAt:  s.now().Unix(),
		Items:      items,
	}
	s.setLastDNSDrift(targetID, &rep)
	writeJSON(w, http.StatusOK, map[string]any{"drift": rep, "commands": cmds})
}

func (s *Server) adoptDNSPreview(w http.ResponseWriter, r *http.Request, me store.User) {
	var req dnsRecordInputReq
	if !readJSON(w, r, &req) {
		return
	}
	cfID := strings.TrimSpace(req.CFRecordID)
	if cfID == "" {
		writeError(w, http.StatusBadRequest, "Select a Cloudflare DNS record to adopt.")
		return
	}
	targetID, t, hasTarget, err := s.resolveCloudflareTarget(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Cloudflare target", err)
		return
	}
	if !hasTarget {
		writeError(w, http.StatusBadRequest, "Configure a Cloudflare target first.")
		return
	}
	cand, err := parseAndCheckDNSInput(req, t)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cand.TFKey = store.NewDNSTFKey()
	cand.CFRecordID = cfID
	if err := store.DNSRecordConflict(s.db, targetID, cand.ZoneID, cand.Name, cand.Type, cand.Content, 0); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	_, _, configured, err := s.cloudflareClientForTarget(targetID)
	if err != nil {
		serverError(w, "read Cloudflare credentials", err)
		return
	}
	if !configured {
		writeError(w, http.StatusBadRequest, "Configure this Cloudflare target's API token first.")
		return
	}

	rt := s.dnsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Cloudflare DNS workspace.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "dns.adopt_preview", "cloudflare:"+t.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Cloudflare DNS adopt preview canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	runner := s.dnsRunnerForTarget(targetID)
	cleanup := func() {
		tf.ClearDNSImport(runner.Dir)
		_, _ = s.generateDNSForTarget(targetID)
	}
	snap, err := s.generateDNSWithForTarget(targetID, &cand)
	if err != nil {
		serverError(w, "write Cloudflare DNS Terraform files", err)
		return
	}
	if err := tf.WriteDNSImport(runner.Dir, cand.TFKey, cand.ZoneID, cfID); err != nil {
		cleanup()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "dns-adopt-")
	if status != 0 {
		cleanup()
		writePlanError(w, status, msg, detail, cmds)
		return
	}
	if len(plan.Changes) > 0 {
		_ = os.Remove(planPath)
		cleanup()
		changes := make([]planChangeView, len(plan.Changes))
		for i, c := range plan.Changes {
			changes[i] = planChangeView{
				Machine: fmt.Sprintf("%s (%s)", cand.Name, cand.Type), Action: c.Action,
				PlainAction: tf.PlainAction(c.Action), Reason: c.Reason, Attributes: c.Attributes,
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ready":         false,
			"plain_summary": "Cannot adopt yet: settings do not match Cloudflare. Fix the differences and try again.",
			"changes":       changes,
			"commands":      cmds,
		})
		return
	}

	s.setPendingDNSPlan(targetID, &savedPlan{
		ID: plan.ID, TargetID: targetID, File: planPath, Created: plan.Created, Snapshot: snap,
		Summary:  fmt.Sprintf("Adopt %s (%s)", cand.Name, cand.Type),
		Actions:  map[string]string{cand.TFKey: "adopt"},
		AdoptDNS: &cand,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ready":         true,
		"target_id":     targetID,
		"plan_id":       plan.ID,
		"plain_summary": fmt.Sprintf("No changes: %s (%s) matches Cloudflare and is ready to adopt.", cand.Name, cand.Type),
		"changes":       []planChangeView{},
		"commands":      cmds,
	})
}

func (s *Server) exportDNSBundle(w http.ResponseWriter, r *http.Request, me store.User) {
	targetID, err := s.resolveCloudflareTargetIDParam(r, 0)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Configure a Cloudflare target first.")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := store.GetProviderTarget(s.db, targetID)
	if err != nil {
		serverError(w, "read Cloudflare target", err)
		return
	}
	records, err := store.ListDNSRecordsByTarget(s.db, targetID)
	if err != nil {
		serverError(w, "list DNS records", err)
		return
	}
	specs, _ := buildDNSSpecs(records, nil)
	archive, err := tf.ExportCloudflareDNSBundle(t.Name, specs)
	if err != nil {
		serverError(w, "pack Cloudflare DNS export", err)
		return
	}
	fileName := fmt.Sprintf("cloudflare-dns-%s.zip", t.Name)
	s.record(r, me, "dns.export", "cloudflare "+t.Name, store.ResultOK, fmt.Sprintf("%d bytes (.zip)", len(archive)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

func (s *Server) listDNSBackups(w http.ResponseWriter, r *http.Request, _ store.User) {
	targetID, err := s.resolveCloudflareTargetIDParam(r, 0)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such Cloudflare target.")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	list, err := tf.ListBackups(s.dnsRunnerForTarget(targetID).Dir)
	if err != nil {
		serverError(w, "list DNS state backups", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target_id": targetID, "backups": list})
}

func (s *Server) previewDNSRestore(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	targetID, err := s.resolveCloudflareTargetIDParam(r, req.TargetID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	runner := s.dnsRunnerForTarget(targetID)
	bid := r.PathValue("id")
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
	rt := s.dnsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Cloudflare DNS workspace.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "dns.preview_restore", "cloudflare:"+s.providerTargetLabel(targetID), me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "Cloudflare DNS restore preview canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	if _, err := s.generateDNSForTarget(targetID); err != nil {
		serverError(w, "write Cloudflare DNS Terraform files", err)
		return
	}
	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "dns-restore-", "-state="+backupPath)
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}
	_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":     targetID,
		"backup_id":     bid,
		"plain_summary": tf.PlainSummary(plan),
		"summary":       plan.Summary,
		"changes":       toChangeViews(plan.Changes),
		"commands":      cmds,
	})
}

func (s *Server) restoreDNSBackup(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	targetID, err := s.resolveCloudflareTargetIDParam(r, req.TargetID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bid := r.PathValue("id")
	if err := tf.CheckBackupID(bid); err != nil {
		s.failHost(w, r, me, "dns.restore", "dns state "+bid, http.StatusBadRequest, err.Error())
		return
	}
	rt := s.dnsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Cloudflare DNS workspace.")
		return
	}
	defer rt.tfMu.Unlock()

	err = tf.RestoreBackup(s.dnsRunnerForTarget(targetID).Dir, bid, s.now())
	if errors.Is(err, fs.ErrNotExist) {
		s.failHost(w, r, me, "dns.restore", "dns state "+bid, http.StatusNotFound, "There is no such state backup.")
		return
	}
	if err != nil {
		serverError(w, "restore DNS state backup", err)
		return
	}
	s.clearPendingDNSPlan(targetID)
	s.setLastDNSDrift(targetID, nil)
	s.record(r, me, "dns.restore", "dns state "+bid, store.ResultOK, "current state backed up before restore")
	w.WriteHeader(http.StatusNoContent)
}
