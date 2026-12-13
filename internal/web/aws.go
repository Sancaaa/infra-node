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
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/remote"
	"infra-node/internal/run"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Guided AWS EC2 Provisioning (OD-49 Stage 12): isolated
// <data>/terraform/aws/<target_id>/ workspace with env-injected AWS_* secrets,
// per-target mutex, single-use 15m plans, 30-deep state backups, Drift check,
// cost/security guardrails, Start/Stop/Reboot + EBS snapshots, and auto-enroll
// into Hosts.

func (s *Server) awsState(targetID int64) *targetRuntime {
	s.awsMu.Lock()
	defer s.awsMu.Unlock()
	if s.awsRuntimes == nil {
		s.awsRuntimes = map[int64]*targetRuntime{}
	}
	rt := s.awsRuntimes[targetID]
	if rt == nil {
		rt = &targetRuntime{}
		s.awsRuntimes[targetID] = rt
	}
	return rt
}

func (s *Server) deleteAWSState(targetID int64) {
	s.awsMu.Lock()
	defer s.awsMu.Unlock()
	delete(s.awsRuntimes, targetID)
}

func (s *Server) clearPendingAWSPlan(targetID int64) {
	rt := s.awsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil {
		if rt.pendingPlan.File != "" {
			_ = os.Remove(rt.pendingPlan.File)
		}
		rt.pendingPlan = nil
	}
}

func (s *Server) setPendingAWSPlan(targetID int64, p *savedPlan) {
	p.TargetID = targetID
	rt := s.awsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && rt.pendingPlan.File != p.File {
		_ = os.Remove(rt.pendingPlan.File)
	}
	rt.pendingPlan = p
}

func (s *Server) findPendingAWSPlanTarget(id string) int64 {
	if id == "" {
		return 0
	}
	s.awsMu.Lock()
	ids := make([]int64, 0, len(s.awsRuntimes))
	for tid := range s.awsRuntimes {
		ids = append(ids, tid)
	}
	s.awsMu.Unlock()
	for _, tid := range ids {
		rt := s.awsState(tid)
		rt.planMu.Lock()
		match := rt.pendingPlan != nil && rt.pendingPlan.ID == id
		rt.planMu.Unlock()
		if match {
			return tid
		}
	}
	return 0
}

func (s *Server) pendingAWSGuardrails(targetID int64, id string) (GuardrailCheck, bool) {
	rt := s.awsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && id != "" && rt.pendingPlan.ID == id {
		return rt.pendingPlan.Guardrails, true
	}
	return GuardrailCheck{}, false
}

func (s *Server) pendingAWSPlanSummary(targetID int64, id string) (tf.Summary, bool) {
	rt := s.awsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && id != "" && rt.pendingPlan.ID == id {
		return rt.pendingPlan.PlanSummary, true
	}
	return tf.Summary{}, false
}

func (s *Server) providerTargetLabel(targetID int64) string {
	if targetID > 0 {
		if t, err := store.GetProviderTarget(s.db, targetID); err == nil && strings.TrimSpace(t.Name) != "" {
			return t.Name
		}
	}
	return "default"
}

func (sc userScope) canAWSEC2(e store.AWSEC2, need Action) bool {
	if !sc.scoped {
		return true
	}
	if e.HostID > 0 && sc.canHost(e.HostID, need) {
		return true
	}
	for _, gid := range e.Extra.GroupIDs {
		if sc.canGroup(gid, need) {
			return true
		}
	}
	return false
}

func (s *Server) requireAWSEC2Scope(w http.ResponseWriter, me store.User, e store.AWSEC2, need Action) bool {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return false
	}
	if !sc.canAWSEC2(e, need) {
		writeError(w, http.StatusForbidden, "Your access is limited to assigned groups.")
		return false
	}
	return true
}

func (s *Server) takePendingAWSPlan(targetID int64, id, currentSnapshot string) (*savedPlan, string) {
	rt := s.awsState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan == nil || id == "" || rt.pendingPlan.ID != id {
		return nil, "That EC2 plan is no longer available (already applied, replaced, or cleared). Review changes again."
	}
	p := rt.pendingPlan
	rt.pendingPlan = nil
	if s.now().Sub(p.Created) > s.provision.planTTL {
		_ = os.Remove(p.File)
		return nil, "This EC2 plan is older than 15 minutes. Review changes again."
	}
	if p.Snapshot != currentSnapshot {
		_ = os.Remove(p.File)
		return nil, "EC2 instances changed since this plan was made. Review changes again."
	}
	return p, ""
}

func (s *Server) getLastAWSDrift(targetID int64) *driftReport {
	rt := s.awsState(targetID)
	rt.driftMu.Lock()
	defer rt.driftMu.Unlock()
	if rt.lastDrift == nil {
		return nil
	}
	cp := *rt.lastDrift
	cp.Items = append([]tf.DriftDetail{}, rt.lastDrift.Items...)
	return &cp
}

func (s *Server) setLastAWSDrift(targetID int64, r *driftReport) {
	rt := s.awsState(targetID)
	rt.driftMu.Lock()
	defer rt.driftMu.Unlock()
	rt.lastDrift = r
}

func (s *Server) allAWSTargetDrifts() *driftReport {
	s.awsMu.Lock()
	ids := make([]int64, 0, len(s.awsRuntimes))
	for tid := range s.awsRuntimes {
		ids = append(ids, tid)
	}
	s.awsMu.Unlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	var latestAt int64
	var items []tf.DriftDetail
	hasAny := false
	for _, tid := range ids {
		d := s.getLastAWSDrift(tid)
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

func (s *Server) awsRunnerForTarget(targetID int64) tf.Runner {
	r := tf.Runner{
		Bin:            s.tf.Bin,
		Dir:            tf.AWSWorkspaceDir(s.remote.DataDir(), targetID),
		WorkspaceKey:   tf.WorkspaceStateKey(tf.ProviderAWS, targetID),
		PluginCacheDir: tf.PluginCacheDir(s.remote.DataDir()),
	}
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
	return r
}

func (s *Server) resolveAWSTarget(reqTargetID int64) (int64, store.ProviderTarget, bool, error) {
	var t store.ProviderTarget
	var err error
	if reqTargetID > 0 {
		t, err = store.GetProviderTarget(s.db, reqTargetID)
		if errors.Is(err, store.ErrNotFound) {
			return 0, store.ProviderTarget{}, false, tf.CheckError("The selected AWS target does not exist.")
		}
		if err == nil && t.Kind != tf.ProviderAWS {
			return 0, store.ProviderTarget{}, false, tf.CheckError("The selected target is not an AWS target.")
		}
	} else {
		t, err = store.GetDefaultProviderTarget(s.db, tf.ProviderAWS)
		if errors.Is(err, store.ErrNotFound) {
			return 0, store.ProviderTarget{}, false, nil
		}
	}
	if err != nil {
		return 0, store.ProviderTarget{}, false, err
	}
	return t.ID, t, true, nil
}

func (s *Server) resolveAWSTargetIDParam(r *http.Request, bodyTargetID int64) (int64, error) {
	if bodyTargetID > 0 {
		tid, _, has, err := s.resolveAWSTarget(bodyTargetID)
		if err != nil {
			return 0, err
		}
		if !has {
			return 0, store.ErrNotFound
		}
		return tid, nil
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("target_id")); raw != "" {
		tid, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || tid <= 0 {
			return 0, tf.CheckError("Invalid AWS target ID.")
		}
		resolved, _, has, err := s.resolveAWSTarget(tid)
		if err != nil {
			return 0, err
		}
		if !has {
			return 0, store.ErrNotFound
		}
		return resolved, nil
	}
	tid, _, has, err := s.resolveAWSTarget(0)
	if err != nil {
		return 0, err
	}
	if !has {
		return 0, store.ErrNotFound
	}
	return tid, nil
}

func toEC2Spec(e store.AWSEC2) tf.EC2Spec {
	rules := make([]tf.EC2IngressRule, 0, len(e.Extra.IngressRules))
	for _, r := range e.Extra.IngressRules {
		rules = append(rules, tf.EC2IngressRule{
			Port:        r.Port,
			Protocol:    r.Protocol,
			CIDR:        r.CIDR,
			Description: r.Description,
		})
	}
	return tf.EC2Spec{
		Name:              e.Name,
		InstanceType:      e.InstanceType,
		AMI:               e.AMI,
		VPCID:             e.VPCID,
		SubnetID:          e.SubnetID,
		ExistingSGIDs:     copyStringSlice(e.Extra.ExistingSGIDs),
		IngressRules:      rules,
		RootVolumeGB:      e.Extra.RootVolumeGB,
		AssociatePublicIP: e.Extra.AssociatePublicIP,
		AllocateEIP:       e.Extra.AllocateEIP,
		Tags:              e.Extra.Tags,
	}
}

func buildAWSEC2Specs(list []store.AWSEC2) (map[string]tf.EC2Spec, []string) {
	specs := map[string]tf.EC2Spec{}
	var deletes []string
	for _, e := range list {
		if e.PendingDelete {
			deletes = append(deletes, e.Name)
			continue
		}
		specs[e.Name] = toEC2Spec(e)
	}
	sort.Strings(deletes)
	return specs, deletes
}

func (s *Server) generateAWSForTarget(targetID int64) (string, error) {
	rt := s.awsState(targetID)
	rt.tfGenMu.Lock()
	defer rt.tfGenMu.Unlock()

	var region string
	if pt, err := store.GetProviderTarget(s.db, targetID); err == nil {
		var cfg tf.AWSTargetConfig
		_ = json.Unmarshal([]byte(pt.ConfigJSON), &cfg)
		region = cfg.Region
	}
	list, err := store.ListAWSEC2ByTarget(s.db, targetID)
	if err != nil {
		return "", err
	}
	specs, deletes := buildAWSEC2Specs(list)
	files, err := tf.RenderAWS(tf.AWSRenderInput{
		TargetID:  targetID,
		Region:    region,
		SSHPubKey: s.remote.PublicKey(),
		Instances: specs,
	})
	if err != nil {
		return "", err
	}
	runner := s.awsRunnerForTarget(targetID)
	if err := tf.WriteAWS(runner.Dir, files); err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(files["aws.auto.tfvars.json"] + "\ndelete:" + strings.Join(deletes, ",")))
	return hex.EncodeToString(h[:]), nil
}

// ------------------------------------------------------------------ Guardrails

var awsSensitivePorts = map[int]string{
	22:   "SSH",
	3306: "MySQL",
	5432: "PostgreSQL",
	6379: "Redis",
}

func decodeAWSDefaults(t store.ProviderTarget) tf.AWSDefaults {
	var def tf.AWSDefaults
	if t.DefaultsJSON != "" {
		_ = json.Unmarshal([]byte(t.DefaultsJSON), &def)
	}
	return def
}

func isPublicWildcardCIDR(cidr string) bool {
	c := strings.TrimSpace(cidr)
	return c == "0.0.0.0/0" || c == "::/0"
}

func evaluateAWSEC2Guardrails(p GuardrailPolicy, def tf.AWSDefaults, e store.AWSEC2) GuardrailCheck {
	var blocked, warnings []string
	blockCost := strings.EqualFold(def.CostControlMode, "block")

	if e.Extra.RootVolumeGB > p.MaxDiskGB {
		blocked = append(blocked, fmt.Sprintf("Blocked by guardrail policy: root EBS %d GB exceeds max %d GB.", e.Extra.RootVolumeGB, p.MaxDiskGB))
	} else if def.MaxEBSGB > 0 && e.Extra.RootVolumeGB > def.MaxEBSGB {
		msg := fmt.Sprintf("Root EBS volume %d GB exceeds target cap (%d GB).", e.Extra.RootVolumeGB, def.MaxEBSGB)
		if blockCost {
			blocked = append(blocked, "Blocked by target cost control: "+msg)
		} else {
			warnings = append(warnings, msg)
		}
	}

	if len(def.AllowedInstanceTypes) > 0 && e.InstanceType != "" {
		allowed := false
		for _, it := range def.AllowedInstanceTypes {
			if strings.EqualFold(it, e.InstanceType) {
				allowed = true
				break
			}
		}
		if !allowed {
			msg := fmt.Sprintf("Instance type %q is outside target allowlist (%s).", e.InstanceType, strings.Join(def.AllowedInstanceTypes, ", "))
			if blockCost {
				blocked = append(blocked, "Blocked by target cost control: "+msg)
			} else {
				warnings = append(warnings, msg)
			}
		}
	}

	if def.NamingPrefix != "" && e.Name != "" && !strings.HasPrefix(e.Name, def.NamingPrefix) {
		warnings = append(warnings, fmt.Sprintf("Instance name %q does not start with target prefix %q.", e.Name, def.NamingPrefix))
	}

	for _, r := range e.Extra.IngressRules {
		if label, ok := awsSensitivePorts[r.Port]; ok && isPublicWildcardCIDR(r.CIDR) {
			msg := fmt.Sprintf("Security group opens %s port %d to %s.", label, r.Port, r.CIDR)
			if p.PublicPortPolicy == "block" {
				blocked = append(blocked, "Blocked by guardrail public_port_policy: "+msg)
			} else {
				warnings = append(warnings, msg)
			}
		}
	}

	if e.InstanceType != "" {
		billing := fmt.Sprintf("AWS billing applies for %s (%s, %d GB gp3 EBS%s).",
			firstNonEmpty(e.Name, "ec2"), e.InstanceType, maxInt(e.Extra.RootVolumeGB, 20),
			func() string {
				if e.Extra.AllocateEIP {
					return " + Elastic IP"
				}
				return ""
			}())
		warnings = append(warnings, billing)
	}

	if len(blocked) > 0 {
		return GuardrailCheck{Status: guardrailStatusBlocked, Items: blocked}
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func evaluateAWSTerraformGuardrails(p GuardrailPolicy, def tf.AWSDefaults, plan *tf.Plan, list []store.AWSEC2) GuardrailCheck {
	byName := make(map[string]store.AWSEC2, len(list))
	for _, e := range list {
		byName[e.Name] = e
	}
	var blocked, warnings []string
	for _, c := range plan.Changes {
		name := tf.MachineName(c.Address)
		if c.Action == "replace" || c.Action == "destroy" {
			warnings = append(warnings, fmt.Sprintf("%s (%s) will be %sed — data on its EBS volume will be lost unless you take an EBS snapshot first.", name, c.Address, c.Action))
		}
		if c.Action != "destroy" {
			if e, ok := byName[name]; ok && strings.HasPrefix(c.Address, "aws_instance.") {
				gr := evaluateAWSEC2Guardrails(p, def, e)
				switch gr.Status {
				case guardrailStatusBlocked:
					blocked = append(blocked, gr.Items...)
				case guardrailStatusWarning:
					warnings = append(warnings, gr.Items...)
				}
			}
		}
	}
	if len(blocked) > 0 {
		return GuardrailCheck{Status: guardrailStatusBlocked, Items: blocked}
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

// ------------------------------------------------------------------ Input & Defaults Helpers

type ec2InputReq struct {
	TargetID          int64                     `json:"target_id"`
	Name              string                    `json:"name"`
	InstanceType      string                    `json:"instance_type"`
	AMI               string                    `json:"ami"`
	SSHUser           string                    `json:"ssh_user"`
	VPCID             string                    `json:"vpc_id"`
	SubnetID          string                    `json:"subnet_id"`
	ExistingSGIDs     []string                  `json:"existing_sg_ids"`
	IngressRules      []store.AWSEC2IngressRule `json:"ingress_rules"`
	RootVolumeGB      int                       `json:"root_volume_gb"`
	AssociatePublicIP *bool                     `json:"associate_public_ip"`
	AllocateEIP       *bool                     `json:"allocate_eip"`
	Tags              map[string]string         `json:"tags"`
	GroupIDs          []int64                   `json:"group_ids"`
	AutoConfigure     bool                      `json:"auto_configure"`
}

func applyAWSDefaultsToReq(req *ec2InputReq, def tf.AWSDefaults) {
	if strings.TrimSpace(req.VPCID) == "" && def.DefaultVPCID != "" {
		req.VPCID = def.DefaultVPCID
	}
	if strings.TrimSpace(req.SubnetID) == "" && def.DefaultSubnetID != "" {
		req.SubnetID = def.DefaultSubnetID
	}
	if len(req.ExistingSGIDs) == 0 && len(req.IngressRules) == 0 && def.DefaultSGID != "" {
		req.ExistingSGIDs = []string{def.DefaultSGID}
	}
	if strings.TrimSpace(req.InstanceType) == "" && def.DefaultInstanceType != "" {
		req.InstanceType = def.DefaultInstanceType
	}
	if len(def.DefaultTags) > 0 {
		merged := map[string]string{}
		for k, v := range def.DefaultTags {
			merged[k] = v
		}
		for k, v := range req.Tags {
			merged[k] = v
		}
		req.Tags = merged
	}
}

func sshUserFromAWSDiscovery(t store.ProviderTarget, amiID string) string {
	if t.DiscoveryJSON == "" || amiID == "" {
		return ""
	}
	var d tf.AWSDiscovery
	if json.Unmarshal([]byte(t.DiscoveryJSON), &d) != nil {
		return ""
	}
	for _, a := range d.AMIs {
		if a.ID == amiID {
			return firstNonEmpty(a.SSHUser, tf.GuessAWSSSHUser(a.Name))
		}
	}
	return ""
}

func parseAndCheckEC2Input(req ec2InputReq, t store.ProviderTarget) (store.AWSEC2, error) {
	applyAWSDefaultsToReq(&req, decodeAWSDefaults(t))
	sshUser := strings.TrimSpace(req.SSHUser)
	if sshUser == "" {
		sshUser = firstNonEmpty(sshUserFromAWSDiscovery(t, strings.TrimSpace(req.AMI)), "ubuntu")
	}
	assocPub := true
	if req.AssociatePublicIP != nil {
		assocPub = *req.AssociatePublicIP
	}
	allocEIP := req.AllocateEIP != nil && *req.AllocateEIP

	tfRules := make([]tf.EC2IngressRule, 0, len(req.IngressRules))
	for _, r := range req.IngressRules {
		tfRules = append(tfRules, tf.EC2IngressRule{
			Port:        r.Port,
			Protocol:    r.Protocol,
			CIDR:        r.CIDR,
			Description: r.Description,
		})
	}
	clean, err := tf.ValidateEC2Input(tf.EC2Input{
		Name:              req.Name,
		InstanceType:      req.InstanceType,
		AMI:               req.AMI,
		SSHUser:           sshUser,
		VPCID:             req.VPCID,
		SubnetID:          req.SubnetID,
		ExistingSGIDs:     req.ExistingSGIDs,
		IngressRules:      tfRules,
		RootVolumeGB:      req.RootVolumeGB,
		AssociatePublicIP: assocPub,
		AllocateEIP:       allocEIP,
		Tags:              req.Tags,
	})
	if err != nil {
		return store.AWSEC2{}, err
	}
	storeRules := make([]store.AWSEC2IngressRule, 0, len(clean.IngressRules))
	for _, r := range clean.IngressRules {
		storeRules = append(storeRules, store.AWSEC2IngressRule{
			Port:        r.Port,
			Protocol:    r.Protocol,
			CIDR:        r.CIDR,
			Description: r.Description,
		})
	}
	return store.AWSEC2{
		TargetID:     t.ID,
		Name:         clean.Name,
		InstanceType: clean.InstanceType,
		AMI:          clean.AMI,
		SSHUser:      clean.SSHUser,
		VPCID:        clean.VPCID,
		SubnetID:     clean.SubnetID,
		Extra: store.AWSEC2Extra{
			ExistingSGIDs:     clean.ExistingSGIDs,
			IngressRules:      storeRules,
			RootVolumeGB:      clean.RootVolumeGB,
			AssociatePublicIP: clean.AssociatePublicIP,
			AllocateEIP:       clean.AllocateEIP,
			Tags:              clean.Tags,
			GroupIDs:          req.GroupIDs,
			AutoConfigure:     req.AutoConfigure,
		},
	}, nil
}

// ------------------------------------------------------------------ Handlers

type awsEC2View struct {
	store.AWSEC2
	TargetName string   `json:"target_name,omitempty"`
	Region     string   `json:"region,omitempty"`
	HostName   string   `json:"host_name,omitempty"`
	HostStatus string   `json:"host_status,omitempty"`
	Groups     []string `json:"groups"`
	RealStatus string   `json:"real_status,omitempty"`
	Status     string   `json:"status"` // running, stopped, pending, will_be_created, will_change, will_be_removed, unknown
}

type awsTargetSummary struct {
	ID            int64            `json:"id"`
	Name          string           `json:"name"`
	Region        string           `json:"region"`
	Configured    bool             `json:"configured"`
	IsDefault     bool             `json:"is_default"`
	HasPending    bool             `json:"has_pending"`
	HasApplied    bool             `json:"has_applied"`
	InstanceCount int              `json:"instance_count"`
	Discovery     *tf.AWSDiscovery `json:"discovery,omitempty"`
	Defaults      tf.AWSDefaults   `json:"defaults"`
	Drift         *driftReport     `json:"drift,omitempty"`
}

func (s *Server) listAWSEC2(w http.ResponseWriter, _ *http.Request, me store.User) {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return
	}
	awsTargets, err := store.ListProviderTargets(s.db, tf.ProviderAWS)
	if err != nil {
		serverError(w, "list AWS targets", err)
		return
	}
	list, err := store.ListAWSEC2(s.db)
	if err != nil {
		serverError(w, "list AWS EC2 instances", err)
		return
	}
	if sc.scoped {
		filtered := list[:0]
		for _, e := range list {
			if sc.canAWSEC2(e, ActionView) {
				filtered = append(filtered, e)
			}
		}
		list = filtered
	}

	hosts, _ := store.ListHosts(s.db)
	hostByID := map[int64]store.Host{}
	for _, h := range hosts {
		hostByID[h.ID] = h
	}
	groups, _ := store.ListGroups(s.db)
	groupName := map[int64]string{}
	for _, g := range groups {
		groupName[g.ID] = g.Name
	}

	targetMap := map[int64]store.ProviderTarget{}
	regionMap := map[int64]string{}
	idsByTarget := map[int64][]string{}
	for _, t := range awsTargets {
		targetMap[t.ID] = t
		var cfg tf.AWSTargetConfig
		_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
		regionMap[t.ID] = cfg.Region
	}
	for _, e := range list {
		if e.InstanceID != "" {
			idsByTarget[e.TargetID] = append(idsByTarget[e.TargetID], e.InstanceID)
		}
	}

	liveByID := map[string]tf.EC2LiveState{}
	for tid, ids := range idsByTarget {
		if client, _, _, ok, _ := s.awsClientForTarget(tid); ok && client != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if states, serr := client.DescribeInstanceStates(ctx, ids); serr == nil {
				for k, v := range states {
					liveByID[k] = v
				}
			}
			cancel()
		}
	}

	views := make([]awsEC2View, len(list))
	hasPending := false
	pendingByTarget := map[int64]bool{}
	appliedByTarget := map[int64]bool{}
	countByTarget := map[int64]int{}
	for i, e := range list {
		countByTarget[e.TargetID]++
		if e.HasPendingChange() {
			hasPending = true
			pendingByTarget[e.TargetID] = true
		}
		if e.AppliedAt > 0 {
			appliedByTarget[e.TargetID] = true
		}
		live := liveByID[e.InstanceID]
		realStatus := live.State
		st := "unknown"
		switch {
		case e.AppliedAt == 0:
			st = "will_be_created"
		case e.PendingDelete:
			st = "will_be_removed"
		case e.SpecString() != e.AppliedSpec:
			st = "will_change"
		case realStatus == "running":
			st = "running"
		case realStatus == "stopped" || realStatus == "stopping":
			st = "stopped"
		case realStatus != "":
			st = "pending"
		}
		var gnames []string
		for _, gid := range e.Extra.GroupIDs {
			if n := groupName[gid]; n != "" {
				gnames = append(gnames, n)
			}
		}
		if gnames == nil {
			gnames = []string{}
		}
		v := awsEC2View{
			AWSEC2:     e,
			TargetName: targetMap[e.TargetID].Name,
			Region:     regionMap[e.TargetID],
			Groups:     gnames,
			RealStatus: realStatus,
			Status:     st,
		}
		if h, ok := hostByID[e.HostID]; ok {
			v.HostName, v.HostStatus = h.Name, h.Status
		}
		views[i] = v
	}

	anyConfigured := false
	targetSummaries := make([]awsTargetSummary, len(awsTargets))
	for i, t := range awsTargets {
		_, configured := s.providerTargetConfigured(t)
		if configured {
			anyConfigured = true
		}
		var disc *tf.AWSDiscovery
		if t.DiscoveryJSON != "" {
			var d tf.AWSDiscovery
			if json.Unmarshal([]byte(t.DiscoveryJSON), &d) == nil {
				disc = &d
			}
		}
		targetSummaries[i] = awsTargetSummary{
			ID:            t.ID,
			Name:          t.Name,
			Region:        regionMap[t.ID],
			Configured:    configured,
			IsDefault:     t.IsDefault,
			HasPending:    pendingByTarget[t.ID],
			HasApplied:    appliedByTarget[t.ID],
			InstanceCount: countByTarget[t.ID],
			Discovery:     disc,
			Defaults:      decodeAWSDefaults(t),
			Drift:         s.getLastAWSDrift(t.ID),
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"configured":  anyConfigured,
		"terraform":   s.terraformStatusMap(),
		"targets":     targetSummaries,
		"instances":   views,
		"has_pending": hasPending,
		"drift":       s.allAWSTargetDrifts(),
	})
}

func (s *Server) previewAWSEC2(w http.ResponseWriter, r *http.Request, _ store.User) {
	var req ec2InputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	_, t, hasTarget, err := s.resolveAWSTarget(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve AWS target", err)
		return
	}
	var cfg tf.AWSTargetConfig
	if t.ConfigJSON != "" {
		_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
	}
	var e store.AWSEC2
	valid := true
	valMsg := ""
	if hasTarget {
		parsed, verr := parseAndCheckEC2Input(req, t)
		if verr != nil {
			valid = false
			valMsg = verr.Error()
		} else {
			e = parsed
		}
	} else {
		valid = false
		valMsg = "Configure an AWS target in Targets / Providers first."
	}
	if !valid {
		applyAWSDefaultsToReq(&req, decodeAWSDefaults(t))
		e = store.AWSEC2{
			Name:         firstNonEmpty(strings.ToLower(strings.TrimSpace(req.Name)), "ec2-1"),
			InstanceType: firstNonEmpty(strings.ToLower(strings.TrimSpace(req.InstanceType)), "t3.micro"),
			AMI:          firstNonEmpty(strings.TrimSpace(req.AMI), "ami-0123456789abcdef0"),
			SSHUser:      firstNonEmpty(strings.TrimSpace(req.SSHUser), "ubuntu"),
			VPCID:        strings.TrimSpace(req.VPCID),
			SubnetID:     firstNonEmpty(strings.TrimSpace(req.SubnetID), "subnet-0123456789abcdef0"),
			Extra: store.AWSEC2Extra{
				ExistingSGIDs:     req.ExistingSGIDs,
				IngressRules:      req.IngressRules,
				RootVolumeGB:      maxInt(req.RootVolumeGB, 20),
				AssociatePublicIP: req.AssociatePublicIP == nil || *req.AssociatePublicIP,
				AllocateEIP:       req.AllocateEIP != nil && *req.AllocateEIP,
				Tags:              req.Tags,
			},
		}
	}
	policy, _ := s.loadGuardrailPolicy()
	gr := evaluateAWSEC2Guardrails(policy, decodeAWSDefaults(t), e)
	hcl, tfvars := tf.RenderEC2Preview(firstNonEmpty(e.Name, "ec2-1"), firstNonEmpty(cfg.Region, "us-east-1"), toEC2Spec(e))
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":            valid,
		"validation_error": valMsg,
		"hcl":              hcl,
		"tfvars":           tfvars,
		"guardrails":       gr,
	})
}

func (s *Server) createAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	var req ec2InputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	targetID, t, hasTarget, err := s.resolveAWSTarget(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			s.failHost(w, r, me, "aws.ec2.create", "ec2", http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve AWS target", err)
		return
	}
	if !hasTarget {
		s.failHost(w, r, me, "aws.ec2.create", "ec2", http.StatusBadRequest, "Configure an AWS target in Targets / Providers first.")
		return
	}
	e, err := parseAndCheckEC2Input(req, t)
	if err != nil {
		s.failHost(w, r, me, "aws.ec2.create", "ec2 "+strings.TrimSpace(req.Name), http.StatusBadRequest, err.Error())
		return
	}
	targetLabel := "ec2 " + e.Name
	policy, _ := s.loadGuardrailPolicy()
	if gr := evaluateAWSEC2Guardrails(policy, decodeAWSDefaults(t), e); gr.Status == guardrailStatusBlocked {
		s.failHost(w, r, me, "aws.ec2.create", targetLabel, http.StatusBadRequest, strings.Join(gr.Items, "; "))
		return
	}
	saved, err := store.CreateAWSEC2(s.db, e, s.now())
	if errors.Is(err, store.ErrAWSEC2NameTaken) {
		s.failHost(w, r, me, "aws.ec2.create", targetLabel, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create EC2 instance", err)
		return
	}
	s.clearPendingAWSPlan(targetID)
	s.record(r, me, "aws.ec2.create", targetLabel, store.ResultOK, fmt.Sprintf("%s (%d GB gp3)", saved.InstanceType, saved.Extra.RootVolumeGB))
	writeJSON(w, http.StatusCreated, map[string]any{"instance": saved})
}

func (s *Server) loadAWSEC2Param(w http.ResponseWriter, r *http.Request) (store.AWSEC2, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such EC2 instance.")
		return store.AWSEC2{}, false
	}
	e, err := store.GetAWSEC2(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such EC2 instance.")
		return store.AWSEC2{}, false
	}
	if err != nil {
		serverError(w, "read EC2 instance", err)
		return store.AWSEC2{}, false
	}
	return e, true
}

func (s *Server) editAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	existing, ok := s.loadAWSEC2Param(w, r)
	if !ok {
		return
	}
	targetLabel := "ec2 " + existing.Name
	if existing.PendingDelete {
		s.failHost(w, r, me, "aws.ec2.edit", targetLabel, http.StatusConflict, "This EC2 instance is marked for removal. Cancel removal first.")
		return
	}
	var req ec2InputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	req.Name = existing.Name
	t, err := store.GetProviderTarget(s.db, existing.TargetID)
	if err != nil {
		serverError(w, "read AWS target", err)
		return
	}
	updated, err := parseAndCheckEC2Input(req, t)
	if err != nil {
		s.failHost(w, r, me, "aws.ec2.edit", targetLabel, http.StatusBadRequest, err.Error())
		return
	}
	updated.ID = existing.ID
	policy, _ := s.loadGuardrailPolicy()
	if gr := evaluateAWSEC2Guardrails(policy, decodeAWSDefaults(t), updated); gr.Status == guardrailStatusBlocked {
		s.failHost(w, r, me, "aws.ec2.edit", targetLabel, http.StatusBadRequest, strings.Join(gr.Items, "; "))
		return
	}
	if err := store.UpdateAWSEC2(s.db, updated, s.now()); err != nil {
		serverError(w, "update EC2 instance", err)
		return
	}
	s.clearPendingAWSPlan(existing.TargetID)
	s.record(r, me, "aws.ec2.edit", targetLabel, store.ResultOK, fmt.Sprintf("%s (%d GB gp3)", updated.InstanceType, updated.Extra.RootVolumeGB))
	saved, _ := store.GetAWSEC2(s.db, existing.ID)
	writeJSON(w, http.StatusOK, map[string]any{"instance": saved})
}

func (s *Server) removeAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	e, ok := s.loadAWSEC2Param(w, r)
	if !ok {
		return
	}
	targetLabel := "ec2 " + e.Name
	if e.AppliedAt == 0 {
		if err := store.DeleteAWSEC2(s.db, e.ID); err != nil {
			serverError(w, "discard EC2 instance", err)
			return
		}
		s.clearPendingAWSPlan(e.TargetID)
		s.record(r, me, "aws.ec2.remove", targetLabel, store.ResultOK, "discarded before apply")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := store.SetAWSEC2PendingDelete(s.db, e.ID, true); err != nil {
		serverError(w, "mark EC2 instance for removal", err)
		return
	}
	s.clearPendingAWSPlan(e.TargetID)
	s.record(r, me, "aws.ec2.remove", targetLabel, store.ResultOK, "marked for destroy on next apply")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) cancelAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	e, ok := s.loadAWSEC2Param(w, r)
	if !ok {
		return
	}
	targetLabel := "ec2 " + e.Name
	if e.AppliedAt == 0 {
		s.failHost(w, r, me, "aws.ec2.cancel", targetLabel, http.StatusBadRequest, "This EC2 instance has not been created yet; discard it to remove.")
		return
	}
	if err := store.RevertAWSEC2(s.db, e.ID, s.now()); err != nil {
		serverError(w, "revert EC2 instance", err)
		return
	}
	s.clearPendingAWSPlan(e.TargetID)
	s.record(r, me, "aws.ec2.cancel", targetLabel, store.ResultOK, "reverted unapplied changes")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) planAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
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
	targetID, err := s.resolveAWSTargetIDParam(r, req.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "Configure an AWS target in Targets / Providers first.")
			return
		}
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve AWS target", err)
		return
	}
	t, err := store.GetProviderTarget(s.db, targetID)
	if err != nil {
		serverError(w, "read AWS target", err)
		return
	}
	if _, configured := s.providerTargetConfigured(t); !configured {
		writeError(w, http.StatusBadRequest, "Configure this AWS target's credentials first.")
		return
	}
	rt := s.awsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this AWS EC2 workspace. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "aws.ec2.plan", "aws:"+t.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "AWS EC2 plan canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	snap, err := s.generateAWSForTarget(targetID)
	if err != nil {
		serverError(w, "write AWS EC2 Terraform files", err)
		return
	}
	runner := s.awsRunnerForTarget(targetID)
	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "aws-")
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}

	list, _ := store.ListAWSEC2ByTarget(s.db, targetID)
	policy, _ := s.loadGuardrailPolicy()
	gr := evaluateAWSTerraformGuardrails(policy, decodeAWSDefaults(t), plan, list)
	actions := map[string]string{}
	for _, c := range plan.Changes {
		if strings.HasPrefix(c.Address, "aws_instance.") {
			actions[tf.MachineName(c.Address)] = c.Action
		}
	}
	summary := tf.PlainSummary(plan)
	applicable := len(plan.Changes) > 0 && gr.Status != guardrailStatusBlocked

	if !applicable {
		_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir
		s.clearPendingAWSPlan(targetID)
	} else {
		s.setPendingAWSPlan(targetID, &savedPlan{
			ID: plan.ID, TargetID: targetID, File: planPath, Created: plan.Created,
			Snapshot: snap, Summary: summary, PlanSummary: plan.Summary, Actions: actions, Guardrails: gr,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":        targetID,
		"target_name":      t.Name,
		"plan":             plan,
		"plain_summary":    summary,
		"changes":          toChangeViews(plan.Changes),
		"guardrails":       gr,
		"applicable":       applicable,
		"requires_confirm": plan.Summary.Destroy > 0 || plan.Summary.Replace > 0,
		"commands":         cmds,
	})
}

func (s *Server) applyAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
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
		targetID = s.findPendingAWSPlanTarget(planID)
	}
	if targetID == 0 {
		targetID, _, _, _ = s.resolveAWSTarget(0)
	}

	rt := s.awsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this AWS EC2 workspace. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	targetName := s.providerTargetLabel(targetID)
	ackWarnings := cleanAckWarnings(req.AcknowledgedWarnings)
	if gr, ok := s.pendingAWSGuardrails(targetID, planID); ok {
		if gr.Status == guardrailStatusBlocked {
			s.failHost(w, r, me, "aws.ec2.apply", "ec2", http.StatusBadRequest, strings.Join(gr.Items, "; "))
			return
		}
		if gr.Status == guardrailStatusWarning && len(ackWarnings) == 0 {
			s.failHost(w, r, me, "aws.ec2.apply", "ec2", http.StatusBadRequest, "Confirm the guardrail warnings before applying this EC2 plan.")
			return
		}
	}
	if sum, ok := s.pendingAWSPlanSummary(targetID, planID); ok && (sum.Destroy > 0 || sum.Replace > 0) {
		if cerr := checkTypedConfirmation(req.ConfirmTarget, targetName, "Terraform EC2 apply includes destroy or replace actions"); cerr != nil {
			s.failHost(w, r, me, "aws.ec2.apply", "ec2", http.StatusBadRequest, cerr.Error())
			return
		}
	}
	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "aws.ec2.apply", "aws:"+targetName, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "AWS EC2 apply canceled while waiting for worker slot.")
		return
	}
	tfUnlocked := false
	releaseTF := func() {
		if !tfUnlocked {
			tfUnlocked = true
			tfUnlock()
		}
	}
	defer releaseTF()

	snap, err := s.generateAWSForTarget(targetID)
	if err != nil {
		serverError(w, "write AWS EC2 Terraform files", err)
		return
	}
	plan, refusal := s.takePendingAWSPlan(targetID, planID, snap)
	if refusal != "" {
		s.failHost(w, r, me, "aws.ec2.apply", "ec2", http.StatusConflict, refusal)
		return
	}
	defer os.Remove(plan.File)

	runner := s.awsRunnerForTarget(targetID)
	if _, berr := tf.BackupState(runner.Dir, time.Now()); berr != nil {
		slog.Error("backup aws ec2 state", "err", berr)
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

	runID := s.startPersistedRun(me, "aws", "aws.ec2.apply", targetName, store.RunTargetMeta{
		Endpoint:   "/api/aws/ec2/apply",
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
		s.finishPersistedRun(runID, store.RunStatusFailed, nil, firstLine(msg), logBuf.String())
		s.record(r, me, "aws.ec2.apply", "ec2", store.ResultFailed, firstLine(msg))
		s.notify(telegramAlert{
			Severity: "critical",
			Title:    "AWS EC2 apply failed (" + targetName + ")",
			Detail:   firstLine(msg),
			LinkHash: "#/machines?tab=aws",
		})
		out.result(applyOutcome{RunID: runID, Error: msg})
		out.finish(errors.New(msg))
		return
	}

	stateMap := map[string]tf.StateEC2Instance{}
	if showRes, serr := run.Output(runner.ShowStateCmd(), 2*time.Minute); serr == nil && showRes.Exit == 0 {
		if parsed, perr := tf.ParseAWSState([]byte(showRes.Stdout)); perr == nil {
			stateMap = parsed
		}
	}
	releaseTF()

	res := applyOutcome{
		Created: []string{}, Updated: []string{}, Replaced: []string{}, Destroyed: []string{},
		HostsAdded: []string{}, Configured: []string{}, Warnings: []string{},
	}
	now := s.now()
	list, _ := store.ListAWSEC2ByTarget(s.db, targetID)
	for _, e := range list {
		stInst, inState := stateMap[e.Name]
		if e.PendingDelete && !inState {
			if e.HostID > 0 {
				if h, err := store.GetHost(s.db, e.HostID); err == nil {
					_ = s.remote.Forget(remote.Target{Address: h.Address, Port: h.Port, User: h.User})
					_ = store.DeleteHost(s.db, h.ID)
				}
			}
			_ = store.DeleteAWSEC2(s.db, e.ID)
			res.Destroyed = append(res.Destroyed, e.Name)
			continue
		}
		if !inState {
			continue
		}
		switch plan.Actions[e.Name] {
		case "create":
			res.Created = append(res.Created, e.Name)
		case "update":
			res.Updated = append(res.Updated, e.Name)
		case "replace":
			res.Replaced = append(res.Replaced, e.Name)
		}
		ip := firstNonEmpty(stInst.PublicIP, stInst.PrivateIP, e.IPResolved)
		_ = store.MarkAWSEC2Applied(s.db, e.ID, stInst.ID, stInst.RootVolumeID, ip, e.SpecString(), now)

		if e.HostID == 0 && ip != "" {
			host, warn := s.enrollAWSEC2Host(e, ip, out)
			if warn != "" {
				res.Warnings = append(res.Warnings, warn)
			}
			if host.ID > 0 {
				res.HostsAdded = append(res.HostsAdded, host.Name)
				if e.Extra.AutoConfigure && host.Status == remote.StatusOnline {
					if ok, cw := s.autoConfigureHost(r, me, host, out); ok {
						res.Configured = append(res.Configured, host.Name)
					} else if cw != "" {
						res.Warnings = append(res.Warnings, cw)
					}
				}
			}
		} else if e.HostID == 0 {
			res.Warnings = append(res.Warnings, e.Name+" was created, but no IP address was returned in Terraform state yet.")
		}
	}
	s.setLastAWSDrift(targetID, nil)

	detail := plan.Summary
	if len(ackWarnings) > 0 {
		detail += " [acknowledged: " + strings.Join(ackWarnings, "; ") + "]"
	}
	s.record(r, me, "aws.ec2.apply", "ec2", store.ResultOK, detail)
	res.RunID = runID
	s.finishPersistedRun(runID, store.RunStatusOK, nil, detail, logBuf.String())
	out.result(res)
	out.finish(nil)
}

func (s *Server) targetForAWSEC2(e store.AWSEC2, ip string) remote.Target {
	if s.hostTarget != nil {
		return s.hostTarget(store.Machine{Name: e.Name, Extra: store.MachineExtra{SSHUser: e.SSHUser}}, ip)
	}
	return remote.Target{Address: ip, Port: 22, User: firstNonEmpty(e.SSHUser, "ubuntu")}
}

func (s *Server) enrollAWSEC2Host(e store.AWSEC2, ip string, out *sseWriter) (store.Host, string) {
	t := s.targetForAWSEC2(e, ip)
	_, _ = fmt.Fprintf(out, "\nWaiting for SSH on EC2 %s (%s:%d)…\n", e.Name, t.Address, t.Port)
	now := time.Now()
	er, err := s.waitEnrollSSH(t)
	var host store.Host
	var warn string
	if err != nil {
		p := remote.Classify(err)
		warn = fmt.Sprintf("%s was created, but SSH did not answer yet (%s). It was added as a host anyway.", e.Name, p.Message)
		host, err = store.CreateHost(s.db, store.Host{
			Name: e.Name, Address: t.Address, Port: t.Port, User: t.User,
			SudoOK: true, Status: p.Status, StatusDetail: p.Message, StatusAt: now.Unix(),
		}, now)
	} else {
		factsJSON, _ := json.Marshal(er.Facts)
		healthJSON, _ := mergeHealth(er.Health, "", now)
		host, err = store.CreateHost(s.db, store.Host{
			Name: e.Name, Address: t.Address, Port: t.Port, User: t.User,
			SudoOK: er.SudoOK || t.User == "root", Status: remote.StatusOnline, StatusAt: now.Unix(),
			HostKeyFP: er.HostKeyFP, FactsJSON: string(factsJSON), FactsAt: now.Unix(),
			HealthJSON: healthJSON, HealthAt: now.Unix(), LastSeen: now.Unix(),
		}, now)
	}
	if err != nil {
		return store.Host{}, fmt.Sprintf("Could not add EC2 %s as a host: %s", e.Name, err.Error())
	}
	_ = store.SetAWSEC2Host(s.db, e.ID, host.ID, t.Address)
	for _, gid := range e.Extra.GroupIDs {
		_ = store.ChangeGroupHosts(s.db, gid, []int64{host.ID}, nil)
	}
	_, _ = fmt.Fprintf(out, "Added %s (%s) as a host.\n", host.Name, host.Address)
	return host, warn
}

func (s *Server) driftAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return
	}
	if sc.scoped {
		writeError(w, http.StatusForbidden, "Scoped users cannot run global AWS drift checks.")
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
	targetID, err := s.resolveAWSTargetIDParam(r, req.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "Configure an AWS target in Targets / Providers first.")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := store.GetProviderTarget(s.db, targetID)
	if err != nil {
		serverError(w, "read AWS target", err)
		return
	}
	if _, configured := s.providerTargetConfigured(t); !configured {
		writeError(w, http.StatusBadRequest, "Configure this AWS target's credentials first.")
		return
	}
	rt := s.awsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this AWS EC2 workspace.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "aws.ec2.drift", "aws:"+t.Name, me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "AWS EC2 drift check canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	if _, err := s.generateAWSForTarget(targetID); err != nil {
		serverError(w, "write AWS EC2 Terraform files", err)
		return
	}
	runner := s.awsRunnerForTarget(targetID)
	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "aws-drift-", "-refresh-only")
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}
	_ = os.Remove(planPath) // #nosec G703 -- planPath generated via os.CreateTemp inside runner.Dir

	items := make([]tf.DriftDetail, 0, len(plan.Drift))
	for _, c := range plan.Drift {
		dd := tf.ExplainDrift(c)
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
	s.setLastAWSDrift(targetID, &rep)
	writeJSON(w, http.StatusOK, map[string]any{"drift": rep, "commands": cmds})
}

func (s *Server) powerAWSEC2(w http.ResponseWriter, r *http.Request, me store.User, action string) {
	e, ok := s.loadAWSEC2Param(w, r)
	if !ok {
		return
	}
	if !s.requireAWSEC2Scope(w, me, e, ActionOperate) {
		return
	}
	targetLabel := "ec2 " + e.Name
	auditAction := "aws.ec2." + action
	if e.AppliedAt == 0 || e.InstanceID == "" {
		s.failHost(w, r, me, auditAction, targetLabel, http.StatusBadRequest, "Apply this EC2 instance first before controlling its power.")
		return
	}
	client, _, _, configured, err := s.awsClientForTarget(e.TargetID)
	if err != nil || !configured || client == nil {
		s.failHost(w, r, me, auditAction, targetLabel, http.StatusBadRequest, "Configure this AWS target's credentials first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	switch action {
	case "start":
		err = client.StartInstance(ctx, e.InstanceID)
	case "stop":
		err = client.StopInstance(ctx, e.InstanceID)
	case "reboot":
		err = client.RebootInstance(ctx, e.InstanceID)
	}
	if err != nil {
		s.failHost(w, r, me, auditAction, targetLabel, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	s.record(r, me, auditAction, targetLabel, store.ResultOK, e.InstanceID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "instance_id": e.InstanceID, "action": action})
}

func (s *Server) startAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	s.powerAWSEC2(w, r, me, "start")
}

func (s *Server) stopAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	s.powerAWSEC2(w, r, me, "stop")
}

func (s *Server) rebootAWSEC2(w http.ResponseWriter, r *http.Request, me store.User) {
	s.powerAWSEC2(w, r, me, "reboot")
}

func (s *Server) listAWSEC2Snapshots(w http.ResponseWriter, r *http.Request, me store.User) {
	e, ok := s.loadAWSEC2Param(w, r)
	if !ok {
		return
	}
	if !s.requireAWSEC2Scope(w, me, e, ActionView) {
		return
	}
	if e.VolumeID == "" {
		writeError(w, http.StatusBadRequest, "No root EBS volume ID recorded for this EC2 instance yet.")
		return
	}
	client, _, _, configured, err := s.awsClientForTarget(e.TargetID)
	if err != nil || !configured || client == nil {
		writeError(w, http.StatusBadRequest, "Configure this AWS target's credentials first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	snaps, err := client.ListVolumeSnapshots(ctx, e.VolumeID)
	if err != nil {
		writeError(w, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"volume_id": e.VolumeID, "snapshots": snaps})
}

func (s *Server) createAWSEC2Snapshot(w http.ResponseWriter, r *http.Request, me store.User) {
	e, ok := s.loadAWSEC2Param(w, r)
	if !ok {
		return
	}
	if !s.requireAWSEC2Scope(w, me, e, ActionOperate) {
		return
	}
	targetLabel := "ec2 " + e.Name
	if e.VolumeID == "" {
		s.failHost(w, r, me, "aws.snapshot.create", targetLabel, http.StatusBadRequest, "No root EBS volume ID recorded for this EC2 instance yet.")
		return
	}
	var req struct {
		Description string `json:"description"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	client, _, _, configured, err := s.awsClientForTarget(e.TargetID)
	if err != nil || !configured || client == nil {
		s.failHost(w, r, me, "aws.snapshot.create", targetLabel, http.StatusBadRequest, "Configure this AWS target's credentials first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	snapID, err := client.CreateVolumeSnapshot(ctx, e.VolumeID, req.Description, e.Name)
	if err != nil {
		s.failHost(w, r, me, "aws.snapshot.create", targetLabel, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	s.record(r, me, "aws.snapshot.create", targetLabel, store.ResultOK, snapID+" ("+e.VolumeID+")")
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "snapshot_id": snapID, "volume_id": e.VolumeID})
}

func (s *Server) deleteAWSEC2Snapshot(w http.ResponseWriter, r *http.Request, me store.User) {
	e, ok := s.loadAWSEC2Param(w, r)
	if !ok {
		return
	}
	snapID := strings.TrimSpace(r.PathValue("snap"))
	targetLabel := "ec2 " + e.Name
	client, _, _, configured, err := s.awsClientForTarget(e.TargetID)
	if err != nil || !configured || client == nil {
		s.failHost(w, r, me, "aws.snapshot.delete", targetLabel, http.StatusBadRequest, "Configure this AWS target's credentials first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := client.DeleteSnapshot(ctx, snapID); err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			s.failHost(w, r, me, "aws.snapshot.delete", targetLabel, http.StatusBadRequest, err.Error())
			return
		}
		s.failHost(w, r, me, "aws.snapshot.delete", targetLabel, http.StatusBadGateway, scrubSecrets(err.Error(), s.streamSecrets()))
		return
	}
	s.record(r, me, "aws.snapshot.delete", targetLabel, store.ResultOK, snapID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) exportAWSEC2Bundle(w http.ResponseWriter, r *http.Request, me store.User) {
	targetID, err := s.resolveAWSTargetIDParam(r, 0)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Configure an AWS target first.")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := store.GetProviderTarget(s.db, targetID)
	if err != nil {
		serverError(w, "read AWS target", err)
		return
	}
	var cfg tf.AWSTargetConfig
	_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
	list, err := store.ListAWSEC2ByTarget(s.db, targetID)
	if err != nil {
		serverError(w, "list EC2 instances", err)
		return
	}
	specs, _ := buildAWSEC2Specs(list)
	archive, err := tf.ExportAWSEC2Bundle(t.Name, cfg.Region, s.remote.PublicKey(), specs)
	if err != nil {
		serverError(w, "pack AWS EC2 export", err)
		return
	}
	fileName := fmt.Sprintf("aws-ec2-%s.zip", t.Name)
	s.record(r, me, "aws.ec2.export", "aws "+t.Name, store.ResultOK, fmt.Sprintf("%d bytes (.zip)", len(archive)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

func (s *Server) listAWSEC2Backups(w http.ResponseWriter, r *http.Request, _ store.User) {
	targetID, err := s.resolveAWSTargetIDParam(r, 0)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such AWS target.")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	list, err := tf.ListBackups(s.awsRunnerForTarget(targetID).Dir)
	if err != nil {
		serverError(w, "list AWS state backups", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target_id": targetID, "backups": list})
}

func (s *Server) previewAWSEC2Restore(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	targetID, err := s.resolveAWSTargetIDParam(r, req.TargetID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	runner := s.awsRunnerForTarget(targetID)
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
	rt := s.awsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this AWS EC2 workspace.")
		return
	}
	defer rt.tfMu.Unlock()

	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "aws.ec2.preview_restore", "aws:"+s.providerTargetLabel(targetID), me.Username, nil)
	if lerr != nil {
		writeError(w, http.StatusRequestTimeout, "AWS EC2 restore preview canceled while waiting for worker slot.")
		return
	}
	defer tfUnlock()

	if _, err := s.generateAWSForTarget(targetID); err != nil {
		serverError(w, "write AWS EC2 Terraform files", err)
		return
	}
	plan, planPath, cmds, status, msg, detail := s.runPlanWithRunner(runner, "aws-restore-", "-state="+backupPath)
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

func (s *Server) restoreAWSEC2Backup(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID int64 `json:"target_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	targetID, err := s.resolveAWSTargetIDParam(r, req.TargetID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bid := r.PathValue("id")
	if err := tf.CheckBackupID(bid); err != nil {
		s.failHost(w, r, me, "aws.ec2.restore", "aws state "+bid, http.StatusBadRequest, err.Error())
		return
	}
	rt := s.awsState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this AWS EC2 workspace.")
		return
	}
	defer rt.tfMu.Unlock()

	err = tf.RestoreBackup(s.awsRunnerForTarget(targetID).Dir, bid, s.now())
	if errors.Is(err, fs.ErrNotExist) {
		s.failHost(w, r, me, "aws.ec2.restore", "aws state "+bid, http.StatusNotFound, "There is no such state backup.")
		return
	}
	if err != nil {
		serverError(w, "restore AWS EC2 state backup", err)
		return
	}
	s.clearPendingAWSPlan(targetID)
	s.setLastAWSDrift(targetID, nil)
	s.record(r, me, "aws.ec2.restore", "aws state "+bid, store.ResultOK, "current state backed up before restore")
	w.WriteHeader(http.StatusNoContent)
}
