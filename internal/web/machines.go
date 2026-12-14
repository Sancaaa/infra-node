package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/ansible"
	"infra-node/internal/remote"
	"infra-node/internal/run"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Proxmox machines and Terraform plan/apply (IM7). Desired state lives in
// SQLite; Review changes generates terraform/ and runs `terraform plan -out`;
// Apply applies that exact saved plan once within 15 minutes (OD-04), then
// enrolls new containers as hosts and runs their groups' profile if ticked.

type savedPlan struct {
	ID          string
	TargetID    int64
	File        string
	Created     time.Time
	Snapshot    string
	Summary     string
	PlanSummary tf.Summary
	Actions     map[string]string // machine name -> create/update/replace/destroy
	Adopt       *store.Machine    // non-nil when this plan imports an unmanaged container (IM8)
	AdoptDNS    *store.DNSRecord  // non-nil when this plan imports an unmanaged Cloudflare DNS record (Stage 11)
	Guardrails  GuardrailCheck
}

func (s *Server) clearPendingPlan(targetID int64) {
	rt := s.targetState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil {
		_ = os.Remove(rt.pendingPlan.File)
		if rt.pendingPlan.Adopt != nil {
			tf.ClearImport(s.runnerForTarget(targetID).Dir)
		}
		rt.pendingPlan = nil
	}
}

func (s *Server) setPendingPlan(targetID int64, p *savedPlan) {
	p.TargetID = targetID
	rt := s.targetState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && rt.pendingPlan.File != p.File {
		_ = os.Remove(rt.pendingPlan.File)
		if rt.pendingPlan.Adopt != nil && p.Adopt == nil {
			tf.ClearImport(s.runnerForTarget(targetID).Dir)
		}
	}
	rt.pendingPlan = p
}

func (s *Server) findPendingPlanTarget(id string) int64 {
	if id == "" {
		return 0
	}
	s.targetsMu.Lock()
	ids := make([]int64, 0, len(s.targetRuntimes))
	for tid := range s.targetRuntimes {
		ids = append(ids, tid)
	}
	s.targetsMu.Unlock()
	for _, tid := range ids {
		rt := s.targetState(tid)
		rt.planMu.Lock()
		match := rt.pendingPlan != nil && rt.pendingPlan.ID == id
		rt.planMu.Unlock()
		if match {
			return tid
		}
	}
	return 0
}

func (s *Server) pendingAdoptFor(targetID int64, id string) *store.Machine {
	rt := s.targetState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && rt.pendingPlan.ID == id && rt.pendingPlan.Adopt != nil {
		cp := *rt.pendingPlan.Adopt
		return &cp
	}
	return nil
}

func (s *Server) pendingGuardrails(targetID int64, id string) (GuardrailCheck, bool) {
	rt := s.targetState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && id != "" && rt.pendingPlan.ID == id {
		return rt.pendingPlan.Guardrails, true
	}
	return GuardrailCheck{}, false
}

func (s *Server) pendingPlanSummary(targetID int64, id string) (tf.Summary, bool) {
	rt := s.targetState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan != nil && id != "" && rt.pendingPlan.ID == id {
		return rt.pendingPlan.PlanSummary, true
	}
	return tf.Summary{}, false
}

func (s *Server) proxmoxTargetLabel(targetID int64) string {
	if targetID > 0 {
		if t, err := store.GetProxmoxTarget(s.db, targetID); err == nil && strings.TrimSpace(t.Name) != "" {
			return t.Name
		}
	}
	return "default"
}

func (s *Server) requireMachineScope(w http.ResponseWriter, me store.User, m store.Machine, need Action) bool {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return false
	}
	if !sc.canMachine(m, need) {
		writeError(w, http.StatusForbidden, "Your access is limited to assigned groups.")
		return false
	}
	return true
}

func (s *Server) pendingUpdateMachines(targetID int64, id string) []store.Machine {
	rt := s.targetState(targetID)
	rt.planMu.Lock()
	var updateNames map[string]bool
	if rt.pendingPlan != nil && id != "" && rt.pendingPlan.ID == id {
		updateNames = map[string]bool{}
		for name, act := range rt.pendingPlan.Actions {
			if act == "update" {
				updateNames[name] = true
			}
		}
	}
	rt.planMu.Unlock()
	if len(updateNames) == 0 {
		return nil
	}
	machines, err := store.ListMachinesByTarget(s.db, targetID)
	if err != nil {
		return nil
	}
	var out []store.Machine
	for _, m := range machines {
		if updateNames[m.Name] && m.AppliedAt > 0 && m.VMID > 0 && !m.PendingDelete {
			out = append(out, m)
		}
	}
	return out
}

// takePendingPlan consumes the saved plan so it can only be applied once, within
// 15 minutes, and only if the desired machines have not changed since.
func (s *Server) takePendingPlan(targetID int64, id, currentSnapshot string) (*savedPlan, string) {
	rt := s.targetState(targetID)
	rt.planMu.Lock()
	defer rt.planMu.Unlock()
	if rt.pendingPlan == nil || id == "" || rt.pendingPlan.ID != id {
		return nil, "That plan is no longer available (it was already applied, replaced, or cleared). Review the changes again."
	}
	p := rt.pendingPlan
	rt.pendingPlan = nil
	runner := s.runnerForTarget(targetID)
	if time.Since(p.Created) > s.provision.planTTL {
		_ = os.Remove(p.File)
		if p.Adopt != nil {
			tf.ClearImport(runner.Dir)
		}
		return nil, "This plan is more than 15 minutes old. Review the changes again."
	}
	if p.Snapshot != currentSnapshot {
		_ = os.Remove(p.File)
		if p.Adopt != nil {
			tf.ClearImport(runner.Dir)
		}
		return nil, "The machines changed since this plan was made. Review the changes again."
	}
	return p, ""
}

// generateTerraformForTarget writes the four managed Terraform files for targetID
// from SQLite and returns a SHA-256 snapshot of that target's desired state.
func (s *Server) generateTerraformForTarget(targetID int64) (string, error) {
	return s.generateTerraformWithForTarget(targetID, nil)
}

// generateTerraformWithForTarget also includes one candidate machine during Adopt preview/apply.
func (s *Server) generateTerraformWithForTarget(targetID int64, extra *store.Machine) (string, error) {
	rt := s.targetState(targetID)
	rt.tfGenMu.Lock()
	defer rt.tfGenMu.Unlock()

	var endpoint, tokenID string
	var insecure bool
	if targetID > 0 {
		t, err := store.GetProxmoxTarget(s.db, targetID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		endpoint, tokenID, insecure = t.Endpoint, t.TokenID, t.Insecure
	}
	machines, err := store.ListMachinesByTarget(s.db, targetID)
	if err != nil {
		return "", err
	}
	if extra != nil {
		machines = append(machines, *extra)
	}

	lxcSpecs, vmSpecs, deletes := partitionMachines(machines)
	files, err := tf.Render(tf.Input{
		Endpoint: endpoint, TokenID: tokenID, Insecure: insecure,
		SSHPublicKey: s.remote.PublicKey(), Machines: lxcSpecs, VMs: vmSpecs,
	})
	if err != nil {
		return "", err
	}
	runner := s.runnerForTarget(targetID)
	if err := tf.Write(runner.Dir, files); err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(files["machines.auto.tfvars.json"] + "\ndelete:" + strings.Join(deletes, ",")))
	return hex.EncodeToString(h[:]), nil
}

func copyStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func toExtraNICSpecs(in []store.ExtraNIC) []tf.NICSpec {
	if len(in) == 0 {
		return []tf.NICSpec{}
	}
	out := make([]tf.NICSpec, 0, len(in))
	for _, n := range in {
		mode := strings.ToLower(strings.TrimSpace(n.IPMode))
		if mode == "" {
			mode = "dhcp"
		}
		out = append(out, tf.NICSpec{
			Bridge:  strings.TrimSpace(n.Bridge),
			VLANID:  n.VLANID,
			IPMode:  mode,
			IPCIDR:  strings.TrimSpace(n.IPCIDR),
			Gateway: strings.TrimSpace(n.Gateway),
		})
	}
	return out
}

func toLXCSpec(m store.Machine) tf.MachineSpec {
	nesting, keyctl, fuse := m.EffectiveFeatures()
	mps := make([]tf.MountPointSpec, 0, len(m.Extra.MountPoints))
	for _, mp := range m.Extra.MountPoints {
		mps = append(mps, tf.MountPointSpec{
			Volume:   strings.TrimSpace(mp.Volume),
			Size:     strings.ToUpper(strings.TrimSpace(mp.Size)),
			Path:     strings.TrimSpace(mp.Path),
			ReadOnly: mp.ReadOnly,
		})
	}
	return tf.MachineSpec{
		Node:        m.Node,
		PoolID:      strings.TrimSpace(m.Extra.PoolID),
		Cores:       m.Cores,
		Memory:      m.MemoryMB,
		Swap:        m.EffectiveSwapMB(),
		DiskGB:      m.DiskGB,
		Storage:     m.Storage,
		Bridge:      m.Bridge,
		VLANID:      m.Extra.VLANID,
		Template:    m.Template,
		OSType:      tf.InferOSType(m.Template),
		IPMode:      m.IPMode,
		IPCIDR:      m.IPCIDR,
		Gateway:     m.Gateway,
		DNSServers:  copyStringSlice(m.Extra.DNSServers),
		OnBoot:      m.EffectiveOnBoot(),
		Tags:        copyStringSlice(m.Extra.Tags),
		Features:    tf.FeaturesSpec{Nesting: nesting, Keyctl: keyctl, Fuse: fuse},
		MountPoints: mps,
		ExtraNICs:   toExtraNICSpecs(m.Extra.ExtraNICs),
	}
}

func toVMSpec(m store.Machine) tf.VMSpec {
	iface := m.Extra.DiskInterface
	if iface == "" {
		iface = "scsi0"
	}
	disks := make([]tf.DiskSpec, 0, len(m.Extra.ExtraDisks))
	for _, d := range m.Extra.ExtraDisks {
		disks = append(disks, tf.DiskSpec{
			Storage:   strings.TrimSpace(d.Storage),
			Interface: strings.TrimSpace(d.Interface),
			SizeGB:    d.SizeGB,
		})
	}
	return tf.VMSpec{
		Node:           m.Node,
		PoolID:         strings.TrimSpace(m.Extra.PoolID),
		Cores:          m.Cores,
		Memory:         m.MemoryMB,
		DiskGB:         m.DiskGB,
		Storage:        m.Storage,
		Bridge:         m.Bridge,
		VLANID:         m.Extra.VLANID,
		DiskInterface:  iface,
		VMSource:       m.Extra.VMSource,
		TemplateVMID:   m.Extra.TemplateVMID,
		CloudImage:     m.Extra.CloudImage,
		SSHUser:        m.EffectiveSSHUser(),
		IPMode:         m.IPMode,
		IPCIDR:         m.IPCIDR,
		Gateway:        m.Gateway,
		DNSServers:     copyStringSlice(m.Extra.DNSServers),
		OnBoot:         m.EffectiveOnBoot(),
		Tags:           copyStringSlice(m.Extra.Tags),
		AgentEnabled:   m.EffectiveAgentEnabled(),
		AgentTrim:      m.Extra.AgentTrim,
		SerialConsole:  m.Extra.SerialConsole,
		UserDataFileID: strings.TrimSpace(m.Extra.UserDataFileID),
		ExtraDisks:     disks,
		ExtraNICs:      toExtraNICSpecs(m.Extra.ExtraNICs),
	}
}

func partitionMachines(machines []store.Machine) (map[string]tf.MachineSpec, map[string]tf.VMSpec, []string) {
	lxcSpecs := map[string]tf.MachineSpec{}
	vmSpecs := map[string]tf.VMSpec{}
	var deletes []string
	for _, m := range machines {
		if m.PendingDelete {
			deletes = append(deletes, m.Name)
			continue
		}
		if m.EffectiveKind() == store.MachineKindVM {
			vmSpecs[m.Name] = toVMSpec(m)
		} else {
			lxcSpecs[m.Name] = toLXCSpec(m)
		}
	}
	return lxcSpecs, vmSpecs, deletes
}

// ------------------------------------------------------------------ machines

type machineView struct {
	store.Machine
	TargetName string   `json:"target_name,omitempty"`
	Groups     []string `json:"groups"`
	Status     string   `json:"status"`      // will_be_created, running, stopped, will_change, will_be_removed, unknown
	RealStatus string   `json:"real_status"` // not_created, running, stopped, unknown
	HostName   string   `json:"host_name,omitempty"`
	HostStatus string   `json:"host_status,omitempty"`
}

type machineTargetSummary struct {
	ID           int64                 `json:"id"`
	Name         string                `json:"name"`
	Endpoint     string                `json:"endpoint"`
	Configured   bool                  `json:"configured"`
	IsDefault    bool                  `json:"is_default"`
	HasPending   bool                  `json:"has_pending"`
	HasApplied   bool                  `json:"has_applied"`
	MachineCount int                   `json:"machine_count"`
	ProxmoxError string                `json:"proxmox_error,omitempty"`
	Drift        *driftReport          `json:"drift,omitempty"`
	Defaults     store.ProxmoxDefaults `json:"defaults"`
	Discovery    *tf.Discovery         `json:"discovery,omitempty"`
}

func (s *Server) listMachines(w http.ResponseWriter, r *http.Request, me store.User) {
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return
	}
	targetViews, err := s.listTargetViews()
	if err != nil {
		serverError(w, "read Proxmox targets", err)
		return
	}
	machines, err := store.ListMachines(s.db)
	if err != nil {
		serverError(w, "list machines", err)
		return
	}
	if sc.scoped {
		filtered := machines[:0]
		for _, m := range machines {
			if sc.canMachine(m, ActionView) {
				filtered = append(filtered, m)
			}
		}
		machines = filtered
	}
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
	groupNames := map[int64]string{}
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}
	hostByID := map[int64]store.Host{}
	for _, h := range hosts {
		hostByID[h.ID] = h
	}
	targetByID := map[int64]proxmoxTargetView{}
	for _, tv := range targetViews {
		targetByID[tv.ID] = tv
	}

	// Read live container and VM status from each Proxmox target for nodes that have applied machines.
	liveByKey := map[string]string{}
	clientsByTarget := map[int64]*tf.ProxmoxClient{}
	errByTarget := map[int64]string{}
	proxmoxErr := ""
	seenNode := map[string]bool{}
	for _, m := range machines {
		if m.AppliedAt == 0 {
			continue
		}
		kind := m.EffectiveKind()
		nodeKey := fmt.Sprintf("%d/%s/%s", m.TargetID, kind, m.Node)
		if seenNode[nodeKey] {
			continue
		}
		seenNode[nodeKey] = true

		client, ok := clientsByTarget[m.TargetID]
		if !ok {
			c, _, cfgOK, cerr := s.proxmoxClientForTarget(m.TargetID)
			if cerr == nil && cfgOK && c != nil {
				client = c
			}
			clientsByTarget[m.TargetID] = client
		}
		if client == nil {
			continue
		}

		if kind == store.MachineKindVM {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			vms, lerr := client.ListVMs(ctx, m.Node)
			cancel()
			if lerr != nil {
				if errByTarget[m.TargetID] == "" {
					errByTarget[m.TargetID] = lerr.Error()
				}
				if proxmoxErr == "" {
					proxmoxErr = lerr.Error()
				}
				continue
			}
			for _, vm := range vms {
				liveByKey[fmt.Sprintf("%d/vm/%s/%d", m.TargetID, m.Node, vm.VMID)] = vm.Status
			}
			continue
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		cts, lerr := client.ListContainers(ctx, m.Node)
		cancel()
		if lerr != nil {
			if errByTarget[m.TargetID] == "" {
				errByTarget[m.TargetID] = lerr.Error()
			}
			if proxmoxErr == "" {
				proxmoxErr = lerr.Error()
			}
			continue
		}
		for _, ct := range cts {
			liveByKey[fmt.Sprintf("%d/lxc/%s/%d", m.TargetID, m.Node, ct.VMID)] = ct.Status
		}
	}

	views := make([]machineView, len(machines))
	hasPending := false
	pendingByTarget := map[int64]bool{}
	appliedByTarget := map[int64]bool{}
	for i, m := range machines {
		if m.HasPendingChange() {
			hasPending = true
			pendingByTarget[m.TargetID] = true
		}
		if m.AppliedAt > 0 {
			appliedByTarget[m.TargetID] = true
		}
		v := machineView{
			Machine:    m,
			TargetName: targetByID[m.TargetID].Name,
			Groups:     []string{},
			RealStatus: "not_created",
		}
		for _, gid := range m.GroupIDs {
			if name, ok := groupNames[gid]; ok {
				v.Groups = append(v.Groups, name)
			}
		}
		if h, ok := hostByID[m.HostID]; ok {
			v.HostName, v.HostStatus = h.Name, h.Status
		}
		if m.AppliedAt > 0 {
			v.RealStatus = firstNonEmpty(liveByKey[fmt.Sprintf("%d/%s/%s/%d", m.TargetID, m.EffectiveKind(), m.Node, m.VMID)], "unknown")
		}
		switch {
		case m.AppliedAt == 0:
			v.Status = "will_be_created"
		case m.PendingDelete:
			v.Status = "will_be_removed"
		case m.SizeSpec() != m.AppliedSpec:
			v.Status = "will_change"
		case v.RealStatus == "running", v.RealStatus == "stopped":
			v.Status = v.RealStatus
		default:
			v.Status = "unknown"
		}
		views[i] = v
	}

	anyConfigured := false
	targetSummaries := make([]machineTargetSummary, len(targetViews))
	for i, tv := range targetViews {
		if tv.Configured {
			anyConfigured = true
		}
		targetSummaries[i] = machineTargetSummary{
			ID:           tv.ID,
			Name:         tv.Name,
			Endpoint:     tv.Endpoint,
			Configured:   tv.Configured,
			IsDefault:    tv.IsDefault,
			HasPending:   pendingByTarget[tv.ID],
			HasApplied:   appliedByTarget[tv.ID],
			MachineCount: tv.MachineCount,
			ProxmoxError: errByTarget[tv.ID],
			Drift:        s.getLastDrift(tv.ID),
			Defaults:     tv.Defaults,
			Discovery:    tv.Discovery,
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"machines":      views,
		"targets":       targetSummaries,
		"configured":    anyConfigured,
		"has_pending":   hasPending,
		"proxmox_error": proxmoxErr,
		"terraform":     s.terraformStatusMap(),
		"drift":         s.allTargetDrifts(),
	})
}

func (s *Server) loadMachine(w http.ResponseWriter, r *http.Request) (store.Machine, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "There is no such machine.")
		return store.Machine{}, false
	}
	m, err := store.GetMachine(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such machine.")
		return store.Machine{}, false
	}
	if err != nil {
		serverError(w, "read the machine", err)
		return store.Machine{}, false
	}
	return m, true
}

type machineInputReq struct {
	TargetID          int64                 `json:"target_id"`
	CustomBlueprintID int64                 `json:"custom_blueprint_id"`
	Kind              string                `json:"kind"`
	Name              string                `json:"name"`
	Node              string                `json:"node"`
	VMID              int                   `json:"vmid"`
	Cores             int                   `json:"cores"`
	MemoryMB          int                   `json:"memory_mb"`
	DiskGB            int                   `json:"disk_gb"`
	Storage           string                `json:"storage"`
	Bridge            string                `json:"bridge"`
	Template          string                `json:"template"`
	IPMode            string                `json:"ip_mode"`
	IPCIDR            string                `json:"ip_cidr"`
	Gateway           string                `json:"gateway"`
	AutoConfigure     bool                  `json:"auto_configure"`
	GroupIDs          []int64               `json:"group_ids"`
	Extra             *store.MachineExtra   `json:"extra"`
	Blueprint         string                `json:"blueprint"`
	PoolID            string                `json:"pool_id"`
	Tags              []string              `json:"tags"`
	OnBoot            *bool                 `json:"on_boot"`
	SwapMB            *int                  `json:"swap_mb"`
	Features          *store.LXCFeatures    `json:"features"`
	MountPoints       []store.LXCMountPoint `json:"mount_points"`
	InitialPassword   string                `json:"initial_password"`
	VMSource          string                `json:"vm_source"`
	TemplateVMID      int                   `json:"template_vm_id"`
	CloudImage        string                `json:"cloud_image"`
	SSHUser           string                `json:"ssh_user"`
	VLANID            int                   `json:"vlan_id"`
	DiskInterface     string                `json:"disk_interface"`
	DNSServers        []string              `json:"dns_servers"`
	ExtraDisks        []store.ExtraDisk     `json:"extra_disks"`
	ExtraNICs         []store.ExtraNIC      `json:"extra_nics"`
	AgentEnabled      *bool                 `json:"agent_enabled"`
	AgentTrim         bool                  `json:"agent_trim"`
	SerialConsole     bool                  `json:"serial_console"`
	UserDataFileID    string                `json:"user_data_file_id"`
	CloudInitPackages []string              `json:"cloud_init_packages"`
	UserData          string                `json:"user_data"`
}

func cleanExtraNICsInput(nics []store.ExtraNIC) ([]store.ExtraNIC, error) {
	if len(nics) == 0 {
		return nil, nil
	}
	out := make([]store.ExtraNIC, 0, len(nics))
	for _, n := range nics {
		bridge := strings.TrimSpace(n.Bridge)
		mode := strings.ToLower(strings.TrimSpace(n.IPMode))
		if mode == "" {
			mode = "dhcp"
		}
		cleanCIDR, _, cleanGW, err := tf.CheckIPConfig(mode, n.IPCIDR, n.Gateway)
		if err != nil {
			return nil, err
		}
		out = append(out, store.ExtraNIC{
			Bridge:  bridge,
			VLANID:  n.VLANID,
			IPMode:  mode,
			IPCIDR:  cleanCIDR,
			Gateway: cleanGW,
		})
	}
	return out, nil
}

func cleanMountPointsInput(mps []store.LXCMountPoint) ([]store.LXCMountPoint, error) {
	if len(mps) == 0 {
		return nil, nil
	}
	out := make([]store.LXCMountPoint, 0, len(mps))
	for _, mp := range mps {
		vol, sz, p, _, err := tf.CheckMountPoint(mp.Volume, mp.Size, mp.Path)
		if err != nil {
			return nil, err
		}
		out = append(out, store.LXCMountPoint{
			Volume:   vol,
			Size:     sz,
			Path:     p,
			ReadOnly: mp.ReadOnly,
		})
	}
	return out, nil
}

func cleanExtraDisksInput(disks []store.ExtraDisk) []store.ExtraDisk {
	if len(disks) == 0 {
		return nil
	}
	out := make([]store.ExtraDisk, 0, len(disks))
	for _, d := range disks {
		out = append(out, store.ExtraDisk{
			Storage:   strings.TrimSpace(d.Storage),
			Interface: strings.TrimSpace(d.Interface),
			SizeGB:    d.SizeGB,
		})
	}
	return out
}

func parseAndCheckMachineInput(req machineInputReq, defaultAdoptTemplate bool) (store.Machine, string, error) {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = store.MachineKindLXC
	}
	if kind != store.MachineKindLXC && kind != store.MachineKindVM {
		return store.Machine{}, "", tf.CheckError("Machine kind must be lxc or vm.")
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	node := strings.TrimSpace(req.Node)
	storage := strings.TrimSpace(req.Storage)
	bridge := strings.TrimSpace(req.Bridge)
	tmpl := strings.TrimSpace(req.Template)
	ipMode := strings.ToLower(strings.TrimSpace(req.IPMode))

	for _, err := range []error{
		tf.CheckMachineName(name),
		tf.CheckIdent(node, "Proxmox node"),
		tf.CheckMachineSize(req.Cores, req.MemoryMB, req.DiskGB),
		tf.CheckIdent(storage, "Proxmox storage"),
		tf.CheckIdent(bridge, "network bridge"),
	} {
		if err != nil {
			return store.Machine{}, "", err
		}
	}
	cleanCIDR, staticIP, cleanGW, err := tf.CheckIPConfig(ipMode, req.IPCIDR, req.Gateway)
	if err != nil {
		return store.Machine{}, "", err
	}

	var extra store.MachineExtra
	if req.Extra != nil {
		extra = *req.Extra
	}
	if extra.Blueprint == "" {
		extra.Blueprint = req.Blueprint
	}
	extra.Blueprint = strings.TrimSpace(extra.Blueprint)
	if extra.Blueprint != "" {
		if slug, ok := strings.CutPrefix(extra.Blueprint, "custom:"); ok {
			if err := tf.CheckMachineName(slug); err != nil {
				return store.Machine{}, "", tf.CheckError("Pick a valid blueprint.")
			}
		} else if err := tf.CheckIdent(extra.Blueprint, "blueprint"); err != nil {
			return store.Machine{}, "", err
		}
	}
	if extra.PoolID == "" {
		extra.PoolID = req.PoolID
	}
	extra.PoolID = strings.TrimSpace(extra.PoolID)
	if len(extra.Tags) == 0 {
		extra.Tags = req.Tags
	}
	cleanTags, err := tf.CheckTagsList(extra.Tags)
	if err != nil {
		return store.Machine{}, "", err
	}
	extra.Tags = cleanTags
	if extra.OnBoot == nil {
		extra.OnBoot = req.OnBoot
	}
	if extra.VLANID == 0 {
		extra.VLANID = req.VLANID
	}
	if len(extra.DNSServers) == 0 {
		extra.DNSServers = req.DNSServers
	}
	cleanDNS, err := tf.CheckDNSServers(extra.DNSServers)
	if err != nil {
		return store.Machine{}, "", err
	}
	extra.DNSServers = cleanDNS
	if len(extra.ExtraNICs) == 0 {
		extra.ExtraNICs = req.ExtraNICs
	}
	cleanNICs, err := cleanExtraNICsInput(extra.ExtraNICs)
	if err != nil {
		return store.Machine{}, "", err
	}
	extra.ExtraNICs = cleanNICs

	if kind == store.MachineKindLXC {
		if defaultAdoptTemplate && tmpl == "" {
			tmpl = "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst"
		}
		if extra.SwapMB == nil {
			extra.SwapMB = req.SwapMB
		}
		if extra.Features == nil {
			extra.Features = req.Features
		}
		if len(extra.MountPoints) == 0 {
			extra.MountPoints = req.MountPoints
		}
		cleanMPs, err := cleanMountPointsInput(extra.MountPoints)
		if err != nil {
			return store.Machine{}, "", err
		}
		if err := tf.CheckInitialPassword(req.InitialPassword); err != nil {
			return store.Machine{}, "", err
		}
		extra = store.MachineExtra{
			Blueprint:          extra.Blueprint,
			PoolID:             extra.PoolID,
			Tags:               extra.Tags,
			OnBoot:             extra.OnBoot,
			SwapMB:             extra.SwapMB,
			Features:           extra.Features,
			MountPoints:        cleanMPs,
			HasInitialPassword: req.InitialPassword != "",
			VLANID:             extra.VLANID,
			DNSServers:         extra.DNSServers,
			ExtraNICs:          extra.ExtraNICs,
		}
		tmp := store.Machine{
			Name: name, Kind: kind, Node: node, Cores: req.Cores, MemoryMB: req.MemoryMB, DiskGB: req.DiskGB,
			Storage: storage, Bridge: bridge, Template: tmpl, IPMode: ipMode, IPCIDR: cleanCIDR, Gateway: cleanGW, Extra: extra,
		}
		if err := tf.ValidateLXCSpec(name, toLXCSpec(tmp)); err != nil {
			return store.Machine{}, "", err
		}
	} else {
		if extra.VMSource == "" {
			extra.VMSource = req.VMSource
		}
		if extra.TemplateVMID == 0 {
			extra.TemplateVMID = req.TemplateVMID
		}
		if extra.CloudImage == "" {
			extra.CloudImage = req.CloudImage
		}
		if extra.SSHUser == "" {
			extra.SSHUser = req.SSHUser
		}
		if extra.DiskInterface == "" {
			extra.DiskInterface = req.DiskInterface
		}
		if len(extra.ExtraDisks) == 0 {
			extra.ExtraDisks = req.ExtraDisks
		}
		if extra.AgentEnabled == nil {
			extra.AgentEnabled = req.AgentEnabled
		}
		if !extra.AgentTrim {
			extra.AgentTrim = req.AgentTrim
		}
		if !extra.SerialConsole {
			extra.SerialConsole = req.SerialConsole
		}
		if extra.UserDataFileID == "" {
			extra.UserDataFileID = req.UserDataFileID
		}
		if len(extra.CloudInitPackages) == 0 {
			extra.CloudInitPackages = req.CloudInitPackages
		}
		if extra.UserData == "" {
			extra.UserData = req.UserData
		}
		extra.VMSource = strings.ToLower(strings.TrimSpace(extra.VMSource))
		extra.CloudImage = strings.TrimSpace(extra.CloudImage)
		extra.SSHUser = strings.TrimSpace(extra.SSHUser)
		extra.DiskInterface = strings.TrimSpace(extra.DiskInterface)
		if extra.DiskInterface == "" {
			extra.DiskInterface = "scsi0"
		}
		extra.UserDataFileID = strings.TrimSpace(extra.UserDataFileID)
		cleanPkgs, err := tf.CheckCloudInitPackages(extra.CloudInitPackages)
		if err != nil {
			return store.Machine{}, "", err
		}
		extra.CloudInitPackages = cleanPkgs
		if len(extra.UserData) > 16384 || strings.ContainsRune(extra.UserData, '\x00') {
			return store.Machine{}, "", tf.CheckError("Cloud-init user-data must be plain text under 16 KB.")
		}
		extra.ExtraDisks = cleanExtraDisksInput(extra.ExtraDisks)
		extra.SwapMB = nil
		extra.Features = nil
		extra.MountPoints = nil
		extra.HasInitialPassword = false

		tmp := store.Machine{
			Name: name, Kind: kind, Node: node, Cores: req.Cores, MemoryMB: req.MemoryMB, DiskGB: req.DiskGB,
			Storage: storage, Bridge: bridge, Template: tmpl, IPMode: ipMode, IPCIDR: cleanCIDR, Gateway: cleanGW, Extra: extra,
		}
		if err := tf.ValidateVMSpec(name, toVMSpec(tmp)); err != nil {
			return store.Machine{}, "", err
		}
		if extra.VMSource == "clone" {
			extra.CloudImage = ""
			tmpl = fmt.Sprintf("vm-template:%d", extra.TemplateVMID)
		} else {
			extra.TemplateVMID = 0
			tmpl = extra.CloudImage
		}
	}

	groupIDs := req.GroupIDs
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	return store.Machine{
		Name: name, Kind: kind, Node: node, VMID: req.VMID,
		Cores: req.Cores, MemoryMB: req.MemoryMB, DiskGB: req.DiskGB,
		Storage: storage, Bridge: bridge, Template: tmpl,
		IPMode: ipMode, IPCIDR: cleanCIDR, Gateway: cleanGW,
		AutoConfigure: req.AutoConfigure, GroupIDs: groupIDs, Extra: extra,
	}, staticIP, nil
}

func (s *Server) resolveTargetForMachineInput(reqTargetID int64) (int64, store.ProxmoxTarget, bool, error) {
	if reqTargetID > 0 {
		t, err := store.GetProxmoxTarget(s.db, reqTargetID)
		if errors.Is(err, store.ErrNotFound) {
			return 0, store.ProxmoxTarget{}, false, tf.CheckError("The selected Proxmox target does not exist.")
		}
		if err != nil {
			return 0, store.ProxmoxTarget{}, false, err
		}
		return t.ID, t, true, nil
	}
	t, err := store.GetDefaultProxmoxTarget(s.db)
	if errors.Is(err, store.ErrNotFound) {
		return 0, store.ProxmoxTarget{}, false, nil
	}
	if err != nil {
		return 0, store.ProxmoxTarget{}, false, err
	}
	return t.ID, t, true, nil
}

func applyTargetDefaultsToReq(req *machineInputReq, d store.ProxmoxDefaults) {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = store.MachineKindLXC
	}
	if strings.TrimSpace(req.Storage) == "" {
		if kind == store.MachineKindVM && d.DefaultVMStorage != "" {
			req.Storage = d.DefaultVMStorage
		} else if d.DefaultStorage != "" {
			req.Storage = d.DefaultStorage
		}
	}
	if strings.TrimSpace(req.Bridge) == "" && d.DefaultBridge != "" {
		req.Bridge = d.DefaultBridge
	}
	if strings.TrimSpace(req.PoolID) == "" && (req.Extra == nil || strings.TrimSpace(req.Extra.PoolID) == "") && d.DefaultPoolID != "" {
		req.PoolID = d.DefaultPoolID
	}
	if len(req.Tags) == 0 && (req.Extra == nil || len(req.Extra.Tags) == 0) && d.DefaultTags != "" {
		req.Tags = strings.FieldsFunc(d.DefaultTags, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
	}
	if len(req.DNSServers) == 0 && (req.Extra == nil || len(req.Extra.DNSServers) == 0) && d.DefaultDNS != "" {
		req.DNSServers = strings.FieldsFunc(d.DefaultDNS, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
	}
	if kind == store.MachineKindVM {
		if strings.TrimSpace(req.SSHUser) == "" && (req.Extra == nil || strings.TrimSpace(req.Extra.SSHUser) == "") && d.DefaultSSHUser != "" {
			req.SSHUser = d.DefaultSSHUser
		}
	}
}

func buildPreviewMachineFallback(req machineInputReq) store.Machine {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != store.MachineKindVM {
		kind = store.MachineKindLXC
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		name = "machine-1"
	}
	node := firstNonEmpty(strings.TrimSpace(req.Node), "pve")
	storage := firstNonEmpty(strings.TrimSpace(req.Storage), "local-lvm")
	bridge := firstNonEmpty(strings.TrimSpace(req.Bridge), "vmbr0")
	cores := req.Cores
	if cores < 1 {
		cores = 2
	}
	mem := req.MemoryMB
	if mem < 128 {
		mem = 1024
	}
	disk := req.DiskGB
	if disk < 1 {
		disk = 8
	}
	ipMode := strings.ToLower(strings.TrimSpace(req.IPMode))
	if ipMode != "static" {
		ipMode = "dhcp"
	}
	var extra store.MachineExtra
	if req.Extra != nil {
		extra = *req.Extra
	}
	if extra.PoolID == "" {
		extra.PoolID = strings.TrimSpace(req.PoolID)
	}
	if len(extra.Tags) == 0 {
		extra.Tags = req.Tags
	}
	if extra.OnBoot == nil {
		extra.OnBoot = req.OnBoot
	}
	if extra.SwapMB == nil {
		extra.SwapMB = req.SwapMB
	}
	if extra.Features == nil {
		extra.Features = req.Features
	}
	if len(extra.MountPoints) == 0 {
		extra.MountPoints = req.MountPoints
	}
	if extra.VLANID == 0 {
		extra.VLANID = req.VLANID
	}
	if len(extra.DNSServers) == 0 {
		extra.DNSServers = req.DNSServers
	}
	if len(extra.ExtraNICs) == 0 {
		extra.ExtraNICs = req.ExtraNICs
	}
	if len(extra.ExtraDisks) == 0 {
		extra.ExtraDisks = req.ExtraDisks
	}
	if extra.AgentEnabled == nil {
		extra.AgentEnabled = req.AgentEnabled
	}
	if !extra.AgentTrim {
		extra.AgentTrim = req.AgentTrim
	}
	if !extra.SerialConsole {
		extra.SerialConsole = req.SerialConsole
	}
	if extra.VMSource == "" {
		extra.VMSource = req.VMSource
	}
	if extra.TemplateVMID == 0 {
		extra.TemplateVMID = req.TemplateVMID
	}
	if extra.CloudImage == "" {
		extra.CloudImage = req.CloudImage
	}
	if extra.SSHUser == "" {
		extra.SSHUser = req.SSHUser
	}
	if extra.DiskInterface == "" {
		extra.DiskInterface = req.DiskInterface
	}
	if extra.UserDataFileID == "" {
		extra.UserDataFileID = req.UserDataFileID
	}
	if len(extra.CloudInitPackages) == 0 {
		extra.CloudInitPackages = req.CloudInitPackages
	}
	if extra.UserData == "" {
		extra.UserData = req.UserData
	}
	tmpl := strings.TrimSpace(req.Template)
	if kind == store.MachineKindLXC && tmpl == "" {
		tmpl = "local:vztmpl/debian-12-standard.tar.zst"
	}
	return store.Machine{
		Name: name, Kind: kind, Node: node, Cores: cores, MemoryMB: mem, DiskGB: disk,
		Storage: storage, Bridge: bridge, Template: tmpl,
		IPMode: ipMode, IPCIDR: strings.TrimSpace(req.IPCIDR), Gateway: strings.TrimSpace(req.Gateway),
		Extra: extra,
	}
}

func (s *Server) previewMachine(w http.ResponseWriter, r *http.Request, _ store.User) {
	var req machineInputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	bp, bpErr := s.applyCustomBlueprintConstraints(&req, false)
	if bpErr != nil {
		var cerr tf.CheckError
		if errors.As(bpErr, &cerr) {
			writeError(w, http.StatusBadRequest, bpErr.Error())
			return
		}
		serverError(w, "load custom blueprint", bpErr)
		return
	}
	_, pTarget, hasTarget, err := s.resolveTargetForMachineInput(req.TargetID)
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
	policy, err := s.loadGuardrailPolicy()
	if err != nil {
		serverError(w, "read guardrail settings", err)
		return
	}
	rules, _ := store.ListGuardrailRules(s.db)

	mIn, _, valErr := parseAndCheckMachineInput(req, false)
	valid := valErr == nil
	valMsg := ""
	previewM := mIn
	if valErr != nil {
		valMsg = valErr.Error()
		previewM = buildPreviewMachineFallback(req)
		if strings.TrimSpace(req.Name) == "" {
			previewM.Name = ""
		}
	}
	var targetPtr *store.ProxmoxTarget
	if hasTarget {
		targetPtr = &pTarget
	}
	hasPW := req.InitialPassword != ""
	guard := evaluateMachineFormGuardrails(policy, targetPtr, previewM, bp, hasPW, rules)
	previewName := firstNonEmpty(previewM.Name, "machine-1")

	var hcl, tfvars, cloudCfg string
	if previewM.EffectiveKind() == store.MachineKindVM {
		spec := toVMSpec(previewM)
		hcl, tfvars, cloudCfg = tf.RenderMachinePreview(store.MachineKindVM, previewName, nil, &spec, false, previewM.Extra.CloudInitPackages, previewM.Extra.UserData)
	} else {
		spec := toLXCSpec(previewM)
		hcl, tfvars, cloudCfg = tf.RenderMachinePreview(store.MachineKindLXC, previewName, &spec, nil, hasPW || previewM.Extra.HasInitialPassword, nil, "")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":            valid,
		"validation_error": valMsg,
		"hcl":              hcl,
		"tfvars":           tfvars,
		"cloud_config":     cloudCfg,
		"guardrails":       guard,
	})
}

func (s *Server) createMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	var req machineInputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	m, ok := s.createMachineFromInput(w, r, me, "machine.create", req)
	if !ok {
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"machine": m})
}

func (s *Server) createMachineFromInput(w http.ResponseWriter, r *http.Request, me store.User, auditAction string, req machineInputReq) (store.Machine, bool) {
	req.VMID = 0
	name := strings.ToLower(strings.TrimSpace(req.Name))
	target := "machine " + name

	bp, bpErr := s.applyCustomBlueprintConstraints(&req, true)
	if bpErr != nil {
		var cerr tf.CheckError
		if errors.As(bpErr, &cerr) {
			s.failHost(w, r, me, auditAction, target, http.StatusBadRequest, bpErr.Error())
			return store.Machine{}, false
		}
		serverError(w, "load custom blueprint", bpErr)
		return store.Machine{}, false
	}

	targetID, pTarget, hasTarget, err := s.resolveTargetForMachineInput(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			s.failHost(w, r, me, auditAction, target, http.StatusBadRequest, err.Error())
			return store.Machine{}, false
		}
		serverError(w, "resolve Proxmox target", err)
		return store.Machine{}, false
	}
	if hasTarget {
		applyTargetDefaultsToReq(&req, pTarget.Defaults)
	}

	mIn, staticIP, err := parseAndCheckMachineInput(req, false)
	if err != nil {
		s.failHost(w, r, me, auditAction, target, http.StatusBadRequest, err.Error())
		return store.Machine{}, false
	}
	mIn.TargetID = targetID
	policy, err := s.loadGuardrailPolicy()
	if err != nil {
		serverError(w, "read guardrail settings", err)
		return store.Machine{}, false
	}
	rules, _ := store.ListGuardrailRules(s.db)
	var targetPtr *store.ProxmoxTarget
	if hasTarget {
		targetPtr = &pTarget
	}
	gr := evaluateMachineFormGuardrails(policy, targetPtr, mIn, bp, req.InitialPassword != "", rules)
	if gr.Status == guardrailStatusBlocked {
		s.failHost(w, r, me, auditAction, target, http.StatusBadRequest, strings.Join(gr.Items, " "))
		return store.Machine{}, false
	}

	groups, err := store.ListGroups(s.db)
	if err != nil {
		serverError(w, "list groups", err)
		return store.Machine{}, false
	}
	known := map[int64]bool{}
	for _, g := range groups {
		known[g.ID] = true
	}
	cleanGroups := []int64{}
	seen := map[int64]bool{}
	for _, gid := range mIn.GroupIDs {
		if !known[gid] {
			s.failHost(w, r, me, auditAction, target, http.StatusBadRequest, "One of the selected groups does not exist.")
			return store.Machine{}, false
		}
		if !seen[gid] {
			seen[gid] = true
			cleanGroups = append(cleanGroups, gid)
		}
	}
	mIn.GroupIDs = cleanGroups
	if err := store.MachineConflict(s.db, mIn.Name, staticIP); err != nil {
		s.failHost(w, r, me, auditAction, target, http.StatusConflict, err.Error())
		return store.Machine{}, false
	}

	m, err := store.CreateMachine(s.db, mIn, time.Now())
	if errors.Is(err, store.ErrMachineNameTaken) {
		s.failHost(w, r, me, auditAction, target, http.StatusConflict, err.Error())
		return store.Machine{}, false
	}
	if err != nil {
		serverError(w, "create machine", err)
		return store.Machine{}, false
	}
	if m.EffectiveKind() == store.MachineKindLXC && req.InitialPassword != "" {
		if err := tf.SaveLXCPassword(tf.PasswordSecretPathForTarget(s.remote.DataDir(), m.TargetID), m.Name, req.InitialPassword); err != nil {
			serverError(w, "save initial LXC password", err)
			return store.Machine{}, false
		}
	}
	s.clearPendingPlan(m.TargetID)
	s.record(r, me, auditAction, target, store.ResultOK,
		fmt.Sprintf("%s %s: %d CPU, %d MB, %d GB (%s)", m.EffectiveKind(), m.Node, m.Cores, m.MemoryMB, m.DiskGB, firstNonEmpty(m.IPCIDR, "DHCP")))
	return m, true
}

func machineTFSpecSignature(m store.Machine) string {
	clone := m
	clone.Cores, clone.MemoryMB, clone.DiskGB = 1, 512, 1
	if clone.EffectiveKind() == store.MachineKindVM {
		raw, _ := json.Marshal(toVMSpec(clone))
		return string(raw)
	}
	raw, _ := json.Marshal(toLXCSpec(clone))
	return string(raw)
}

func (s *Server) editMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	target := "machine " + m.Name
	if m.PendingDelete {
		s.failHost(w, r, me, "machine.edit", target, http.StatusConflict, "This machine is marked for removal. Cancel the removal first.")
		return
	}
	var req machineInputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	if m.AppliedAt > 0 {
		if req.Name != "" && !strings.EqualFold(strings.TrimSpace(req.Name), m.Name) {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, "Machine name cannot be changed after it has been created on Proxmox.")
			return
		}
		if req.Kind != "" && strings.ToLower(strings.TrimSpace(req.Kind)) != m.EffectiveKind() {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, "Machine type cannot be changed after it has been created on Proxmox.")
			return
		}
		if req.Node != "" && strings.TrimSpace(req.Node) != m.Node {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, "Proxmox node cannot be changed in-place after creation.")
			return
		}
		if req.TargetID > 0 && req.TargetID != m.TargetID {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, "Proxmox target cannot be changed after creation.")
			return
		}
		if req.InitialPassword != "" {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, "Initial root password can only be set before a machine is created on Proxmox.")
			return
		}
		req.Name = m.Name
		req.Kind = m.EffectiveKind()
		req.Node = m.Node
		req.TargetID = m.TargetID
	} else {
		if req.Name == "" {
			req.Name = m.Name
		}
		if req.Kind == "" {
			req.Kind = m.EffectiveKind()
		}
		if req.Node == "" {
			req.Node = m.Node
		}
		if req.TargetID == 0 {
			req.TargetID = m.TargetID
		}
	}

	bp, bpErr := s.applyCustomBlueprintConstraints(&req, true)
	if bpErr != nil {
		var cerr tf.CheckError
		if errors.As(bpErr, &cerr) {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, bpErr.Error())
			return
		}
		serverError(w, "load custom blueprint", bpErr)
		return
	}

	targetID, pTarget, hasTarget, err := s.resolveTargetForMachineInput(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Proxmox target", err)
		return
	}
	if hasTarget {
		applyTargetDefaultsToReq(&req, pTarget.Defaults)
	}
	updated, staticIP, err := parseAndCheckMachineInput(req, false)
	if err != nil {
		s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, err.Error())
		return
	}
	updated.ID = m.ID
	updated.TargetID = targetID
	updated.VMID = m.VMID
	updated.HostID = m.HostID
	updated.IPResolved = m.IPResolved
	updated.AppliedSpec = m.AppliedSpec
	updated.AppliedAt = m.AppliedAt

	policy, err := s.loadGuardrailPolicy()
	if err != nil {
		serverError(w, "read guardrail settings", err)
		return
	}
	rules, _ := store.ListGuardrailRules(s.db)
	var targetPtr *store.ProxmoxTarget
	if hasTarget {
		targetPtr = &pTarget
	}
	gr := evaluateMachineFormGuardrails(policy, targetPtr, updated, bp, req.InitialPassword != "", rules)
	if gr.Status == guardrailStatusBlocked {
		s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, strings.Join(gr.Items, " "))
		return
	}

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
	for _, gid := range updated.GroupIDs {
		if !known[gid] {
			s.failHost(w, r, me, "machine.edit", target, http.StatusBadRequest, "One of the selected groups does not exist.")
			return
		}
		if !seen[gid] {
			seen[gid] = true
			cleanGroups = append(cleanGroups, gid)
		}
	}
	updated.GroupIDs = cleanGroups

	if updated.Name != m.Name {
		if err := store.MachineConflict(s.db, updated.Name, ""); err != nil {
			s.failHost(w, r, me, "machine.edit", target, http.StatusConflict, err.Error())
			return
		}
	}
	if staticIP != "" && staticIP != m.StaticIP() {
		if err := store.MachineConflict(s.db, "", staticIP); err != nil && !errors.Is(err, store.ErrMachineNameTaken) {
			s.failHost(w, r, me, "machine.edit", target, http.StatusConflict, err.Error())
			return
		}
	}

	if m.AppliedAt > 0 {
		if machineTFSpecSignature(m) != machineTFSpecSignature(updated) {
			updated.Extra.ConfigPending = true
		} else {
			updated.Extra.ConfigPending = m.Extra.ConfigPending
		}
	} else {
		pwPath := tf.PasswordSecretPathForTarget(s.remote.DataDir(), targetID)
		if updated.EffectiveKind() == store.MachineKindLXC {
			if req.InitialPassword != "" {
				if m.Name != updated.Name {
					_ = tf.SaveLXCPassword(tf.PasswordSecretPathForTarget(s.remote.DataDir(), m.TargetID), m.Name, "")
				}
				if err := tf.SaveLXCPassword(pwPath, updated.Name, req.InitialPassword); err != nil {
					serverError(w, "save initial LXC password", err)
					return
				}
			} else if m.Extra.HasInitialPassword && m.TargetID == targetID && m.Name == updated.Name {
				// Preserve existing pending initial password unless user replaced or switched kind/target.
				updated.Extra.HasInitialPassword = true
			} else {
				_ = tf.SaveLXCPassword(tf.PasswordSecretPathForTarget(s.remote.DataDir(), m.TargetID), m.Name, "")
				updated.Extra.HasInitialPassword = false
			}
		} else {
			_ = tf.SaveLXCPassword(tf.PasswordSecretPathForTarget(s.remote.DataDir(), m.TargetID), m.Name, "")
		}
	}

	if err := store.UpdateMachine(s.db, updated); err != nil {
		if errors.Is(err, store.ErrMachineNameTaken) {
			s.failHost(w, r, me, "machine.edit", target, http.StatusConflict, err.Error())
			return
		}
		serverError(w, "update machine", err)
		return
	}
	if m.TargetID != updated.TargetID {
		s.clearPendingPlan(m.TargetID)
	}
	s.clearPendingPlan(updated.TargetID)
	s.record(r, me, "machine.edit", "machine "+updated.Name, store.ResultOK,
		fmt.Sprintf("%s %s: %d CPU, %d MB, %d GB (%s)", updated.EffectiveKind(), updated.Node, updated.Cores, updated.MemoryMB, updated.DiskGB, firstNonEmpty(updated.IPCIDR, "DHCP")))
	saved, _ := store.GetMachine(s.db, updated.ID)
	writeJSON(w, http.StatusOK, map[string]any{"machine": saved})
}

func (s *Server) resizeMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	target := "machine " + m.Name
	if m.PendingDelete {
		s.failHost(w, r, me, "machine.resize", target, http.StatusConflict, "This machine is marked for removal. Cancel the removal first.")
		return
	}
	var req struct {
		Cores    int `json:"cores"`
		MemoryMB int `json:"memory_mb"`
		DiskGB   int `json:"disk_gb"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := tf.CheckMachineSize(req.Cores, req.MemoryMB, req.DiskGB); err != nil {
		s.failHost(w, r, me, "machine.resize", target, http.StatusBadRequest, err.Error())
		return
	}
	policy, err := s.loadGuardrailPolicy()
	if err != nil {
		serverError(w, "read guardrail settings", err)
		return
	}
	if msg := checkMachineQuota(policy, req.Cores, req.MemoryMB, req.DiskGB); msg != "" {
		s.failHost(w, r, me, "machine.resize", target, http.StatusBadRequest, msg)
		return
	}
	if err := store.UpdateMachineSize(s.db, m.ID, req.Cores, req.MemoryMB, req.DiskGB); err != nil {
		serverError(w, "resize machine", err)
		return
	}
	s.clearPendingPlan(m.TargetID)
	s.record(r, me, "machine.resize", target, store.ResultOK,
		fmt.Sprintf("%d CPU, %d MB, %d GB → %d CPU, %d MB, %d GB", m.Cores, m.MemoryMB, m.DiskGB, req.Cores, req.MemoryMB, req.DiskGB))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) removeMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	target := "machine " + m.Name
	if m.AppliedAt == 0 {
		if err := store.DeleteMachine(s.db, m.ID); err != nil {
			serverError(w, "delete machine", err)
			return
		}
		_ = tf.SaveLXCPassword(tf.PasswordSecretPathForTarget(s.remote.DataDir(), m.TargetID), m.Name, "")
		s.clearPendingPlan(m.TargetID)
		s.record(r, me, "machine.remove", target, store.ResultOK, "discarded before creation")
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
		return
	}
	if err := store.SetMachinePendingDelete(s.db, m.ID, true); err != nil {
		serverError(w, "mark machine for removal", err)
		return
	}
	s.clearPendingPlan(m.TargetID)
	s.record(r, me, "machine.remove", target, store.ResultOK, "marked for removal")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": false})
}

func (s *Server) cancelMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	if m.AppliedAt == 0 {
		s.failHost(w, r, me, "machine.cancel", "machine "+m.Name, http.StatusConflict, "This machine has not been created yet.")
		return
	}
	if err := store.RevertMachine(s.db, m.ID); err != nil {
		serverError(w, "revert machine", err)
		return
	}
	s.clearPendingPlan(m.TargetID)
	s.record(r, me, "machine.cancel", "machine "+m.Name, store.ResultOK, "reverted unapplied changes")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) startMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	s.powerMachine(w, r, me, true)
}

func (s *Server) stopMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	s.powerMachine(w, r, me, false)
}

func (s *Server) powerMachine(w http.ResponseWriter, r *http.Request, me store.User, start bool) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	if !s.requireMachineScope(w, me, m, ActionOperate) {
		return
	}
	action, state := "machine.stop", "stopped"
	if start {
		action, state = "machine.start", "running"
	}
	target := "machine " + m.Name
	if m.AppliedAt == 0 || m.VMID == 0 {
		s.failHost(w, r, me, action, target, http.StatusConflict, "This machine has not been created on Proxmox yet.")
		return
	}
	client, _, configured, err := s.proxmoxClientForTarget(m.TargetID)
	if err != nil {
		serverError(w, "read Proxmox settings", err)
		return
	}
	if !configured || client == nil {
		s.failHost(w, r, me, action, target, http.StatusBadRequest, "Configure Proxmox in Settings first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	if m.EffectiveKind() == store.MachineKindVM {
		if start {
			err = client.StartVM(ctx, m.Node, m.VMID)
		} else {
			err = client.StopVM(ctx, m.Node, m.VMID)
		}
	} else {
		if start {
			err = client.StartContainer(ctx, m.Node, m.VMID)
		} else {
			err = client.StopContainer(ctx, m.Node, m.VMID)
		}
	}
	if err != nil {
		s.failHost(w, r, me, action, target, http.StatusBadGateway, err.Error())
		return
	}
	s.record(r, me, action, target, store.ResultOK, fmt.Sprintf("VM %d on %s is now %s", m.VMID, m.Node, state))
	writeJSON(w, http.StatusOK, map[string]any{"status": state})
}

// ------------------------------------------------------ Terraform plan & apply

type planChangeView struct {
	Machine     string          `json:"machine"`
	Action      string          `json:"action"`
	PlainAction string          `json:"plain_action"`
	Reason      string          `json:"reason,omitempty"`
	Attributes  []tf.AttrChange `json:"attributes"`
}

func toChangeViews(changes []tf.Change) []planChangeView {
	out := make([]planChangeView, len(changes))
	for i, c := range changes {
		out[i] = planChangeView{
			Machine: tf.MachineName(c.Address), Action: c.Action,
			PlainAction: tf.PlainAction(c.Action), Reason: c.Reason, Attributes: c.Attributes,
		}
	}
	return out
}

func writePlanError(w http.ResponseWriter, status int, msg, detail string, cmds []run.Shown) {
	body := map[string]any{"error": msg}
	if detail != "" {
		body["detail"] = detail
	}
	if len(cmds) > 0 {
		body["commands"] = cmds
	}
	writeJSON(w, status, body)
}

// runPlanForTarget ensures Terraform is initialized in targetID's workspace,
// runs `terraform plan -out` with the given extra flags, parses `terraform show -json`,
// and returns the plan along with its saved plan file path. Caller must hold
// s.targetState(targetID).tfMu and remove planPath when it is no longer needed.
func (s *Server) runPlanForTarget(targetID int64, prefix string, flags ...string) (*tf.Plan, string, []run.Shown, int, string, string) {
	return s.runPlanWithRunner(s.runnerForTarget(targetID), prefix, flags...)
}

func (s *Server) runPlanWithRunner(runner tf.Runner, prefix string, flags ...string) (*tf.Plan, string, []run.Shown, int, string, string) {
	secrets := s.streamSecrets()
	failRes := func(res run.Result, cmds []run.Shown) (*tf.Plan, string, []run.Shown, int, string, string) {
		raw := scrubSecrets(strings.TrimSpace(res.Stderr+"\n"+res.Stdout), secrets)
		msg := firstNonEmpty(tf.Explain(raw), firstLine(strings.TrimSpace(scrubSecrets(res.Message(), secrets))), fmt.Sprintf("Terraform failed (exit %d).", res.Exit))
		return nil, "", cmds, http.StatusUnprocessableEntity, msg, raw
	}

	cmds, status, msg, detail := s.ensureRunnerInitialized(runner, false)
	if status != 0 {
		return nil, "", cmds, status, msg, detail
	}

	plansDir := filepath.Join(runner.Dir, "plans")
	if err := os.MkdirAll(plansDir, 0o700); err != nil {
		return nil, "", cmds, http.StatusInternalServerError, "Could not create plans directory.", ""
	}
	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	planID := hex.EncodeToString(rawID)
	planPath := filepath.Join(plansDir, prefix+planID+".tfplan")

	planCmd := runner.PlanCmd(planPath, flags...)
	cmds = append(cmds, planCmd.Shown())
	res, err := run.Output(planCmd, 5*time.Minute)
	if err != nil {
		_ = os.Remove(planPath)
		return nil, "", cmds, http.StatusUnprocessableEntity, scrubSecrets(err.Error(), secrets), ""
	}
	if res.Exit != 0 {
		_ = os.Remove(planPath)
		return failRes(res, cmds)
	}
	_ = os.Chmod(planPath, 0o600)

	showRes, err := run.Output(runner.ShowPlanCmd(planPath), 2*time.Minute)
	if err != nil {
		_ = os.Remove(planPath)
		return nil, "", cmds, http.StatusUnprocessableEntity, scrubSecrets(err.Error(), secrets), ""
	}
	if showRes.Exit != 0 {
		_ = os.Remove(planPath)
		return failRes(showRes, cmds)
	}
	plan, err := tf.ParsePlan([]byte(showRes.Stdout))
	if err != nil {
		_ = os.Remove(planPath)
		slog.Error("parse terraform plan", "err", err)
		return nil, "", cmds, http.StatusInternalServerError, "Could not parse the Terraform plan.", ""
	}
	plan.ID, plan.Mode, plan.Created = planID, "plan", time.Now()
	return plan, planPath, cmds, 0, "", ""
}

func (s *Server) terraformPlan(w http.ResponseWriter, r *http.Request, me store.User) {
	// Optional body: {"target_id": <id>, "replace": "<machine_name>"}.
	var req struct {
		TargetID int64  `json:"target_id"`
		Replace  string `json:"replace"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	targetID := req.TargetID
	var flags []string
	if name := strings.TrimSpace(req.Replace); name != "" {
		if err := tf.CheckMachineName(name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		m, merr := store.GetMachineByName(s.db, name)
		if errors.Is(merr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such machine.")
			return
		}
		if merr != nil {
			serverError(w, "read the machine", merr)
			return
		}
		if targetID == 0 {
			targetID = m.TargetID
		}
		flags = append(flags, "-replace="+tf.ResourceAddress(m.EffectiveKind(), name))
	}

	if s.terraformVersion() == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": tf.InstallHint, "missing": true})
		return
	}
	if targetID == 0 {
		defID, err := s.defaultTargetID()
		if err != nil {
			serverError(w, "read Proxmox settings", err)
			return
		}
		targetID = defID
	}
	if targetID == 0 {
		writeError(w, http.StatusBadRequest, "Configure Proxmox in Settings first.")
		return
	}
	_, _, configured, err := s.proxmoxClientForTarget(targetID)
	if err != nil {
		serverError(w, "read Proxmox settings", err)
		return
	}
	if !configured {
		writeError(w, http.StatusBadRequest, "Configure this Proxmox target in Settings first.")
		return
	}
	rt := s.targetState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Proxmox target. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	targetName := s.proxmoxTargetLabel(targetID)
	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.plan", "proxmox:"+targetName, me.Username, nil)
	if lerr != nil {
		if errors.Is(lerr, context.Canceled) || errors.Is(lerr, context.DeadlineExceeded) {
			writeError(w, http.StatusRequestTimeout, "Plan canceled while waiting for worker slot.")
		} else {
			writeError(w, http.StatusConflict, lerr.Error())
		}
		return
	}
	defer tfUnlock()

	runner := s.runnerForTarget(targetID)
	tf.ClearImport(runner.Dir)
	snapshot, err := s.generateTerraformForTarget(targetID)
	if err != nil {
		serverError(w, "write Terraform files", err)
		return
	}

	plan, planPath, cmds, status, msg, detail := s.runPlanForTarget(targetID, "", flags...)
	if status != 0 {
		writePlanError(w, status, msg, detail, cmds)
		return
	}

	changes := toChangeViews(plan.Changes)
	actions := map[string]string{}
	for _, c := range plan.Changes {
		actions[tf.MachineName(c.Address)] = c.Action
	}
	summary := tf.PlainSummary(plan)
	policy, _ := s.loadGuardrailPolicy()
	rules, _ := store.ListGuardrailRules(s.db)
	snapPolicy, _ := s.loadSnapshotPolicy()
	machines, _ := store.ListMachinesByTarget(s.db, targetID)
	gr := evaluateTerraformGuardrails(policy, rules, plan, machines)
	applicable := len(plan.Changes) > 0 && gr.Status != guardrailStatusBlocked
	hasInplaceUpdates := false
	for _, m := range machines {
		if actions[m.Name] == "update" && m.AppliedAt > 0 && m.VMID > 0 && !m.PendingDelete {
			hasInplaceUpdates = true
			break
		}
	}

	if !applicable {
		_ = os.Remove(planPath)
		s.clearPendingPlan(targetID)
	} else {
		s.setPendingPlan(targetID, &savedPlan{
			ID: plan.ID, TargetID: targetID, File: planPath, Created: plan.Created, Snapshot: snapshot,
			Summary: summary, PlanSummary: plan.Summary, Actions: actions, Guardrails: gr,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id": targetID, "target_name": targetName, "plan": plan, "plain_summary": summary, "changes": changes,
		"guardrails": gr, "applicable": applicable, "commands": cmds,
		"requires_confirm": plan.Summary.Destroy > 0 || plan.Summary.Replace > 0,
		"snapshot_policy":  snapPolicy, "has_inplace_updates": hasInplaceUpdates,
	})
}

type applyOutcome struct {
	RunID      string   `json:"run_id,omitempty"`
	Created    []string `json:"created"`
	Updated    []string `json:"updated"`
	Replaced   []string `json:"replaced"`
	Destroyed  []string `json:"destroyed"`
	HostsAdded []string `json:"hosts_added"`
	Configured []string `json:"configured"`
	Warnings   []string `json:"warnings"`
	Error      string   `json:"error,omitempty"`
}

func (s *Server) terraformApply(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		TargetID             int64    `json:"target_id"`
		PlanID               string   `json:"plan_id"`
		AcknowledgedWarnings []string `json:"acknowledged_warnings"`
		TakeSnapshot         *bool    `json:"take_snapshot,omitempty"`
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
		targetID = s.findPendingPlanTarget(planID)
	}
	if targetID == 0 {
		targetID, _ = s.defaultTargetID()
	}

	rt := s.targetState(targetID)
	if !rt.tfMu.TryLock() {
		writeError(w, http.StatusConflict, "Another Terraform job is running on this Proxmox target. Wait for it to finish.")
		return
	}
	defer rt.tfMu.Unlock()

	targetName := s.proxmoxTargetLabel(targetID)
	runner := s.runnerForTarget(targetID)
	ackWarnings := cleanAckWarnings(req.AcknowledgedWarnings)
	if gr, ok := s.pendingGuardrails(targetID, planID); ok {
		if gr.Status == guardrailStatusBlocked {
			s.failHost(w, r, me, "terraform.apply", "terraform", http.StatusBadRequest, strings.Join(gr.Items, "; "))
			return
		}
		if gr.Status == guardrailStatusWarning && len(ackWarnings) == 0 {
			s.failHost(w, r, me, "terraform.apply", "terraform", http.StatusBadRequest, "Confirm the guardrail warnings before applying this plan.")
			return
		}
	}
	if sum, ok := s.pendingPlanSummary(targetID, planID); ok && (sum.Destroy > 0 || sum.Replace > 0) {
		if cerr := checkTypedConfirmation(req.ConfirmTarget, targetName, "Terraform apply includes destroy or replace actions"); cerr != nil {
			s.failHost(w, r, me, "terraform.apply", "terraform", http.StatusBadRequest, cerr.Error())
			return
		}
	}
	tfUnlock, lerr := s.lockMgr.Acquire(r.Context(), "terraform.apply", "proxmox:"+targetName, me.Username, nil)
	if lerr != nil {
		if errors.Is(lerr, context.Canceled) || errors.Is(lerr, context.DeadlineExceeded) {
			writeError(w, http.StatusRequestTimeout, "Apply canceled while waiting for worker slot.")
		} else {
			writeError(w, http.StatusConflict, lerr.Error())
		}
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
	snapPolicy, _ := s.loadSnapshotPolicy()
	if wantAutoSnapshot(snapPolicy, req.TakeSnapshot) {
		if updMachines := s.pendingUpdateMachines(targetID, planID); len(updMachines) > 0 {
			snapCtx, snapCancel := context.WithTimeout(r.Context(), 2*time.Minute)
			_, snapErr := s.takePreChangeSnapshots(snapCtx, r, me, snapPolicy, updMachines, "tf")
			snapCancel()
			if snapErr != nil {
				s.failHost(w, r, me, "terraform.apply", "terraform", http.StatusBadGateway, snapErr.Error())
				return
			}
		}
	}
	adoptCandidate := s.pendingAdoptFor(targetID, planID)
	snap, err := s.generateTerraformWithForTarget(targetID, adoptCandidate)
	if err != nil {
		serverError(w, "write Terraform files", err)
		return
	}
	plan, refusal := s.takePendingPlan(targetID, planID, snap)
	if refusal != "" {
		s.failHost(w, r, me, "terraform.apply", "terraform", http.StatusConflict, refusal)
		return
	}
	defer os.Remove(plan.File)
	if plan.Adopt != nil {
		defer tf.ClearImport(runner.Dir)
	}

	// State backup before every apply, kept 30 deep (IM8).
	if _, berr := tf.BackupState(runner.Dir, time.Now()); berr != nil {
		slog.Error("backup terraform state", "err", berr)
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

	runID := s.startPersistedRun(me, "terraform", "terraform.apply", targetName, store.RunTargetMeta{
		Endpoint:   "/api/terraform/apply",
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
		if plan.Adopt != nil {
			tf.ClearImport(runner.Dir)
			_, _ = s.generateTerraformForTarget(targetID)
		}
		s.finishPersistedRun(runID, store.RunStatusFailed, nil, firstLine(msg), logBuf.String())
		s.record(r, me, "terraform.apply", "terraform", store.ResultFailed, firstLine(msg))
		s.notify(telegramAlert{
			Severity: "critical",
			Title:    "Terraform apply failed (" + targetName + ")",
			Detail:   firstLine(msg),
			LinkHash: "#/machines",
		})
		out.result(applyOutcome{RunID: runID, Error: msg})
		out.finish(errors.New(msg))
		return
	}

	stateMap := map[string]tf.StateMachine{}
	if showRes, serr := run.Output(runner.ShowStateCmd(), 2*time.Minute); serr == nil && showRes.Exit == 0 {
		if parsed, perr := tf.ParseState([]byte(showRes.Stdout)); perr == nil {
			stateMap = parsed
		}
	}

	if plan.Adopt != nil {
		tf.ClearImport(runner.Dir)
		outcome := s.finishAdopt(r, me, *plan.Adopt, stateMap, out)
		outcome.RunID = runID
		_, _ = s.generateTerraformForTarget(targetID)
		releaseTF()
		s.finishPersistedRun(runID, store.RunStatusOK, nil, "Adopted Proxmox resource", logBuf.String())
		out.result(outcome)
		out.finish(nil)
		return
	}

	releaseTF()
	outcome := s.reconcileAfterApply(r, me, targetID, plan, stateMap, out)
	outcome.RunID = runID
	s.setLastDrift(targetID, nil) // apply reconciled Terraform state with desired config
	s.handleTerraformDriftAlerts(targetID, nil)
	detail := plan.Summary
	if len(ackWarnings) > 0 {
		detail += " [acknowledged: " + strings.Join(ackWarnings, "; ") + "]"
	}
	s.finishPersistedRun(runID, store.RunStatusOK, nil, detail, logBuf.String())
	s.record(r, me, "terraform.apply", "terraform", store.ResultOK, detail)
	out.result(outcome)
	out.finish(nil)
}

func (s *Server) reconcileAfterApply(r *http.Request, me store.User, targetID int64, plan *savedPlan, stateMap map[string]tf.StateMachine, out *sseWriter) applyOutcome {
	res := applyOutcome{
		Created: []string{}, Updated: []string{}, Replaced: []string{}, Destroyed: []string{},
		HostsAdded: []string{}, Configured: []string{}, Warnings: []string{},
	}
	machines, err := store.ListMachinesByTarget(s.db, targetID)
	if err != nil {
		res.Warnings = append(res.Warnings, "Could not read machines after apply.")
		return res
	}
	client, _, _, _ := s.proxmoxClientForTarget(targetID)
	now := time.Now()

	for _, m := range machines {
		sm, inState := stateMap[m.Name]
		if m.PendingDelete && !inState {
			if m.HostID > 0 {
				if h, err := store.GetHost(s.db, m.HostID); err == nil {
					_ = s.remote.Forget(targetOf(h))
					if err := store.DeleteHost(s.db, h.ID); err != nil {
						res.Warnings = append(res.Warnings, "Could not remove host "+h.Name+": "+err.Error())
					} else {
						_, _ = fmt.Fprintf(out, "\nRemoved host %s from the dashboard.\n", h.Name)
					}
				}
			}
			_ = store.DeleteMachine(s.db, m.ID)
			_ = tf.SaveLXCPassword(tf.PasswordSecretPathForTarget(s.remote.DataDir(), targetID), m.Name, "")
			res.Destroyed = append(res.Destroyed, m.Name)
			continue
		}
		if !inState {
			continue
		}

		switch plan.Actions[m.Name] {
		case "create":
			res.Created = append(res.Created, m.Name)
		case "update":
			res.Updated = append(res.Updated, m.Name)
		case "replace":
			res.Replaced = append(res.Replaced, m.Name)
		}

		ip := s.resolveMachineIP(m, sm, client, out)
		if err := store.MarkMachineApplied(s.db, m.ID, sm.VMID, ip, m.SizeSpec(), now); err != nil {
			slog.Error("mark machine applied", "machine", m.Name, "err", err)
			continue
		}
		_ = tf.SaveLXCPassword(tf.PasswordSecretPathForTarget(s.remote.DataDir(), targetID), m.Name, "")
		m.VMID, m.IPResolved = sm.VMID, ip

		if m.HostID == 0 {
			if ip == "" {
				res.Warnings = append(res.Warnings, m.Name+" was created, but no IP could be read from Proxmox yet.")
				continue
			}
			host, warn := s.enrollMachineHost(m, ip, out)
			if warn != "" {
				res.Warnings = append(res.Warnings, warn)
			}
			if host.ID > 0 {
				res.HostsAdded = append(res.HostsAdded, host.Name)
				if m.AutoConfigure && host.Status == remote.StatusOnline {
					if ok, cw := s.autoConfigureHost(r, me, host, out); ok {
						res.Configured = append(res.Configured, host.Name)
					} else if cw != "" {
						res.Warnings = append(res.Warnings, cw)
					}
				}
			}
		} else if plan.Actions[m.Name] == "replace" {
			// Rebuild (IM8): the dashboard made this container itself, so trust
			// the new SSH host key automatically (audited) and re-apply its profile.
			if h, err := store.GetHost(s.db, m.HostID); err == nil {
				oldFP := h.HostKeyFP
				t := s.targetForMachine(m, firstNonEmpty(ip, h.Address))
				_, _ = fmt.Fprintf(out, "\nWaiting for SSH on rebuilt %s (%s:%d)…\n", h.Name, t.Address, t.Port)
				if er, eerr := s.waitEnrollSSH(t); eerr == nil {
					h.Address, h.HostKeyFP = t.Address, er.HostKeyFP
					_ = store.UpdateHostConnection(s.db, h)
					if fj, err := json.Marshal(er.Facts); err == nil {
						_ = store.SetHostFacts(s.db, h.ID, string(fj), er.SudoOK || t.User == "root", time.Now())
					}
					if hj, err := mergeHealth(er.Health, "", time.Now()); err == nil {
						_ = store.SetHostHealth(s.db, h.ID, hj, time.Now())
					}
					h.Status = remote.StatusOnline
					s.record(r, me, "host.trust_key", "host "+h.Name, store.ResultOK,
						fmt.Sprintf("trusted automatically after rebuilding machine %s (%s → %s)", m.Name, oldFP, er.HostKeyFP))
					_, _ = fmt.Fprintf(out, "Trusted new SSH host key for %s.\n", h.Name)
					if ok, cw := s.autoConfigureHost(r, me, h, out); ok {
						res.Configured = append(res.Configured, h.Name)
					} else if cw != "" {
						res.Warnings = append(res.Warnings, cw)
					}
				} else {
					res.Warnings = append(res.Warnings, m.Name+" was rebuilt, but SSH did not answer yet: "+remote.Classify(eerr).Message)
				}
			}
		}
	}
	return res
}

func (s *Server) resolveMachineIP(m store.Machine, sm tf.StateMachine, client *tf.ProxmoxClient, out *sseWriter) string {
	if ip := firstNonEmpty(m.StaticIP(), sm.IPv4); ip != "" {
		return ip
	}
	if client == nil || sm.VMID == 0 {
		return m.IPResolved
	}
	_, _ = fmt.Fprintf(out, "\nWaiting for %s to get a DHCP address…\n", m.Name)
	deadline := time.Now().Add(s.provision.dhcpWait)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var ips []string
		var err error
		if m.EffectiveKind() == store.MachineKindVM {
			ips, err = client.VMInterfaces(ctx, m.Node, sm.VMID)
		} else {
			ips, err = client.ContainerInterfaces(ctx, m.Node, sm.VMID)
		}
		cancel()
		if err == nil && len(ips) > 0 {
			return ips[0]
		}
		if time.Now().After(deadline) {
			return m.IPResolved
		}
		time.Sleep(s.provision.dhcpPoll)
	}
}

func (s *Server) targetForMachine(m store.Machine, ip string) remote.Target {
	if s.hostTarget != nil {
		return s.hostTarget(m, ip)
	}
	return remote.Target{Address: ip, Port: 22, User: m.EffectiveSSHUser()}
}

func collectCloudConfigs(machines []store.Machine) map[string]string {
	out := map[string]string{}
	for _, m := range machines {
		if m.PendingDelete || m.EffectiveKind() != store.MachineKindVM {
			continue
		}
		if cfg := tf.RenderCloudConfig(m.Extra.CloudInitPackages, m.Extra.UserData); cfg != "" {
			out[m.Name] = cfg
		}
	}
	return out
}

func (s *Server) exportTerraformBundle(w http.ResponseWriter, r *http.Request, me store.User) {
	var targetID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("target_id")); raw != "" {
		tid, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || tid <= 0 {
			writeError(w, http.StatusBadRequest, "Invalid Proxmox target ID.")
			return
		}
		targetID = tid
	} else {
		var err error
		targetID, err = s.defaultTargetID()
		if err != nil {
			serverError(w, "read Proxmox target", err)
			return
		}
	}

	var t store.ProxmoxTarget
	bundleName := "infra-node-terraform"
	fileName := "infra-node-terraform.zip"
	if targetID > 0 {
		var err error
		t, err = store.GetProxmoxTarget(s.db, targetID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "There is no such Proxmox target.")
			return
		}
		if err != nil {
			serverError(w, "read Proxmox target", err)
			return
		}
		if t.Name != "" && t.Name != "default" {
			bundleName = "infra-node-terraform-" + t.Name
			fileName = "infra-node-terraform-" + t.Name + ".zip"
		}
	}

	machines, err := store.ListMachinesByTarget(s.db, targetID)
	if err != nil {
		serverError(w, "list machines", err)
		return
	}
	lxcSpecs, vmSpecs, _ := partitionMachines(machines)
	archive, err := tf.ExportBundle(tf.ExportInput{
		BundleName:   bundleName,
		Endpoint:     t.Endpoint,
		TokenID:      t.TokenID,
		Insecure:     t.Insecure,
		Machines:     lxcSpecs,
		VMs:          vmSpecs,
		CloudConfigs: collectCloudConfigs(machines),
	})
	if err != nil {
		serverError(w, "pack Terraform export", err)
		return
	}
	s.record(r, me, "terraform.export", "terraform bundle", store.ResultOK, fmt.Sprintf("%d bytes (.zip)", len(archive)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

func (s *Server) exportMachine(w http.ResponseWriter, r *http.Request, me store.User) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	var t store.ProxmoxTarget
	if m.TargetID > 0 {
		var err error
		t, err = store.GetProxmoxTarget(s.db, m.TargetID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			serverError(w, "read Proxmox target", err)
			return
		}
	}
	lxcSpecs := map[string]tf.MachineSpec{}
	vmSpecs := map[string]tf.VMSpec{}
	cloudConfigs := map[string]string{}
	if m.EffectiveKind() == store.MachineKindVM {
		vmSpecs[m.Name] = toVMSpec(m)
		if cfg := tf.RenderCloudConfig(m.Extra.CloudInitPackages, m.Extra.UserData); cfg != "" {
			cloudConfigs[m.Name] = cfg
		}
	} else {
		lxcSpecs[m.Name] = toLXCSpec(m)
	}
	archive, err := tf.ExportBundle(tf.ExportInput{
		BundleName:   "terraform-" + m.Name,
		Endpoint:     t.Endpoint,
		TokenID:      t.TokenID,
		Insecure:     t.Insecure,
		Machines:     lxcSpecs,
		VMs:          vmSpecs,
		CloudConfigs: cloudConfigs,
	})
	if err != nil {
		serverError(w, "pack Terraform export", err)
		return
	}
	s.record(r, me, "machine.export", "machine "+m.Name, store.ResultOK, fmt.Sprintf("%d bytes (.zip)", len(archive)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="terraform-%s.zip"`, m.Name))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

func (s *Server) waitEnrollSSH(t remote.Target) (remote.EnrollResult, error) {
	deadline := time.Now().Add(s.provision.sshWait)
	for {
		_ = s.remote.Forget(t)
		res, err := s.remote.Enroll(remote.EnrollRequest{Target: t}, true)
		if err == nil || time.Now().After(deadline) {
			return res, err
		}
		time.Sleep(s.provision.sshPoll)
	}
}

func (s *Server) enrollMachineHost(m store.Machine, ip string, out *sseWriter) (store.Host, string) {
	t := s.targetForMachine(m, ip)
	_, _ = fmt.Fprintf(out, "\nWaiting for SSH on %s (%s:%d)…\n", m.Name, t.Address, t.Port)
	now := time.Now()

	res, err := s.waitEnrollSSH(t)
	var host store.Host
	var warn string
	if err != nil {
		p := remote.Classify(err)
		warn = fmt.Sprintf("%s was created, but SSH did not answer yet (%s). It was added as a host anyway.", m.Name, p.Message)
		host, err = store.CreateHost(s.db, store.Host{
			Name: m.Name, Address: t.Address, Port: t.Port, User: t.User,
			SudoOK: true, Status: p.Status, StatusDetail: p.Message, StatusAt: now.Unix(),
		}, now)
	} else {
		factsJSON, _ := json.Marshal(res.Facts)
		healthJSON, _ := mergeHealth(res.Health, "", now)
		host, err = store.CreateHost(s.db, store.Host{
			Name: m.Name, Address: t.Address, Port: t.Port, User: t.User,
			SudoOK: res.SudoOK || t.User == "root", Status: remote.StatusOnline, StatusAt: now.Unix(),
			HostKeyFP: res.HostKeyFP, FactsJSON: string(factsJSON), FactsAt: now.Unix(),
			HealthJSON: healthJSON, HealthAt: now.Unix(), LastSeen: now.Unix(),
		}, now)
	}
	if err != nil {
		return store.Host{}, fmt.Sprintf("Could not add %s as a host: %s", m.Name, err.Error())
	}
	_ = store.SetMachineHost(s.db, m.ID, host.ID, t.Address)
	for _, gid := range m.GroupIDs {
		_ = store.ChangeGroupHosts(s.db, gid, []int64{host.ID}, nil)
	}
	_, _ = fmt.Fprintf(out, "Added %s (%s) as a host.\n", host.Name, host.Address)
	return host, warn
}

func (s *Server) autoConfigureHost(r *http.Request, me store.User, host store.Host, out *sseWriter) (bool, string) {
	ts, rerr := s.targets(0, host.ID, "", true)
	if rerr != nil {
		return false, fmt.Sprintf("Could not configure %s: %s", host.Name, rerr.msg)
	}
	if len(ts.Hosts) == 0 {
		return false, ""
	}
	if s.ansibleVersion() == "" {
		return false, host.Name + " was added as a host, but Ansible is not installed."
	}
	if _, err := exec.LookPath(s.ansible.PlaybookBin); err != nil {
		return false, host.Name + " was added as a host, but ansible-playbook is not installed."
	}

	unlock, lerr := s.lockMgr.Acquire(r.Context(), "config.apply", "host "+host.Name, me.Username, []int64{host.ID})
	if lerr != nil {
		return false, fmt.Sprintf("Could not acquire lock for %s: %v", host.Name, lerr)
	}
	defer unlock()
	ts.Playbook, ts.ActionPrefix = "site.yml", "config"
	if err := s.generateWith(genOptions{Overrides: ts.Overrides}); err != nil {
		return false, fmt.Sprintf("Could not write Ansible files for %s: %v", host.Name, err)
	}
	cmd, err := s.ansible.PlaybookRun("site.yml", []string{host.Name}, "", false)
	if err != nil {
		return false, err.Error()
	}

	_, _ = fmt.Fprintf(out, "\nConfiguring %s (%s)…\n", host.Name, strings.Join(ts.Roles[host.Name], ", "))
	secrets := s.streamSecrets()
	var ansibleLog bytes.Buffer
	sw := newScrubWriter(io.MultiWriter(out, &ansibleLog), secrets...)
	exit, err := run.Stream(cmd, sw, run.DefaultStreamTimeout)
	_ = sw.Flush()
	if err != nil {
		msg := scrubSecrets(err.Error(), secrets)
		s.record(r, me, "config.apply", "host "+host.Name, store.ResultFailed, msg)
		return false, fmt.Sprintf("Configuring %s failed: %s", host.Name, msg)
	}
	s.recordRun(r, me, ts, ansible.ParsePlaybook(ansibleLog.String()), "apply", "config.apply")
	if exit != 0 {
		return false, "Configuring " + host.Name + " finished with errors."
	}
	return true, ""
}
