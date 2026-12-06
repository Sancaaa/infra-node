package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"infra-node/internal/ansible"
	"infra-node/internal/remote"
	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// Hybrid Guardrails Engine (OD-43 Stage 3): core security checks remain
// hardcoded in Go while per-machine quotas and public sensitive port handling
// are configured by admins in the settings table.

const (
	settingGuardrailMaxCores  = "guardrail.max_cores"
	settingGuardrailMaxMem    = "guardrail.max_memory_mb"
	settingGuardrailMaxDisk   = "guardrail.max_disk_gb"
	settingGuardrailPortPol   = "guardrail.public_port_policy"
	guardrailStatusPass       = "pass"
	guardrailStatusWarning    = "warning"
	guardrailStatusBlocked    = "blocked"
)

type GuardrailPolicy struct {
	MaxCores         int    `json:"max_cores"`
	MaxMemoryMB      int    `json:"max_memory_mb"`
	MaxDiskGB        int    `json:"max_disk_gb"`
	PublicPortPolicy string `json:"public_port_policy"`
}

type GuardrailCheck struct {
	Status string   `json:"status"`
	Items  []string `json:"items"`
}

func defaultGuardrailPolicy() GuardrailPolicy {
	return GuardrailPolicy{
		MaxCores:         16,
		MaxMemoryMB:      32768,
		MaxDiskGB:        500,
		PublicPortPolicy: "warn",
	}
}

func (s *Server) loadGuardrailPolicy() (GuardrailPolicy, error) {
	p := defaultGuardrailPolicy()
	raw, err := store.GetSettings(s.db, "guardrail.")
	if err != nil {
		return p, err
	}
	if n, err := strconv.Atoi(raw[settingGuardrailMaxCores]); err == nil && n >= 1 && n <= 64 {
		p.MaxCores = n
	}
	if n, err := strconv.Atoi(raw[settingGuardrailMaxMem]); err == nil && n >= 128 && n <= 262144 {
		p.MaxMemoryMB = n
	}
	if n, err := strconv.Atoi(raw[settingGuardrailMaxDisk]); err == nil && n >= 2 && n <= 4096 {
		p.MaxDiskGB = n
	}
	if pol := raw[settingGuardrailPortPol]; pol == "warn" || pol == "block" {
		p.PublicPortPolicy = pol
	}
	return p, nil
}

func (s *Server) getGuardrails(w http.ResponseWriter, r *http.Request, me store.User) {
	p, err := s.loadGuardrailPolicy()
	if err != nil {
		serverError(w, "read guardrail settings", err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) saveGuardrails(w http.ResponseWriter, r *http.Request, me store.User) {
	var req GuardrailPolicy
	if !readJSON(w, r, &req) {
		return
	}
	if err := tf.CheckMachineSize(req.MaxCores, req.MaxMemoryMB, req.MaxDiskGB); err != nil {
		s.failHost(w, r, me, "guardrails.settings", "guardrails", http.StatusBadRequest, err.Error())
		return
	}
	pol := strings.ToLower(strings.TrimSpace(req.PublicPortPolicy))
	if pol != "warn" && pol != "block" {
		s.failHost(w, r, me, "guardrails.settings", "guardrails", http.StatusBadRequest, "Public sensitive port policy must be warn or block.")
		return
	}
	req.PublicPortPolicy = pol

	for k, v := range map[string]string{
		settingGuardrailMaxCores: strconv.Itoa(req.MaxCores),
		settingGuardrailMaxMem:   strconv.Itoa(req.MaxMemoryMB),
		settingGuardrailMaxDisk:  strconv.Itoa(req.MaxDiskGB),
		settingGuardrailPortPol:  req.PublicPortPolicy,
	} {
		if err := store.SetSetting(s.db, k, v); err != nil {
			serverError(w, "save guardrail settings", err)
			return
		}
	}
	s.record(r, me, "guardrails.settings", "guardrails", store.ResultOK,
		fmt.Sprintf("max %d CPU, %d MB, %d GB; public_port=%s", req.MaxCores, req.MaxMemoryMB, req.MaxDiskGB, req.PublicPortPolicy))
	writeJSON(w, http.StatusOK, req)
}

func checkMachineQuota(p GuardrailPolicy, cores, memoryMB, diskGB int) string {
	switch {
	case cores > p.MaxCores:
		return fmt.Sprintf("Blocked by guardrail policy: %d CPU cores exceeds max %d.", cores, p.MaxCores)
	case memoryMB > p.MaxMemoryMB:
		return fmt.Sprintf("Blocked by guardrail policy: %d MB memory exceeds max %d MB.", memoryMB, p.MaxMemoryMB)
	case diskGB > p.MaxDiskGB:
		return fmt.Sprintf("Blocked by guardrail policy: %d GB disk exceeds max %d GB.", diskGB, p.MaxDiskGB)
	}
	return ""
}

func evaluateTerraformGuardrails(p GuardrailPolicy, plan *tf.Plan, machines []store.Machine) GuardrailCheck {
	byName := make(map[string]store.Machine, len(machines))
	for _, m := range machines {
		byName[m.Name] = m
	}
	var blocked, warnings []string
	for _, c := range plan.Changes {
		name := tf.MachineName(c.Address)
		if c.Action == "replace" || c.Action == "destroy" {
			warnings = append(warnings, fmt.Sprintf("%s will be %sed (data inside will be lost; Proxmox snapshots live inside the guest volume and do not survive %s — take a vzdump backup first).", name, c.Action, c.Action))
		}
		if c.Action != "destroy" {
			if m, ok := byName[name]; ok {
				if msg := checkMachineQuota(p, m.Cores, m.MemoryMB, m.DiskGB); msg != "" {
					blocked = append(blocked, name+": "+msg)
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

func evaluateMachineFormGuardrails(p GuardrailPolicy, target *store.ProxmoxTarget, m store.Machine, hasPassword bool) GuardrailCheck {
	var blocked, warnings []string
	if msg := checkMachineQuota(p, m.Cores, m.MemoryMB, m.DiskGB); msg != "" {
		blocked = append(blocked, msg)
	}
	if target != nil && target.Defaults.NamingPrefix != "" && m.Name != "" && !strings.HasPrefix(m.Name, target.Defaults.NamingPrefix) {
		warnings = append(warnings, fmt.Sprintf("Machine name %q does not match target naming prefix %q.", m.Name, target.Defaults.NamingPrefix))
	}
	if m.EffectiveKind() == store.MachineKindLXC {
		for _, mp := range m.Extra.MountPoints {
			if strings.HasPrefix(mp.Volume, "/") {
				warnings = append(warnings, fmt.Sprintf("Host bind mount %s → %s requires root@pam / SSH privileges on Proxmox.", mp.Volume, mp.Path))
			}
		}
		if hasPassword || m.Extra.HasInitialPassword {
			warnings = append(warnings, "Initial LXC root password is kept in a 0600 secret file only until first Apply; SSH key login is already configured.")
		}
	} else if (len(m.Extra.CloudInitPackages) > 0 || strings.TrimSpace(m.Extra.UserData) != "") && m.Extra.UserDataFileID == "" {
		warnings = append(warnings, "Cloud-init packages/user-data need a Proxmox snippet volid in User-data snippet ID (e.g. local:snippets/...) to apply via API token; exported under snippets/ in .zip.")
	}
	if len(blocked) > 0 {
		return GuardrailCheck{Status: guardrailStatusBlocked, Items: blocked}
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

func evaluatePlaybookGuardrails(p GuardrailPolicy, pb store.Playbook) GuardrailCheck {
	var blocked, warnings []string
	if pb.BuilderJSON != "" {
		var spec ansible.BuilderSpec
		if err := json.Unmarshal([]byte(pb.BuilderJSON), &spec); err == nil {
			if res, err := ansible.RenderBuilder(spec); err == nil {
				for _, w := range res.Warnings {
					if w.Code == "public_sensitive_port" && p.PublicPortPolicy == "block" {
						blocked = append(blocked, w.Message)
					} else {
						warnings = append(warnings, w.Message)
					}
				}
			}
		}
	} else if ansible.UsesShellOrRawModule(pb.Content) {
		warnings = append(warnings, "Playbook uses shell/raw commands; confirm idempotency before running.")
	}
	if len(blocked) > 0 {
		return GuardrailCheck{Status: guardrailStatusBlocked, Items: blocked}
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

func evaluateMachineFormGuardrails(p GuardrailPolicy, target *store.ProxmoxTarget, m store.Machine, hasPassword bool) GuardrailCheck {
	var blocked, warnings []string
	if msg := checkMachineQuota(p, m.Cores, m.MemoryMB, m.DiskGB); msg != "" {
		blocked = append(blocked, msg)
	}
	if target != nil && target.Defaults.NamingPrefix != "" && m.Name != "" && !strings.HasPrefix(m.Name, target.Defaults.NamingPrefix) {
		warnings = append(warnings, fmt.Sprintf("Machine name %q does not match target naming prefix %q.", m.Name, target.Defaults.NamingPrefix))
	}
	if m.EffectiveKind() == store.MachineKindLXC {
		for _, mp := range m.Extra.MountPoints {
			if strings.HasPrefix(mp.Volume, "/") {
				warnings = append(warnings, fmt.Sprintf("Host bind mount %s → %s requires root@pam / SSH privileges on Proxmox.", mp.Volume, mp.Path))
			}
		}
		if hasPassword || m.Extra.HasInitialPassword {
			warnings = append(warnings, "Initial LXC root password is kept in a 0600 secret file only until first Apply; SSH key login is already configured.")
		}
	} else if (len(m.Extra.CloudInitPackages) > 0 || strings.TrimSpace(m.Extra.UserData) != "") && m.Extra.UserDataFileID == "" {
		warnings = append(warnings, "Cloud-init packages/user-data need a Proxmox snippet volid in User-data snippet ID (e.g. local:snippets/...) to apply via API token; exported under snippets/ in .zip.")
	}
	if len(blocked) > 0 {
		return GuardrailCheck{Status: guardrailStatusBlocked, Items: blocked}
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

func checkProxmoxRoleAssignment(roles []ansible.ProfileRole, targets []store.Host) error {
	var pveRoles []string
	for _, r := range roles {
		if ansible.IsProxmoxRole(r.Role) {
			pveRoles = append(pveRoles, r.Role)
		}
	}
	if len(pveRoles) == 0 {
		return nil
	}
	for _, h := range targets {
		if remote.PVEVersionFromFacts(h.FactsJSON) == "" {
			return fmt.Errorf("Proxmox VE role(s) (%s) can only be assigned to hosts detected as Proxmox VE nodes (%s is not a Proxmox VE node; run Check now first).", strings.Join(pveRoles, ", "), h.Name)
		}
	}
	return nil
}

func evaluateHostProfileGuardrails(targets []store.Host, rolesByHost map[string][]string) GuardrailCheck {
	var blocked, warnings []string
	for _, h := range targets {
		isPVE := remote.PVEVersionFromFacts(h.FactsJSON) != ""
		for _, r := range rolesByHost[h.Name] {
			if ansible.IsProxmoxRole(r) && !isPVE {
				blocked = append(blocked, fmt.Sprintf("Role %s cannot be applied to %s because it is not detected as a Proxmox VE node.", r, h.Name))
			}
			if isPVE {
				switch r {
				case "firewall":
					warnings = append(warnings, fmt.Sprintf("Host %s is a Proxmox VE node: enabling ufw ('firewall' role) can conflict with pve-firewall and guest bridge traffic.", h.Name))
				case "docker":
					warnings = append(warnings, fmt.Sprintf("Host %s is a Proxmox VE node: running Docker directly on the hypervisor is discouraged (prefer an LXC container or VM).", h.Name))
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

func evaluateMachineFormGuardrails(p GuardrailPolicy, target *store.ProxmoxTarget, m store.Machine, hasPassword bool) GuardrailCheck {
	var blocked, warnings []string
	if msg := checkMachineQuota(p, m.Cores, m.MemoryMB, m.DiskGB); msg != "" {
		blocked = append(blocked, msg)
	}
	if target != nil && target.Defaults.NamingPrefix != "" && m.Name != "" && !strings.HasPrefix(m.Name, target.Defaults.NamingPrefix) {
		warnings = append(warnings, fmt.Sprintf("Machine name %q does not match target naming prefix %q.", m.Name, target.Defaults.NamingPrefix))
	}
	if m.EffectiveKind() == store.MachineKindLXC {
		for _, mp := range m.Extra.MountPoints {
			if strings.HasPrefix(mp.Volume, "/") {
				warnings = append(warnings, fmt.Sprintf("Host bind mount %s → %s requires root@pam / SSH privileges on Proxmox.", mp.Volume, mp.Path))
			}
		}
		if hasPassword || m.Extra.HasInitialPassword {
			warnings = append(warnings, "Initial LXC root password is kept in a 0600 secret file only until first Apply; SSH key login is already configured.")
		}
	} else if (len(m.Extra.CloudInitPackages) > 0 || strings.TrimSpace(m.Extra.UserData) != "") && m.Extra.UserDataFileID == "" {
		warnings = append(warnings, "Cloud-init packages/user-data need a Proxmox snippet volid in User-data snippet ID (e.g. local:snippets/...) to apply via API token; exported under snippets/ in .zip.")
	}
	if len(blocked) > 0 {
		return GuardrailCheck{Status: guardrailStatusBlocked, Items: blocked}
	}
	if len(warnings) > 0 {
		return GuardrailCheck{Status: guardrailStatusWarning, Items: warnings}
	}
	return GuardrailCheck{Status: guardrailStatusPass, Items: []string{}}
}

func cleanAckWarnings(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// Read-only topology view: Proxmox Node -> Machines -> Groups -> Roles (OD-43 Stage 3).
func (s *Server) topology(w http.ResponseWriter, r *http.Request, me store.User) {
	machines, err := store.ListMachines(s.db)
	if err != nil {
		serverError(w, "list machines", err)
		return
	}
	groups, err := store.ListGroups(s.db)
	if err != nil {
		serverError(w, "list groups", err)
		return
	}
	ps, err := s.planSet()
	if err != nil {
		serverError(w, "read profiles", err)
		return
	}
	groupProfiles, _, err := store.AllProfiles(s.db)
	if err != nil {
		serverError(w, "read group profiles", err)
		return
	}
	groupByID := make(map[int64]store.Group, len(groups))
	for _, g := range groups {
		groupByID[g.ID] = g
	}
	groupRoles := map[int64][]string{}
	for gid, roles := range groupProfiles {
		for _, pr := range roles {
			groupRoles[gid] = append(groupRoles[gid], pr.Role)
		}
		sort.Strings(groupRoles[gid])
	}

	type topoGroup struct {
		Name  string   `json:"name"`
		Roles []string `json:"roles"`
	}
	type topoMachine struct {
		Name    string      `json:"name"`
		Kind    string      `json:"kind"`
		VMID    int         `json:"vm_id,omitempty"`
		PoolID  string      `json:"pool_id,omitempty"`
		Tags    []string    `json:"tags,omitempty"`
		Address string      `json:"address,omitempty"`
		Applied bool        `json:"applied"`
		Groups  []topoGroup `json:"groups"`
		Roles   []string    `json:"roles"`
	}
	type topoNode struct {
		TargetID   int64         `json:"target_id,omitempty"`
		TargetName string        `json:"target_name,omitempty"`
		Node       string        `json:"node"`
		HostID     int64         `json:"host_id,omitempty"`
		HostName   string        `json:"host_name,omitempty"`
		PVEVersion string        `json:"pve_version,omitempty"`
		HostRoles  []string      `json:"host_roles,omitempty"`
		Machines   []topoMachine `json:"machines"`
	}

	hosts, err := store.ListHosts(s.db)
	if err != nil {
		serverError(w, "list hosts", err)
		return
	}
	targets, _ := store.ListProxmoxTargets(s.db)
	targetNames := map[int64]string{}
	for _, t := range targets {
		targetNames[t.ID] = t.Name
	}

	type nodeKey struct {
		targetID int64
		node     string
	}
	byNode := map[nodeKey][]topoMachine{}
	for _, m := range machines {
		var tgs []topoGroup
		for _, gid := range m.GroupIDs {
			if g, ok := groupByID[gid]; ok {
				roles := groupRoles[gid]
				if roles == nil {
					roles = []string{}
				}
				tgs = append(tgs, topoGroup{Name: g.Name, Roles: roles})
			}
		}
		if tgs == nil {
			tgs = []topoGroup{}
		}
		var effectiveRoles []string
		if m.HostID > 0 {
			if hp, ok := ps.plans[m.HostID]; ok {
				effectiveRoles = append([]string{}, hp.Roles...)
			}
		}
		if effectiveRoles == nil {
			effectiveRoles = []string{}
		}
		nk := nodeKey{targetID: m.TargetID, node: m.Node}
		byNode[nk] = append(byNode[nk], topoMachine{
			Name:    m.Name,
			Kind:    m.EffectiveKind(),
			VMID:    m.VMID,
			PoolID:  m.Extra.PoolID,
			Tags:    m.Extra.Tags,
			Address: firstNonEmpty(m.IPResolved, m.StaticIP()),
			Applied: m.AppliedAt > 0,
			Groups:  tgs,
			Roles:   effectiveRoles,
		})
	}

	pveByNode := map[nodeKey]store.Host{}
	for _, h := range hosts {
		if ver := remote.PVEVersionFromFacts(h.FactsJSON); ver != "" {
			var f remote.Facts
			_ = json.Unmarshal([]byte(h.FactsJSON), &f)
			shortFact := strings.SplitN(strings.TrimSpace(f.Hostname), ".", 2)[0]
			matched := false
			for existing := range byNode {
				if strings.EqualFold(existing.node, h.Name) || (shortFact != "" && strings.EqualFold(existing.node, shortFact)) {
					pveByNode[existing] = h
					matched = true
				}
			}
			if !matched {
				nk := nodeKey{targetID: 0, node: h.Name}
				pveByNode[nk] = h
				if _, ok := byNode[nk]; !ok {
					byNode[nk] = []topoMachine{}
				}
			}
		}
	}

	nodeKeys := make([]nodeKey, 0, len(byNode))
	for nk := range byNode {
		nodeKeys = append(nodeKeys, nk)
	}
	sort.Slice(nodeKeys, func(i, j int) bool {
		if nodeKeys[i].targetID != nodeKeys[j].targetID {
			return nodeKeys[i].targetID < nodeKeys[j].targetID
		}
		return nodeKeys[i].node < nodeKeys[j].node
	})
	out := make([]topoNode, len(nodeKeys))
	for i, nk := range nodeKeys {
		tn := topoNode{
			TargetID:   nk.targetID,
			TargetName: targetNames[nk.targetID],
			Node:       nk.node,
			Machines:   byNode[nk],
		}
		if h, ok := pveByNode[nk]; ok {
			tn.HostID = h.ID
			tn.HostName = h.Name
			tn.PVEVersion = remote.PVEVersionFromFacts(h.FactsJSON)
			if hp, ok := ps.plans[h.ID]; ok && len(hp.Roles) > 0 {
				tn.HostRoles = append([]string{}, hp.Roles...)
			}
		}
		out[i] = tn
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}
