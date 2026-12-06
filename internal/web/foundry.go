package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

// ------------------------------------------------------------ Custom Blueprints (Mini Foundry)

var allowedLockedBlueprintFields = map[string]bool{
	"cores": true, "memory_mb": true, "disk_gb": true, "swap_mb": true,
	"pool_id": true, "storage": true, "bridge": true, "template": true,
	"vm_source": true, "template_vm_id": true, "cloud_image": true, "ssh_user": true,
	"ip_mode": true, "vlan_id": true, "dns_servers": true, "tags": true,
	"on_boot": true, "nesting": true, "agent_enabled": true, "agent_trim": true,
	"serial_console": true, "auto_configure": true, "group_ids": true,
}

var builtinBlueprintNames = map[string]bool{
	"proxmox_lxc": true, "proxmox_vm": true, "web_app_node": true, "db_node": true,
}

type blueprintInputReq struct {
	Name        string                `json:"name"`
	Title       string                `json:"title"`
	Description string                `json:"description"`
	Kind        string                `json:"kind"`
	TargetID    int64                 `json:"target_id"`
	Schema      store.BlueprintSchema `json:"schema"`
}

func parseAndCheckBlueprintInput(s *Server, req blueprintInputReq) (store.CustomBlueprint, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if err := tf.CheckMachineName(name); err != nil {
		return store.CustomBlueprint{}, err
	}
	if builtinBlueprintNames[name] {
		return store.CustomBlueprint{}, tf.CheckError("Blueprint name conflicts with a built-in blueprint.")
	}
	title := strings.TrimSpace(req.Title)
	if title == "" || len(title) > 80 {
		return store.CustomBlueprint{}, tf.CheckError("Blueprint title must be 1 to 80 characters.")
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 300 {
		return store.CustomBlueprint{}, tf.CheckError("Blueprint description must be at most 300 characters.")
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != store.MachineKindLXC && kind != store.MachineKindVM {
		return store.CustomBlueprint{}, tf.CheckError("Blueprint kind must be lxc or vm.")
	}
	if req.TargetID < 0 {
		return store.CustomBlueprint{}, tf.CheckError("Invalid Proxmox target.")
	}
	if req.TargetID > 0 {
		if _, err := store.GetProxmoxTarget(s.db, req.TargetID); errors.Is(err, store.ErrNotFound) {
			return store.CustomBlueprint{}, tf.CheckError("The selected Proxmox target does not exist.")
		} else if err != nil {
			return store.CustomBlueprint{}, err
		}
	}

	sch := req.Schema
	d := &sch.Defaults
	d.PoolID = strings.TrimSpace(d.PoolID)
	d.Storage = strings.TrimSpace(d.Storage)
	d.Bridge = strings.TrimSpace(d.Bridge)
	d.Template = strings.TrimSpace(d.Template)
	d.VMSource = strings.ToLower(strings.TrimSpace(d.VMSource))
	d.CloudImage = strings.TrimSpace(d.CloudImage)
	d.SSHUser = strings.TrimSpace(d.SSHUser)
	d.IPMode = strings.ToLower(strings.TrimSpace(d.IPMode))

	if d.Cores > 0 || d.MemoryMB > 0 || d.DiskGB > 0 {
		c, m, dk := firstPositive(d.Cores, 1), firstPositive(d.MemoryMB, 512), firstPositive(d.DiskGB, 8)
		if err := tf.CheckMachineSize(c, m, dk); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.SwapMB != nil {
		if err := tf.CheckSwapMB(*d.SwapMB); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.PoolID != "" {
		if err := tf.CheckIdent(d.PoolID, "resource pool"); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.Storage != "" {
		if err := tf.CheckIdent(d.Storage, "Proxmox storage"); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.Bridge != "" {
		if err := tf.CheckIdent(d.Bridge, "network bridge"); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.Template != "" && kind == store.MachineKindLXC {
		if err := tf.CheckTemplateID(d.Template); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.VMSource != "" {
		if err := tf.CheckVMSource(d.VMSource); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.TemplateVMID > 0 {
		if err := tf.CheckTemplateVMID(d.TemplateVMID); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.CloudImage != "" {
		if err := tf.CheckCloudImage(d.CloudImage); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.SSHUser != "" {
		if err := tf.CheckSSHUser(d.SSHUser); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	if d.IPMode != "" && d.IPMode != "dhcp" && d.IPMode != "static" {
		return store.CustomBlueprint{}, tf.CheckError("Default IP mode must be static or dhcp.")
	}
	if d.VLANID != 0 {
		if err := tf.CheckVLANID(d.VLANID); err != nil {
			return store.CustomBlueprint{}, err
		}
	}
	cleanDNS, err := tf.CheckDNSServers(d.DNSServers)
	if err != nil {
		return store.CustomBlueprint{}, err
	}
	d.DNSServers = cleanDNS
	cleanTags, err := tf.CheckTagsList(d.Tags)
	if err != nil {
		return store.CustomBlueprint{}, err
	}
	d.Tags = cleanTags

	if sch.MaxCores < 0 || sch.MaxCores > 64 || sch.MaxMemoryMB < 0 || sch.MaxMemoryMB > 262144 || sch.MaxDiskGB < 0 || sch.MaxDiskGB > 4096 {
		return store.CustomBlueprint{}, tf.CheckError("Blueprint size limits are out of range.")
	}

	seenLocked := map[string]bool{}
	cleanLocked := make([]string, 0, len(sch.LockedFields))
	for _, f := range sch.LockedFields {
		k := strings.TrimSpace(f)
		if !allowedLockedBlueprintFields[k] {
			return store.CustomBlueprint{}, tf.CheckError("Unsupported locked blueprint field: " + k)
		}
		if !seenLocked[k] {
			seenLocked[k] = true
			cleanLocked = append(cleanLocked, k)
		}
	}
	sch.LockedFields = cleanLocked

	return store.CustomBlueprint{
		Name:        name,
		Title:       title,
		Description: desc,
		Kind:        kind,
		TargetID:    req.TargetID,
		Schema:      sch,
	}, nil
}

func firstPositive(v, fallback int) int {
	if v > 0 {
		return v
	}
	return fallback
}

func (s *Server) listCustomBlueprints(w http.ResponseWriter, _ *http.Request, _ store.User) {
	bps, err := store.ListCustomBlueprints(s.db)
	if err != nil {
		serverError(w, "list custom blueprints", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blueprints": bps})
}

func (s *Server) createCustomBlueprint(w http.ResponseWriter, r *http.Request, me store.User) {
	var req blueprintInputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	bpIn, err := parseAndCheckBlueprintInput(s, req)
	if err != nil {
		s.failHost(w, r, me, "blueprint.save", "blueprint "+req.Name, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := store.CreateCustomBlueprint(s.db, bpIn, time.Now())
	if errors.Is(err, store.ErrBlueprintNameTaken) {
		s.failHost(w, r, me, "blueprint.save", "blueprint "+bpIn.Name, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create custom blueprint", err)
		return
	}
	s.record(r, me, "blueprint.save", "blueprint "+saved.Name, store.ResultOK,
		fmt.Sprintf("%s (%s, %d locked field(s))", saved.Title, saved.Kind, len(saved.Schema.LockedFields)))
	writeJSON(w, http.StatusCreated, map[string]any{"blueprint": saved})
}

func (s *Server) updateCustomBlueprint(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such custom blueprint.")
		return
	}
	var req blueprintInputReq
	if !readJSONLimit(w, r, &req, 32*1024) {
		return
	}
	bpIn, perr := parseAndCheckBlueprintInput(s, req)
	if perr != nil {
		s.failHost(w, r, me, "blueprint.save", "blueprint "+req.Name, http.StatusBadRequest, perr.Error())
		return
	}
	bpIn.ID = id
	saved, err := store.UpdateCustomBlueprint(s.db, bpIn, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such custom blueprint.")
		return
	}
	if errors.Is(err, store.ErrBlueprintNameTaken) {
		s.failHost(w, r, me, "blueprint.save", "blueprint "+bpIn.Name, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "update custom blueprint", err)
		return
	}
	s.record(r, me, "blueprint.save", "blueprint "+saved.Name, store.ResultOK,
		fmt.Sprintf("updated %s (%d locked field(s))", saved.Title, len(saved.Schema.LockedFields)))
	writeJSON(w, http.StatusOK, map[string]any{"blueprint": saved})
}

func (s *Server) deleteCustomBlueprint(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such custom blueprint.")
		return
	}
	bp, err := store.GetCustomBlueprint(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such custom blueprint.")
		return
	}
	if err != nil {
		serverError(w, "read custom blueprint", err)
		return
	}
	if err := store.DeleteCustomBlueprint(s.db, id); err != nil {
		serverError(w, "delete custom blueprint", err)
		return
	}
	s.record(r, me, "blueprint.delete", "blueprint "+bp.Name, store.ResultOK, bp.Title)
	w.WriteHeader(http.StatusNoContent)
}

func int64SetEqual(a, b []int64) bool {
	sa := append([]int64{}, a...)
	sb := append([]int64{}, b...)
	slices.Sort(sa)
	slices.Sort(sb)
	return slices.Equal(sa, sb)
}

// applyCustomBlueprintConstraints resolves any referenced custom blueprint,
// fills unset defaults, and enforces locked_fields + blueprint size caps.
func (s *Server) applyCustomBlueprintConstraints(req *machineInputReq, strictLock bool) (*store.CustomBlueprint, error) {
	var bp store.CustomBlueprint
	var found bool
	if req.CustomBlueprintID > 0 {
		var err error
		bp, err = store.GetCustomBlueprint(s.db, req.CustomBlueprintID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, tf.CheckError("The selected custom blueprint does not exist.")
		}
		if err != nil {
			return nil, err
		}
		found = true
	} else if strings.HasPrefix(strings.TrimSpace(req.Blueprint), "custom:") {
		slug := strings.TrimPrefix(strings.TrimSpace(req.Blueprint), "custom:")
		var err error
		bp, err = store.GetCustomBlueprintByName(s.db, slug)
		if errors.Is(err, store.ErrNotFound) {
			return nil, tf.CheckError("The selected custom blueprint does not exist.")
		}
		if err != nil {
			return nil, err
		}
		found = true
	}
	if !found {
		return nil, nil
	}

	req.CustomBlueprintID = bp.ID
	req.Blueprint = "custom:" + bp.Name
	if req.Kind != "" && !strings.EqualFold(strings.TrimSpace(req.Kind), bp.Kind) && strictLock {
		return nil, tf.CheckError(fmt.Sprintf("Custom blueprint %q requires machine kind %s.", bp.Title, bp.Kind))
	}
	req.Kind = bp.Kind
	if bp.TargetID > 0 {
		if req.TargetID > 0 && req.TargetID != bp.TargetID && strictLock {
			return nil, tf.CheckError(fmt.Sprintf("Custom blueprint %q is pinned to another Proxmox target.", bp.Title))
		}
		req.TargetID = bp.TargetID
	}

	d := bp.Schema.Defaults
	locked := map[string]bool{}
	for _, f := range bp.Schema.LockedFields {
		locked[f] = true
	}

	lockErr := func(field string) error {
		return tf.CheckError(fmt.Sprintf("Field %q is locked by custom blueprint %q.", field, bp.Title))
	}

	if locked["cores"] && d.Cores > 0 {
		if strictLock && req.Cores != 0 && req.Cores != d.Cores {
			return nil, lockErr("cores")
		}
		req.Cores = d.Cores
	} else if req.Cores == 0 && d.Cores > 0 {
		req.Cores = d.Cores
	}

	if locked["memory_mb"] && d.MemoryMB > 0 {
		if strictLock && req.MemoryMB != 0 && req.MemoryMB != d.MemoryMB {
			return nil, lockErr("memory_mb")
		}
		req.MemoryMB = d.MemoryMB
	} else if req.MemoryMB == 0 && d.MemoryMB > 0 {
		req.MemoryMB = d.MemoryMB
	}

	if locked["disk_gb"] && d.DiskGB > 0 {
		if strictLock && req.DiskGB != 0 && req.DiskGB != d.DiskGB {
			return nil, lockErr("disk_gb")
		}
		req.DiskGB = d.DiskGB
	} else if req.DiskGB == 0 && d.DiskGB > 0 {
		req.DiskGB = d.DiskGB
	}

	if locked["swap_mb"] && d.SwapMB != nil {
		if strictLock && req.SwapMB != nil && *req.SwapMB != *d.SwapMB {
			return nil, lockErr("swap_mb")
		}
		v := *d.SwapMB
		req.SwapMB = &v
	} else if req.SwapMB == nil && d.SwapMB != nil {
		v := *d.SwapMB
		req.SwapMB = &v
	}

	if locked["pool_id"] && d.PoolID != "" {
		if strictLock && strings.TrimSpace(req.PoolID) != "" && strings.TrimSpace(req.PoolID) != d.PoolID {
			return nil, lockErr("pool_id")
		}
		req.PoolID = d.PoolID
	} else if strings.TrimSpace(req.PoolID) == "" && d.PoolID != "" {
		req.PoolID = d.PoolID
	}

	if locked["storage"] && d.Storage != "" {
		if strictLock && strings.TrimSpace(req.Storage) != "" && strings.TrimSpace(req.Storage) != d.Storage {
			return nil, lockErr("storage")
		}
		req.Storage = d.Storage
	} else if strings.TrimSpace(req.Storage) == "" && d.Storage != "" {
		req.Storage = d.Storage
	}

	if locked["bridge"] && d.Bridge != "" {
		if strictLock && strings.TrimSpace(req.Bridge) != "" && strings.TrimSpace(req.Bridge) != d.Bridge {
			return nil, lockErr("bridge")
		}
		req.Bridge = d.Bridge
	} else if strings.TrimSpace(req.Bridge) == "" && d.Bridge != "" {
		req.Bridge = d.Bridge
	}

	if locked["template"] && d.Template != "" {
		if strictLock && strings.TrimSpace(req.Template) != "" && strings.TrimSpace(req.Template) != d.Template {
			return nil, lockErr("template")
		}
		req.Template = d.Template
	} else if strings.TrimSpace(req.Template) == "" && d.Template != "" {
		req.Template = d.Template
	}

	if locked["vm_source"] && d.VMSource != "" {
		if strictLock && strings.TrimSpace(req.VMSource) != "" && strings.ToLower(strings.TrimSpace(req.VMSource)) != d.VMSource {
			return nil, lockErr("vm_source")
		}
		req.VMSource = d.VMSource
	} else if strings.TrimSpace(req.VMSource) == "" && d.VMSource != "" {
		req.VMSource = d.VMSource
	}

	if locked["template_vm_id"] && d.TemplateVMID > 0 {
		if strictLock && req.TemplateVMID != 0 && req.TemplateVMID != d.TemplateVMID {
			return nil, lockErr("template_vm_id")
		}
		req.TemplateVMID = d.TemplateVMID
	} else if req.TemplateVMID == 0 && d.TemplateVMID > 0 {
		req.TemplateVMID = d.TemplateVMID
	}

	if locked["cloud_image"] && d.CloudImage != "" {
		if strictLock && strings.TrimSpace(req.CloudImage) != "" && strings.TrimSpace(req.CloudImage) != d.CloudImage {
			return nil, lockErr("cloud_image")
		}
		req.CloudImage = d.CloudImage
	} else if strings.TrimSpace(req.CloudImage) == "" && d.CloudImage != "" {
		req.CloudImage = d.CloudImage
	}

	if locked["ssh_user"] && d.SSHUser != "" {
		if strictLock && strings.TrimSpace(req.SSHUser) != "" && strings.TrimSpace(req.SSHUser) != d.SSHUser {
			return nil, lockErr("ssh_user")
		}
		req.SSHUser = d.SSHUser
	} else if strings.TrimSpace(req.SSHUser) == "" && d.SSHUser != "" {
		req.SSHUser = d.SSHUser
	}

	if locked["ip_mode"] && d.IPMode != "" {
		if strictLock && strings.TrimSpace(req.IPMode) != "" && strings.ToLower(strings.TrimSpace(req.IPMode)) != d.IPMode {
			return nil, lockErr("ip_mode")
		}
		req.IPMode = d.IPMode
	} else if strings.TrimSpace(req.IPMode) == "" && d.IPMode != "" {
		req.IPMode = d.IPMode
	}

	if locked["vlan_id"] {
		if strictLock && req.VLANID != 0 && req.VLANID != d.VLANID {
			return nil, lockErr("vlan_id")
		}
		req.VLANID = d.VLANID
	} else if req.VLANID == 0 && d.VLANID != 0 {
		req.VLANID = d.VLANID
	}

	if locked["dns_servers"] && len(d.DNSServers) > 0 {
		if strictLock && len(req.DNSServers) > 0 && !slices.Equal(req.DNSServers, d.DNSServers) {
			return nil, lockErr("dns_servers")
		}
		req.DNSServers = append([]string{}, d.DNSServers...)
	} else if len(req.DNSServers) == 0 && len(d.DNSServers) > 0 {
		req.DNSServers = append([]string{}, d.DNSServers...)
	}

	if locked["tags"] && len(d.Tags) > 0 {
		if strictLock && len(req.Tags) > 0 && !slices.Equal(req.Tags, d.Tags) {
			return nil, lockErr("tags")
		}
		req.Tags = append([]string{}, d.Tags...)
	} else if len(req.Tags) == 0 && len(d.Tags) > 0 {
		req.Tags = append([]string{}, d.Tags...)
	}

	if locked["on_boot"] && d.OnBoot != nil {
		if strictLock && req.OnBoot != nil && *req.OnBoot != *d.OnBoot {
			return nil, lockErr("on_boot")
		}
		v := *d.OnBoot
		req.OnBoot = &v
	} else if req.OnBoot == nil && d.OnBoot != nil {
		v := *d.OnBoot
		req.OnBoot = &v
	}

	if locked["nesting"] && d.Nesting != nil {
		if strictLock && req.Features != nil && req.Features.Nesting != nil && *req.Features.Nesting != *d.Nesting {
			return nil, lockErr("nesting")
		}
		v := *d.Nesting
		if req.Features == nil {
			req.Features = &store.LXCFeatures{Nesting: &v}
		} else {
			req.Features.Nesting = &v
		}
	} else if d.Nesting != nil && (req.Features == nil || req.Features.Nesting == nil) {
		v := *d.Nesting
		if req.Features == nil {
			req.Features = &store.LXCFeatures{Nesting: &v}
		} else {
			req.Features.Nesting = &v
		}
	}

	if locked["agent_enabled"] && d.AgentEnabled != nil {
		if strictLock && req.AgentEnabled != nil && *req.AgentEnabled != *d.AgentEnabled {
			return nil, lockErr("agent_enabled")
		}
		v := *d.AgentEnabled
		req.AgentEnabled = &v
	} else if req.AgentEnabled == nil && d.AgentEnabled != nil {
		v := *d.AgentEnabled
		req.AgentEnabled = &v
	}

	if locked["agent_trim"] {
		if strictLock && req.AgentTrim != d.AgentTrim {
			return nil, lockErr("agent_trim")
		}
		req.AgentTrim = d.AgentTrim
	} else if !req.AgentTrim && d.AgentTrim {
		req.AgentTrim = true
	}

	if locked["serial_console"] {
		if strictLock && req.SerialConsole != d.SerialConsole {
			return nil, lockErr("serial_console")
		}
		req.SerialConsole = d.SerialConsole
	} else if !req.SerialConsole && d.SerialConsole {
		req.SerialConsole = true
	}

	if locked["auto_configure"] {
		if strictLock && req.AutoConfigure != d.AutoConfigure {
			return nil, lockErr("auto_configure")
		}
		req.AutoConfigure = d.AutoConfigure
	} else if !req.AutoConfigure && d.AutoConfigure {
		req.AutoConfigure = true
	}

	if locked["group_ids"] && len(d.GroupIDs) > 0 {
		if strictLock && len(req.GroupIDs) > 0 && !int64SetEqual(req.GroupIDs, d.GroupIDs) {
			return nil, lockErr("group_ids")
		}
		req.GroupIDs = append([]int64{}, d.GroupIDs...)
	} else if len(req.GroupIDs) == 0 && len(d.GroupIDs) > 0 {
		req.GroupIDs = append([]int64{}, d.GroupIDs...)
	}

	if strictLock {
		if bp.Schema.MaxCores > 0 && req.Cores > bp.Schema.MaxCores {
			return nil, tf.CheckError(fmt.Sprintf("Blocked by blueprint %q: %d CPU cores exceeds max %d.", bp.Title, req.Cores, bp.Schema.MaxCores))
		}
		if bp.Schema.MaxMemoryMB > 0 && req.MemoryMB > bp.Schema.MaxMemoryMB {
			return nil, tf.CheckError(fmt.Sprintf("Blocked by blueprint %q: %d MB memory exceeds max %d MB.", bp.Title, req.MemoryMB, bp.Schema.MaxMemoryMB))
		}
		if bp.Schema.MaxDiskGB > 0 && req.DiskGB > bp.Schema.MaxDiskGB {
			return nil, tf.CheckError(fmt.Sprintf("Blocked by blueprint %q: %d GB disk exceeds max %d GB.", bp.Title, req.DiskGB, bp.Schema.MaxDiskGB))
		}
	}
	return &bp, nil
}

// ------------------------------------------------------------ Structured Guardrail Rules

var allowedRuleFields = map[string]string{
	"name": "string", "pool_id": "string", "storage": "string", "bridge": "string",
	"node": "string", "template": "string", "ip_mode": "string", "ssh_user": "string",
	"tags": "tags", "cores": "int", "memory_mb": "int", "disk_gb": "int",
	"swap_mb": "int", "vlan_id": "int", "on_boot": "bool", "nesting": "bool",
}

func parseAndCheckGuardrailRule(raw store.GuardrailRule) (store.GuardrailRule, error) {
	name := strings.TrimSpace(raw.Name)
	if name == "" || len(name) > 80 {
		return store.GuardrailRule{}, tf.CheckError("Rule name must be 1 to 80 characters.")
	}
	kind := strings.ToLower(strings.TrimSpace(raw.Kind))
	if kind == "" {
		kind = "all"
	}
	if kind != "all" && kind != store.MachineKindLXC && kind != store.MachineKindVM {
		return store.GuardrailRule{}, tf.CheckError("Rule scope must be all, lxc, or vm.")
	}
	field := strings.ToLower(strings.TrimSpace(raw.Field))
	ftype, ok := allowedRuleFields[field]
	if !ok {
		return store.GuardrailRule{}, tf.CheckError("Unsupported guardrail rule field.")
	}
	op := strings.ToLower(strings.TrimSpace(raw.Op))
	if op != "required" && op != "starts_with" && op != "equals" && op != "lte" && op != "in" {
		return store.GuardrailRule{}, tf.CheckError("Unsupported rule condition operator.")
	}
	val := strings.TrimSpace(raw.Value)
	if op != "required" && val == "" {
		return store.GuardrailRule{}, tf.CheckError("Rule condition requires a comparison value.")
	}
	if op == "lte" {
		if ftype != "int" {
			return store.GuardrailRule{}, tf.CheckError("The <= condition only applies to numeric fields.")
		}
		if n, err := strconv.Atoi(val); err != nil || n < 0 {
			return store.GuardrailRule{}, tf.CheckError("The <= threshold must be a non-negative integer.")
		}
	}
	if op == "equals" && ftype == "bool" && val != "true" && val != "false" {
		return store.GuardrailRule{}, tf.CheckError("Boolean rule value must be true or false.")
	}
	action := strings.ToLower(strings.TrimSpace(raw.Action))
	if action == "" {
		action = "warn"
	}
	if action != "warn" && action != "block" {
		return store.GuardrailRule{}, tf.CheckError("Rule action must be warn or block.")
	}
	msg := strings.TrimSpace(raw.Message)
	if len(msg) > 200 {
		return store.GuardrailRule{}, tf.CheckError("Custom rule message must be at most 200 characters.")
	}
	return store.GuardrailRule{
		ID:      raw.ID,
		Name:    name,
		Kind:    kind,
		Field:   field,
		Op:      op,
		Value:   val,
		Action:  action,
		Message: msg,
		Enabled: raw.Enabled,
	}, nil
}

func machineRuleFieldValue(field string, m store.Machine) (strVal string, intVal int, boolVal bool, tags []string) {
	switch field {
	case "name":
		return m.Name, 0, false, nil
	case "pool_id":
		return m.Extra.PoolID, 0, false, nil
	case "storage":
		return m.Storage, 0, false, nil
	case "bridge":
		return m.Bridge, 0, false, nil
	case "node":
		return m.Node, 0, false, nil
	case "template":
		return m.Template, 0, false, nil
	case "ip_mode":
		return m.IPMode, 0, false, nil
	case "ssh_user":
		return m.EffectiveSSHUser(), 0, false, nil
	case "tags":
		return strings.Join(m.Extra.Tags, ","), 0, false, m.Extra.Tags
	case "cores":
		return strconv.Itoa(m.Cores), m.Cores, false, nil
	case "memory_mb":
		return strconv.Itoa(m.MemoryMB), m.MemoryMB, false, nil
	case "disk_gb":
		return strconv.Itoa(m.DiskGB), m.DiskGB, false, nil
	case "swap_mb":
		s := m.EffectiveSwapMB()
		return strconv.Itoa(s), s, false, nil
	case "vlan_id":
		return strconv.Itoa(m.Extra.VLANID), m.Extra.VLANID, false, nil
	case "on_boot":
		b := m.EffectiveOnBoot()
		return strconv.FormatBool(b), 0, b, nil
	case "nesting":
		n, _, _ := m.EffectiveFeatures()
		return strconv.FormatBool(n), 0, n, nil
	}
	return "", 0, false, nil
}

// evaluateSingleGuardrailRule checks whether machine m satisfies rule.
// Returns (true, "") when satisfied or not applicable, or (false, humanMessage).
func evaluateSingleGuardrailRule(rule store.GuardrailRule, m store.Machine) (bool, string) {
	if !rule.Enabled {
		return true, ""
	}
	if rule.Kind != "all" && rule.Kind != m.EffectiveKind() {
		return true, ""
	}
	if (rule.Field == "swap_mb" || rule.Field == "nesting") && m.EffectiveKind() != store.MachineKindLXC {
		return true, ""
	}
	if rule.Field == "ssh_user" && m.EffectiveKind() != store.MachineKindVM {
		return true, ""
	}

	ftype := allowedRuleFields[rule.Field]
	strVal, intVal, boolVal, tags := machineRuleFieldValue(rule.Field, m)
	fail := func(defaultDetail string) (bool, string) {
		if rule.Message != "" {
			return false, fmt.Sprintf("Rule %q: %s", rule.Name, rule.Message)
		}
		return false, fmt.Sprintf("Rule %q: %s", rule.Name, defaultDetail)
	}

	switch rule.Op {
	case "required":
		switch ftype {
		case "tags":
			if len(tags) == 0 {
				return fail("at least one tag is required.")
			}
		case "int":
			if intVal <= 0 {
				return fail(rule.Field + " must be set (> 0).")
			}
		case "bool":
			if !boolVal {
				return fail(rule.Field + " must be enabled.")
			}
		default:
			if strings.TrimSpace(strVal) == "" {
				return fail(rule.Field + " is required.")
			}
		}
	case "starts_with":
		if strVal == "" || !strings.HasPrefix(strVal, rule.Value) {
			return fail(fmt.Sprintf("%s must start with %q.", rule.Field, rule.Value))
		}
	case "equals":
		if strVal != rule.Value {
			return fail(fmt.Sprintf("%s must equal %q (got %q).", rule.Field, rule.Value, strVal))
		}
	case "lte":
		lim, err := strconv.Atoi(rule.Value)
		if err == nil && intVal > lim {
			return fail(fmt.Sprintf("%s (%d) exceeds max %d.", rule.Field, intVal, lim))
		}
	case "in":
		allowed := strings.FieldsFunc(rule.Value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
		if ftype == "tags" {
			matched := false
			for _, t := range tags {
				if slices.Contains(allowed, t) {
					matched = true
					break
				}
			}
			if !matched {
				return fail(fmt.Sprintf("tags must include one of [%s].", strings.Join(allowed, ", ")))
			}
		} else if !slices.Contains(allowed, strVal) {
			return fail(fmt.Sprintf("%s (%q) must be in [%s].", rule.Field, strVal, strings.Join(allowed, ", ")))
		}
	}
	return true, ""
}

func evaluateGuardrailRulesForMachine(rules []store.GuardrailRule, m store.Machine) (blocked, warnings []string) {
	for _, r := range rules {
		ok, msg := evaluateSingleGuardrailRule(r, m)
		if ok {
			continue
		}
		if r.Action == "block" {
			blocked = append(blocked, msg)
		} else {
			warnings = append(warnings, msg)
		}
	}
	return blocked, warnings
}

func (s *Server) listGuardrailRules(w http.ResponseWriter, _ *http.Request, _ store.User) {
	rules, err := store.ListGuardrailRules(s.db)
	if err != nil {
		serverError(w, "list guardrail rules", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) createGuardrailRule(w http.ResponseWriter, r *http.Request, me store.User) {
	var raw store.GuardrailRule
	if !readJSON(w, r, &raw) {
		return
	}
	rule, err := parseAndCheckGuardrailRule(raw)
	if err != nil {
		s.failHost(w, r, me, "guardrails.rule.save", "rule "+raw.Name, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := store.CreateGuardrailRule(s.db, rule, time.Now())
	if errors.Is(err, store.ErrGuardrailRuleTaken) {
		s.failHost(w, r, me, "guardrails.rule.save", "rule "+rule.Name, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "create guardrail rule", err)
		return
	}
	s.record(r, me, "guardrails.rule.save", "rule "+saved.Name, store.ResultOK,
		fmt.Sprintf("%s %s %s %s → %s", saved.Kind, saved.Field, saved.Op, saved.Value, saved.Action))
	writeJSON(w, http.StatusCreated, map[string]any{"rule": saved})
}

func (s *Server) updateGuardrailRule(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such guardrail rule.")
		return
	}
	var raw store.GuardrailRule
	if !readJSON(w, r, &raw) {
		return
	}
	raw.ID = id
	rule, perr := parseAndCheckGuardrailRule(raw)
	if perr != nil {
		s.failHost(w, r, me, "guardrails.rule.save", "rule "+raw.Name, http.StatusBadRequest, perr.Error())
		return
	}
	saved, err := store.UpdateGuardrailRule(s.db, rule)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such guardrail rule.")
		return
	}
	if errors.Is(err, store.ErrGuardrailRuleTaken) {
		s.failHost(w, r, me, "guardrails.rule.save", "rule "+rule.Name, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, "update guardrail rule", err)
		return
	}
	s.record(r, me, "guardrails.rule.save", "rule "+saved.Name, store.ResultOK,
		fmt.Sprintf("%s %s %s %s → %s (enabled=%t)", saved.Kind, saved.Field, saved.Op, saved.Value, saved.Action, saved.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"rule": saved})
}

func (s *Server) deleteGuardrailRule(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such guardrail rule.")
		return
	}
	rule, err := store.GetGuardrailRule(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such guardrail rule.")
		return
	}
	if err != nil {
		serverError(w, "read guardrail rule", err)
		return
	}
	if err := store.DeleteGuardrailRule(s.db, id); err != nil {
		serverError(w, "delete guardrail rule", err)
		return
	}
	s.record(r, me, "guardrails.rule.delete", "rule "+rule.Name, store.ResultOK, "deleted")
	w.WriteHeader(http.StatusNoContent)
}

// ------------------------------------------------------------ Operator Draft Machine Requests

type machineRequestInput struct {
	machineInputReq
	Note string `json:"note"`
}

func (s *Server) listMachineRequests(w http.ResponseWriter, _ *http.Request, _ store.User) {
	reqs, err := store.ListMachineRequests(s.db)
	if err != nil {
		serverError(w, "list machine requests", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": reqs})
}

func (s *Server) createMachineRequest(w http.ResponseWriter, r *http.Request, me store.User) {
	var body machineRequestInput
	if !readJSONLimit(w, r, &body, 32*1024) {
		return
	}
	note := strings.TrimSpace(body.Note)
	if len(note) > 300 {
		writeError(w, http.StatusBadRequest, "Request note must be at most 300 characters.")
		return
	}
	req := body.machineInputReq
	req.VMID = 0
	req.InitialPassword = "" // never store passwords inside machine_requests

	bp, err := s.applyCustomBlueprintConstraints(&req, true)
	if err != nil {
		s.failHost(w, r, me, "machine.request.submit", "request "+req.Name, http.StatusBadRequest, err.Error())
		return
	}
	targetID, pTarget, hasTarget, err := s.resolveTargetForMachineInput(req.TargetID)
	if err != nil {
		var cerr tf.CheckError
		if errors.As(err, &cerr) {
			s.failHost(w, r, me, "machine.request.submit", "request "+req.Name, http.StatusBadRequest, err.Error())
			return
		}
		serverError(w, "resolve Proxmox target", err)
		return
	}
	if hasTarget {
		applyTargetDefaultsToReq(&req, pTarget.Defaults)
	}
	req.TargetID = targetID

	mIn, staticIP, err := parseAndCheckMachineInput(req, false)
	if err != nil {
		s.failHost(w, r, me, "machine.request.submit", "request "+req.Name, http.StatusBadRequest, err.Error())
		return
	}
	mIn.TargetID = targetID
	if err := store.MachineConflict(s.db, mIn.Name, staticIP); err != nil {
		s.failHost(w, r, me, "machine.request.submit", "request "+mIn.Name, http.StatusConflict, err.Error())
		return
	}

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
	gr := evaluateMachineFormGuardrails(policy, targetPtr, mIn, bp, false, rules)
	if gr.Status == guardrailStatusBlocked {
		s.failHost(w, r, me, "machine.request.submit", "request "+mIn.Name, http.StatusBadRequest, strings.Join(gr.Items, " "))
		return
	}

	rawPayload, err := json.Marshal(req)
	if err != nil {
		serverError(w, "encode machine request", err)
		return
	}
	saved, err := store.CreateMachineRequest(s.db, store.MachineRequest{
		RequestedBy: me.Username,
		TargetID:    targetID,
		Name:        mIn.Name,
		Kind:        mIn.EffectiveKind(),
		PayloadJSON: string(rawPayload),
		Note:        note,
		Warnings:    gr.Items,
	}, time.Now())
	if err != nil {
		serverError(w, "save machine request", err)
		return
	}
	s.record(r, me, "machine.request.submit", "request "+saved.Name, store.ResultOK,
		fmt.Sprintf("%s (%s, %d CPU, %d MB)", saved.Kind, saved.Name, mIn.Cores, mIn.MemoryMB))
	writeJSON(w, http.StatusCreated, map[string]any{"request": saved})
}

func (s *Server) approveMachineRequest(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such machine request.")
		return
	}
	mr, err := store.GetMachineRequest(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such machine request.")
		return
	}
	if err != nil {
		serverError(w, "read machine request", err)
		return
	}
	if mr.Status != "pending" {
		writeError(w, http.StatusConflict, "This machine request has already been decided.")
		return
	}
	var decision struct {
		Note string `json:"decision_note"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &decision) {
			return
		}
	}
	var req machineInputReq
	if err := json.Unmarshal([]byte(mr.PayloadJSON), &req); err != nil {
		serverError(w, "decode machine request", err)
		return
	}
	created, ok := s.createMachineFromInput(w, r, me, "machine.request.approve", req)
	if !ok {
		return
	}
	resolved, err := store.ResolveMachineRequest(s.db, mr.ID, "approved", me.Username, strings.TrimSpace(decision.Note), created.ID, time.Now())
	if err != nil {
		serverError(w, "mark machine request approved", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"request": resolved, "machine": created})
}

func (s *Server) rejectMachineRequest(w http.ResponseWriter, r *http.Request, me store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "There is no such machine request.")
		return
	}
	mr, err := store.GetMachineRequest(s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "There is no such machine request.")
		return
	}
	if err != nil {
		serverError(w, "read machine request", err)
		return
	}
	var body struct {
		Note string `json:"decision_note"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &body) {
			return
		}
	}
	resolved, err := store.ResolveMachineRequest(s.db, mr.ID, "rejected", me.Username, strings.TrimSpace(body.Note), 0, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusConflict, "This machine request has already been decided.")
		return
	}
	if err != nil {
		serverError(w, "reject machine request", err)
		return
	}
	s.record(r, me, "machine.request.reject", "request "+mr.Name, store.ResultOK, strings.TrimSpace(body.Note))
	writeJSON(w, http.StatusOK, map[string]any{"request": resolved})
}

// ------------------------------------------------------------ Policy Campaigns

type policyFinding struct {
	Severity   string `json:"severity"` // warn | block
	Source     string `json:"source"`   // quota | default | rule
	Message    string `json:"message"`
	Remediable bool   `json:"remediable"`
}

type policyScanItem struct {
	MachineID        int64           `json:"machine_id"`
	Name             string          `json:"name"`
	TargetID         int64           `json:"target_id"`
	TargetName       string          `json:"target_name"`
	Kind             string          `json:"kind"`
	Applied          bool            `json:"applied"`
	Findings         []policyFinding `json:"findings"`
	RemediableFields []string        `json:"remediable_fields"`
	CanRemediate     bool            `json:"can_remediate"`
}

func scanMachineCompliance(m store.Machine, t *store.ProxmoxTarget, policy GuardrailPolicy, rules []store.GuardrailRule) (policyScanItem, store.Machine, bool) {
	var findings []policyFinding
	var remFields []string
	remediated := m

	if msg := checkMachineQuota(policy, m.Cores, m.MemoryMB, m.DiskGB); msg != "" {
		findings = append(findings, policyFinding{Severity: "block", Source: "quota", Message: msg})
	}
	if t != nil {
		def := t.Defaults
		if def.NamingPrefix != "" && !strings.HasPrefix(m.Name, def.NamingPrefix) {
			findings = append(findings, policyFinding{
				Severity: "warn",
				Source:   "default",
				Message:  fmt.Sprintf("Name %q does not match target naming prefix %q (requires recreate to rename).", m.Name, def.NamingPrefix),
			})
		}
		if def.DefaultPoolID != "" && m.Extra.PoolID == "" {
			findings = append(findings, policyFinding{
				Severity:   "warn",
				Source:     "default",
				Message:    fmt.Sprintf("Missing default pool_id %q.", def.DefaultPoolID),
				Remediable: true,
			})
			remediated.Extra.PoolID = def.DefaultPoolID
			remFields = append(remFields, "pool_id="+def.DefaultPoolID)
		}
		if def.DefaultTags != "" {
			wantTags := strings.FieldsFunc(def.DefaultTags, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
			var missing []string
			for _, wt := range wantTags {
				if !slices.Contains(m.Extra.Tags, wt) {
					missing = append(missing, wt)
				}
			}
			if len(missing) > 0 {
				findings = append(findings, policyFinding{
					Severity:   "warn",
					Source:     "default",
					Message:    fmt.Sprintf("Missing default tag(s): %s.", strings.Join(missing, ", ")),
					Remediable: true,
				})
				remediated.Extra.Tags = append(append([]string{}, m.Extra.Tags...), missing...)
				remFields = append(remFields, "tags+="+strings.Join(missing, ","))
			}
		}
	}

	for _, rule := range rules {
		ok, msg := evaluateSingleGuardrailRule(rule, m)
		if ok {
			continue
		}
		remediable := false
		if rule.Op == "equals" && rule.Field == "pool_id" && rule.Value != "" {
			remediated.Extra.PoolID = rule.Value
			remFields = append(remFields, "pool_id="+rule.Value)
			remediable = true
		} else if rule.Op == "equals" && rule.Field == "on_boot" && (rule.Value == "true" || rule.Value == "false") {
			v := rule.Value == "true"
			remediated.Extra.OnBoot = &v
			remFields = append(remFields, "on_boot="+rule.Value)
			remediable = true
		} else if rule.Op == "required" && rule.Field == "on_boot" {
			v := true
			remediated.Extra.OnBoot = &v
			remFields = append(remFields, "on_boot=true")
			remediable = true
		}
		findings = append(findings, policyFinding{
			Severity:   rule.Action,
			Source:     "rule",
			Message:    msg,
			Remediable: remediable,
		})
	}

	tName := ""
	if t != nil {
		tName = t.Name
	}
	item := policyScanItem{
		MachineID:        m.ID,
		Name:             m.Name,
		TargetID:         m.TargetID,
		TargetName:       tName,
		Kind:             m.EffectiveKind(),
		Applied:          m.AppliedAt > 0,
		Findings:         findings,
		RemediableFields: remFields,
		CanRemediate:     len(remFields) > 0,
	}
	return item, remediated, len(findings) > 0
}

func (s *Server) policyScan(w http.ResponseWriter, _ *http.Request, _ store.User) {
	machines, err := store.ListMachines(s.db)
	if err != nil {
		serverError(w, "list machines", err)
		return
	}
	targets, err := store.ListProxmoxTargets(s.db)
	if err != nil {
		serverError(w, "list Proxmox targets", err)
		return
	}
	targetMap := map[int64]*store.ProxmoxTarget{}
	for i := range targets {
		targetMap[targets[i].ID] = &targets[i]
	}
	policy, err := s.loadGuardrailPolicy()
	if err != nil {
		serverError(w, "read guardrail policy", err)
		return
	}
	rules, err := store.ListGuardrailRules(s.db)
	if err != nil {
		serverError(w, "list guardrail rules", err)
		return
	}

	var scanned, compliant int
	items := []policyScanItem{}
	for _, m := range machines {
		if m.PendingDelete {
			continue
		}
		scanned++
		item, _, dirty := scanMachineCompliance(m, targetMap[m.TargetID], policy, rules)
		if !dirty {
			compliant++
			continue
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scanned":       scanned,
		"compliant":     compliant,
		"non_compliant": len(items),
		"items":         items,
	})
}

func (s *Server) policyRemediate(w http.ResponseWriter, r *http.Request, me store.User) {
	var body struct {
		MachineIDs []int64 `json:"machine_ids"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &body) {
			return
		}
	}
	wantSet := map[int64]bool{}
	for _, id := range body.MachineIDs {
		wantSet[id] = true
	}

	machines, err := store.ListMachines(s.db)
	if err != nil {
		serverError(w, "list machines", err)
		return
	}
	targets, err := store.ListProxmoxTargets(s.db)
	if err != nil {
		serverError(w, "list Proxmox targets", err)
		return
	}
	targetMap := map[int64]*store.ProxmoxTarget{}
	for i := range targets {
		targetMap[targets[i].ID] = &targets[i]
	}
	policy, _ := s.loadGuardrailPolicy()
	rules, _ := store.ListGuardrailRules(s.db)

	var updatedNames []string
	affectedTargets := map[int64]bool{}
	for _, m := range machines {
		if m.PendingDelete {
			continue
		}
		if len(wantSet) > 0 && !wantSet[m.ID] {
			continue
		}
		item, remediated, dirty := scanMachineCompliance(m, targetMap[m.TargetID], policy, rules)
		if !dirty || !item.CanRemediate {
			continue
		}
		if remediated.AppliedAt > 0 && machineTFSpecSignature(m) != machineTFSpecSignature(remediated) {
			remediated.Extra.ConfigPending = true
		}
		if err := store.UpdateMachine(s.db, remediated); err != nil {
			serverError(w, "remediate machine", err)
			return
		}
		s.clearPendingPlan(remediated.TargetID)
		affectedTargets[remediated.TargetID] = true
		updatedNames = append(updatedNames, remediated.Name)
	}

	targetIDs := make([]int64, 0, len(affectedTargets))
	for tid := range affectedTargets {
		targetIDs = append(targetIDs, tid)
	}
	slices.Sort(targetIDs)

	if len(updatedNames) > 0 {
		s.record(r, me, "policy.remediate", "machines", store.ResultOK, strings.Join(updatedNames, ", "))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"updated":    len(updatedNames),
		"machines":   updatedNames,
		"target_ids": targetIDs,
	})
}
