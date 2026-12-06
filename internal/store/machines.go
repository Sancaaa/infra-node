package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrMachineNameTaken = errors.New("Another machine already has that name.")
	ErrMachineIPTaken   = errors.New("Another host or machine already has that IP address.")
	ErrNameIsMachine    = errors.New("A machine already has that name.")
)

const (
	MachineKindLXC = "lxc"
	MachineKindVM  = "vm"
)

type LXCFeatures struct {
	Nesting *bool `json:"nesting,omitempty"`
	Keyctl  bool  `json:"keyctl,omitempty"`
	Fuse    bool  `json:"fuse,omitempty"`
}

type LXCMountPoint struct {
	Volume   string `json:"volume"`
	Size     string `json:"size,omitempty"`
	Path     string `json:"path"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

type ExtraNIC struct {
	Bridge  string `json:"bridge"`
	VLANID  int    `json:"vlan_id,omitempty"`
	IPMode  string `json:"ip_mode,omitempty"` // "dhcp" | "static"
	IPCIDR  string `json:"ip_cidr,omitempty"`
	Gateway string `json:"gateway,omitempty"`
}

type ExtraDisk struct {
	Storage   string `json:"storage"`
	Interface string `json:"interface"`
	SizeGB    int    `json:"size_gb"`
}

// MachineExtra holds blueprint, LXC, and QEMU VM parameters stored in machines.extra_json.
type MachineExtra struct {
	Blueprint          string          `json:"blueprint,omitempty"`
	PoolID             string          `json:"pool_id,omitempty"`
	Tags               []string        `json:"tags,omitempty"`
	OnBoot             *bool           `json:"on_boot,omitempty"`
	SwapMB             *int            `json:"swap_mb,omitempty"`
	Features           *LXCFeatures    `json:"features,omitempty"`
	MountPoints        []LXCMountPoint `json:"mount_points,omitempty"`
	HasInitialPassword bool            `json:"has_initial_password,omitempty"`
	ConfigPending      bool            `json:"config_pending,omitempty"`
	VMSource           string          `json:"vm_source,omitempty"`       // "clone" | "cloud_image"
	TemplateVMID       int             `json:"template_vm_id,omitempty"`  // source VM template ID when vm_source == "clone"
	CloudImage         string          `json:"cloud_image,omitempty"`     // volid when vm_source == "cloud_image"
	SSHUser            string          `json:"ssh_user,omitempty"`        // cloud-init SSH user (e.g. ubuntu, debian)
	VLANID             int             `json:"vlan_id,omitempty"`         // optional VLAN tag (1-4094)
	DiskInterface      string          `json:"disk_interface,omitempty"`  // e.g. scsi0, virtio0
	DNSServers         []string        `json:"dns_servers,omitempty"`     // optional DNS servers
	ExtraDisks         []ExtraDisk     `json:"extra_disks,omitempty"`
	ExtraNICs          []ExtraNIC      `json:"extra_nics,omitempty"`
	AgentEnabled       *bool           `json:"agent_enabled,omitempty"`
	AgentTrim          bool            `json:"agent_trim,omitempty"`
	SerialConsole      bool            `json:"serial_console,omitempty"`
	UserDataFileID     string          `json:"user_data_file_id,omitempty"`
	CloudInitPackages  []string        `json:"cloud_init_packages,omitempty"`
	UserData           string          `json:"user_data,omitempty"`
}

func (e MachineExtra) isZero() bool {
	return e.Blueprint == "" && e.PoolID == "" && len(e.Tags) == 0 &&
		e.OnBoot == nil && e.SwapMB == nil && e.Features == nil &&
		len(e.MountPoints) == 0 && !e.HasInitialPassword && !e.ConfigPending &&
		e.VMSource == "" && e.TemplateVMID == 0 && e.CloudImage == "" &&
		e.SSHUser == "" && e.VLANID == 0 && e.DiskInterface == "" &&
		len(e.DNSServers) == 0 && len(e.ExtraDisks) == 0 && len(e.ExtraNICs) == 0 &&
		e.AgentEnabled == nil && !e.AgentTrim && !e.SerialConsole &&
		e.UserDataFileID == "" && len(e.CloudInitPackages) == 0 && e.UserData == ""
}

// Machine is a Proxmox LXC container or QEMU VM managed by Terraform (IM7, OD-43, OD-46).
type Machine struct {
	ID            int64        `json:"id"`
	TargetID      int64        `json:"target_id"`
	Name          string       `json:"name"`
	Kind          string       `json:"kind"`
	Node          string       `json:"node"`
	VMID          int          `json:"vm_id"`
	Cores         int          `json:"cores"`
	MemoryMB      int          `json:"memory_mb"`
	DiskGB        int          `json:"disk_gb"`
	Storage       string       `json:"storage"`
	Bridge        string       `json:"bridge"`
	Template      string       `json:"template"`
	IPMode        string       `json:"ip_mode"`
	IPCIDR        string       `json:"ip_cidr,omitempty"`
	Gateway       string       `json:"gateway,omitempty"`
	AutoConfigure bool         `json:"auto_configure"`
	GroupIDs      []int64      `json:"group_ids"`
	HostID        int64        `json:"host_id,omitempty"`
	IPResolved    string       `json:"ip_resolved,omitempty"`
	ExtraJSON     string       `json:"-"`
	Extra         MachineExtra `json:"extra,omitempty"`
	AppliedSpec   string       `json:"-"` // "cores:memory_mb:disk_gb" of the last apply
	AppliedAt     int64        `json:"applied_at,omitempty"`
	PendingDelete bool         `json:"pending_delete,omitempty"`
	CreatedAt     int64        `json:"created_at"`
}

func (m Machine) EffectiveKind() string {
	if m.Kind == MachineKindVM {
		return MachineKindVM
	}
	return MachineKindLXC
}

func (m Machine) EffectiveSSHUser() string {
	if u := strings.TrimSpace(m.Extra.SSHUser); u != "" {
		return u
	}
	return "root"
}

// MachineRef identifies the machine that owns a host (for the Hosts page).
type MachineRef struct {
	ID   int64
	Name string
}

// SizeSpec encodes the resizable fields so "will change" is a plain comparison.
func (m Machine) SizeSpec() string {
	return fmt.Sprintf("%d:%d:%d", m.Cores, m.MemoryMB, m.DiskGB)
}

// StaticIP returns the bare IPv4 address when ip_mode is static.
func (m Machine) StaticIP() string {
	if m.IPMode != "static" || m.IPCIDR == "" {
		return ""
	}
	ip, _, _ := strings.Cut(m.IPCIDR, "/")
	return ip
}

func (m Machine) EffectiveOnBoot() bool {
	if m.Extra.OnBoot != nil {
		return *m.Extra.OnBoot
	}
	return true
}

func (m Machine) EffectiveSwapMB() int {
	if m.Extra.SwapMB != nil {
		return *m.Extra.SwapMB
	}
	return 512
}

func (m Machine) EffectiveFeatures() (nesting, keyctl, fuse bool) {
	nesting = true
	if m.Extra.Features != nil {
		if m.Extra.Features.Nesting != nil {
			nesting = *m.Extra.Features.Nesting
		}
		keyctl = m.Extra.Features.Keyctl
		fuse = m.Extra.Features.Fuse
	}
	return nesting, keyctl, fuse
}

func (m Machine) EffectiveAgentEnabled() bool {
	if m.Extra.AgentEnabled != nil {
		return *m.Extra.AgentEnabled
	}
	return true
}

func (m Machine) HasPendingChange() bool {
	return m.AppliedAt == 0 || m.PendingDelete || m.SizeSpec() != m.AppliedSpec || m.Extra.ConfigPending
}

const machineColumns = `id, target_id, name, kind, node, vm_id, cores, memory_mb, disk_gb,
	storage, bridge, template, ip_mode, ip_cidr, gateway,
	auto_configure, group_ids, host_id, ip_resolved, extra_json, applied_spec, applied_at, pending_delete, created_at`

func scanMachine(row hostScanner) (Machine, error) {
	var m Machine
	var autoCfg, pendingDel int
	var groupJSON string
	var hostID sql.NullInt64
	err := row.Scan(
		&m.ID, &m.TargetID, &m.Name, &m.Kind, &m.Node, &m.VMID, &m.Cores, &m.MemoryMB, &m.DiskGB,
		&m.Storage, &m.Bridge, &m.Template, &m.IPMode, &m.IPCIDR, &m.Gateway,
		&autoCfg, &groupJSON, &hostID, &m.IPResolved, &m.ExtraJSON, &m.AppliedSpec, &m.AppliedAt, &pendingDel, &m.CreatedAt,
	)
	if err != nil {
		return Machine{}, err
	}
	if m.Kind == "" {
		m.Kind = MachineKindLXC
	}
	m.AutoConfigure, m.PendingDelete = autoCfg == 1, pendingDel == 1
	if hostID.Valid {
		m.HostID = hostID.Int64
	}
	m.GroupIDs = []int64{}
	if groupJSON != "" {
		_ = json.Unmarshal([]byte(groupJSON), &m.GroupIDs)
	}
	if m.ExtraJSON != "" {
		_ = json.Unmarshal([]byte(m.ExtraJSON), &m.Extra)
	}
	return m, nil
}

// MachineConflict checks whether name or staticIP collides with an existing
// machine, host or group.
func MachineConflict(db *sql.DB, name, staticIP string) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM machines WHERE name = ?`, name).Scan(&n); err != nil {
		return fmt.Errorf("check machine name: %w", err)
	}
	if n > 0 {
		return ErrMachineNameTaken
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM hosts WHERE name = ?`, name).Scan(&n); err != nil {
		return fmt.Errorf("check host name: %w", err)
	}
	if n > 0 {
		return ErrHostNameTaken
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM groups WHERE name = ?`, name).Scan(&n); err != nil {
		return fmt.Errorf("check group name: %w", err)
	}
	if n > 0 {
		return ErrNameIsGroup
	}
	if staticIP == "" {
		return nil
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM hosts WHERE address = ? AND port = 22`, staticIP).Scan(&n); err != nil {
		return fmt.Errorf("check host IP: %w", err)
	}
	if n > 0 {
		return ErrMachineIPTaken
	}
	rows, err := db.Query(`SELECT ip_cidr FROM machines WHERE ip_mode = 'static'`)
	if err != nil {
		return fmt.Errorf("check machine IPs: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return err
		}
		if ip, _, _ := strings.Cut(cidr, "/"); ip == staticIP {
			return ErrMachineIPTaken
		}
	}
	return rows.Err()
}

func CreateMachine(db *sql.DB, m Machine, now time.Time) (Machine, error) {
	if m.TargetID == 0 {
		var defID int64
		if err := db.QueryRow(`SELECT id FROM proxmox_targets ORDER BY is_default DESC, id ASC LIMIT 1`).Scan(&defID); err == nil {
			m.TargetID = defID
		}
	}
	if m.GroupIDs == nil {
		m.GroupIDs = []int64{}
	}
	m.Kind = m.EffectiveKind()
	if m.ExtraJSON == "" && !m.Extra.isZero() {
		raw, err := json.Marshal(m.Extra)
		if err != nil {
			return Machine{}, fmt.Errorf("encode machine extra: %w", err)
		}
		m.ExtraJSON = string(raw)
	}
	groupJSON, _ := json.Marshal(m.GroupIDs)
	res, err := db.Exec(`INSERT INTO machines (
		target_id, name, kind, node, vm_id, cores, memory_mb, disk_gb,
		storage, bridge, template, ip_mode, ip_cidr, gateway,
		auto_configure, group_ids, ip_resolved, extra_json, applied_spec, applied_at, pending_delete, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.TargetID, m.Name, m.Kind, m.Node, m.VMID, m.Cores, m.MemoryMB, m.DiskGB,
		m.Storage, m.Bridge, m.Template, m.IPMode, m.IPCIDR, m.Gateway,
		b2i(m.AutoConfigure), string(groupJSON), m.IPResolved, m.ExtraJSON, m.AppliedSpec, m.AppliedAt, b2i(m.PendingDelete), now.Unix())
	if isUniqueViolation(err) {
		return Machine{}, ErrMachineNameTaken
	}
	if err != nil {
		return Machine{}, fmt.Errorf("store the machine: %w", err)
	}
	if m.ID, err = res.LastInsertId(); err != nil {
		return Machine{}, fmt.Errorf("read the new machine's id: %w", err)
	}
	m.CreatedAt = now.Unix()
	return m, nil
}

func GetMachine(db *sql.DB, id int64) (Machine, error) {
	m, err := scanMachine(db.QueryRow(`SELECT `+machineColumns+` FROM machines WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err != nil {
		return Machine{}, fmt.Errorf("read the machine: %w", err)
	}
	return m, nil
}

func GetMachineByName(db *sql.DB, name string) (Machine, error) {
	m, err := scanMachine(db.QueryRow(`SELECT `+machineColumns+` FROM machines WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err != nil {
		return Machine{}, fmt.Errorf("read the machine: %w", err)
	}
	return m, nil
}

func GetMachineByHostID(db *sql.DB, hostID int64) (Machine, bool, error) {
	m, err := scanMachine(db.QueryRow(`SELECT `+machineColumns+` FROM machines WHERE host_id = ?`, hostID))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, false, nil
	}
	if err != nil {
		return Machine{}, false, fmt.Errorf("read the machine for host: %w", err)
	}
	return m, true, nil
}

func ListMachines(db *sql.DB) ([]Machine, error) {
	rows, err := db.Query(`SELECT ` + machineColumns + ` FROM machines ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list machines: %w", err)
	}
	defer rows.Close()
	out := []Machine{}
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, fmt.Errorf("read a machine: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func ListMachinesByTarget(db *sql.DB, targetID int64) ([]Machine, error) {
	rows, err := db.Query(`SELECT `+machineColumns+` FROM machines WHERE target_id = ? ORDER BY name`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list machines by target: %w", err)
	}
	defer rows.Close()
	out := []Machine{}
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, fmt.Errorf("read a machine: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// HostMachineMap maps each Terraform-owned host id to its machine.
func HostMachineMap(db *sql.DB) (map[int64]MachineRef, error) {
	rows, err := db.Query(`SELECT host_id, id, name FROM machines WHERE host_id IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("list machine hosts: %w", err)
	}
	defer rows.Close()
	out := map[int64]MachineRef{}
	for rows.Next() {
		var hostID, machineID int64
		var name string
		if err := rows.Scan(&hostID, &machineID, &name); err != nil {
			return nil, fmt.Errorf("read machine host: %w", err)
		}
		out[hostID] = MachineRef{ID: machineID, Name: name}
	}
	return out, rows.Err()
}

func UpdateMachine(db *sql.DB, m Machine) error {
	if m.GroupIDs == nil {
		m.GroupIDs = []int64{}
	}
	m.Kind = m.EffectiveKind()
	extraJSON := ""
	if !m.Extra.isZero() {
		raw, err := json.Marshal(m.Extra)
		if err != nil {
			return fmt.Errorf("encode machine extra: %w", err)
		}
		extraJSON = string(raw)
	}
	groupJSON, _ := json.Marshal(m.GroupIDs)
	res, err := db.Exec(`UPDATE machines SET
		target_id = ?, name = ?, kind = ?, node = ?, cores = ?, memory_mb = ?, disk_gb = ?,
		storage = ?, bridge = ?, template = ?, ip_mode = ?, ip_cidr = ?, gateway = ?,
		auto_configure = ?, group_ids = ?, extra_json = ?
		WHERE id = ?`,
		m.TargetID, m.Name, m.Kind, m.Node, m.Cores, m.MemoryMB, m.DiskGB,
		m.Storage, m.Bridge, m.Template, m.IPMode, m.IPCIDR, m.Gateway,
		b2i(m.AutoConfigure), string(groupJSON), extraJSON, m.ID)
	if isUniqueViolation(err) {
		return ErrMachineNameTaken
	}
	if err != nil {
		return fmt.Errorf("update the machine: %w", err)
	}
	return expectRow(res)
}

func UpdateMachineSize(db *sql.DB, id int64, cores, memoryMB, diskGB int) error {
	res, err := db.Exec(`UPDATE machines SET cores = ?, memory_mb = ?, disk_gb = ? WHERE id = ?`, cores, memoryMB, diskGB, id)
	if err != nil {
		return fmt.Errorf("update the machine's size: %w", err)
	}
	return expectRow(res)
}

// RevertMachine restores a machine's last applied size and clears pending_delete.
func RevertMachine(db *sql.DB, id int64) error {
	m, err := GetMachine(db, id)
	if err != nil {
		return err
	}
	var cores, mem, disk int
	if _, err := fmt.Sscanf(m.AppliedSpec, "%d:%d:%d", &cores, &mem, &disk); err != nil {
		return errors.New("This machine has never been applied yet.")
	}
	extraJSON := m.ExtraJSON
	if m.Extra.ConfigPending {
		m.Extra.ConfigPending = false
		if m.Extra.isZero() {
			extraJSON = ""
		} else if raw, jerr := json.Marshal(m.Extra); jerr == nil {
			extraJSON = string(raw)
		}
	}
	res, err := db.Exec(`UPDATE machines SET cores = ?, memory_mb = ?, disk_gb = ?, extra_json = ?, pending_delete = 0 WHERE id = ?`, cores, mem, disk, extraJSON, id)
	if err != nil {
		return fmt.Errorf("revert the machine: %w", err)
	}
	return expectRow(res)
}

func SetMachinePendingDelete(db *sql.DB, id int64, pending bool) error {
	res, err := db.Exec(`UPDATE machines SET pending_delete = ? WHERE id = ?`, b2i(pending), id)
	if err != nil {
		return fmt.Errorf("mark the machine for removal: %w", err)
	}
	return expectRow(res)
}

func MarkMachineApplied(db *sql.DB, id int64, vmID int, ipResolved, appliedSpec string, at time.Time) error {
	m, err := GetMachine(db, id)
	if err == nil && (m.Extra.ConfigPending || m.Extra.HasInitialPassword) {
		m.Extra.ConfigPending = false
		m.Extra.HasInitialPassword = false
		extraJSON := ""
		if !m.Extra.isZero() {
			if raw, jerr := json.Marshal(m.Extra); jerr == nil {
				extraJSON = string(raw)
			}
		}
		res, err := db.Exec(`UPDATE machines SET vm_id = ?, ip_resolved = ?, applied_spec = ?, applied_at = ?, pending_delete = 0, extra_json = ? WHERE id = ?`,
			vmID, ipResolved, appliedSpec, at.Unix(), extraJSON, id)
		if err != nil {
			return fmt.Errorf("record the applied machine: %w", err)
		}
		return expectRow(res)
	}
	res, err := db.Exec(`UPDATE machines SET vm_id = ?, ip_resolved = ?, applied_spec = ?, applied_at = ?, pending_delete = 0 WHERE id = ?`,
		vmID, ipResolved, appliedSpec, at.Unix(), id)
	if err != nil {
		return fmt.Errorf("record the applied machine: %w", err)
	}
	return expectRow(res)
}

func SetMachineHost(db *sql.DB, id, hostID int64, ipResolved string) error {
	res, err := db.Exec(`UPDATE machines SET host_id = ?, ip_resolved = ? WHERE id = ?`, hostID, ipResolved, id)
	if err != nil {
		return fmt.Errorf("link the machine to its host: %w", err)
	}
	return expectRow(res)
}

func DeleteMachine(db *sql.DB, id int64) error {
	res, err := db.Exec(`DELETE FROM machines WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete the machine: %w", err)
	}
	return expectRow(res)
}
