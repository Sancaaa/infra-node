package tf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProviderVersion is the pinned bpg/proxmox version written to versions.tf.
const ProviderVersion = "0.73.2"

// InstallHint is shown when the terraform binary is not in PATH.
const InstallHint = "Terraform is not installed on this server. Install it from HashiCorp's apt repository (see docs/deploy.md) so the dashboard can create and manage Proxmox machines."

type FeaturesSpec struct {
	Nesting bool `json:"nesting"`
	Keyctl  bool `json:"keyctl"`
	Fuse    bool `json:"fuse"`
}

type MountPointSpec struct {
	Volume   string `json:"volume"`
	Size     string `json:"size"`
	Path     string `json:"path"`
	ReadOnly bool   `json:"read_only"`
}

type NICSpec struct {
	Bridge  string `json:"bridge"`
	VLANID  int    `json:"vlan_id"`
	IPMode  string `json:"ip_mode"`
	IPCIDR  string `json:"ip_cidr"`
	Gateway string `json:"gateway"`
}

type DiskSpec struct {
	Storage   string `json:"storage"`
	Interface string `json:"interface"`
	SizeGB    int    `json:"size_gb"`
}

// MachineSpec is one LXC container entry in machines.auto.tfvars.json (var.machines).
type MachineSpec struct {
	Node        string           `json:"node"`
	PoolID      string           `json:"pool_id"`
	Cores       int              `json:"cores"`
	Memory      int              `json:"memory"`
	Swap        int              `json:"swap"`
	DiskGB      int              `json:"disk_gb"`
	Storage     string           `json:"storage"`
	Bridge      string           `json:"bridge"`
	VLANID      int              `json:"vlan_id"`
	Template    string           `json:"template"`
	OSType      string           `json:"os_type"`
	IPMode      string           `json:"ip_mode"`
	IPCIDR      string           `json:"ip_cidr"`
	Gateway     string           `json:"gateway"`
	DNSServers  []string         `json:"dns_servers"`
	OnBoot      bool             `json:"on_boot"`
	Tags        []string         `json:"tags"`
	Features    FeaturesSpec     `json:"features"`
	MountPoints []MountPointSpec `json:"mount_points"`
	ExtraNICs   []NICSpec        `json:"extra_nics"`
}

// VMSpec is one QEMU VM entry in machines.auto.tfvars.json (var.vms).
type VMSpec struct {
	Node           string     `json:"node"`
	PoolID         string     `json:"pool_id"`
	Cores          int        `json:"cores"`
	Memory         int        `json:"memory"`
	DiskGB         int        `json:"disk_gb"`
	Storage        string     `json:"storage"`
	Bridge         string     `json:"bridge"`
	VLANID         int        `json:"vlan_id"`
	DiskInterface  string     `json:"disk_interface"`
	VMSource       string     `json:"vm_source"`
	TemplateVMID   int        `json:"template_vm_id"`
	CloudImage     string     `json:"cloud_image"`
	SSHUser        string     `json:"ssh_user"`
	IPMode         string     `json:"ip_mode"`
	IPCIDR         string     `json:"ip_cidr"`
	Gateway        string     `json:"gateway"`
	DNSServers     []string   `json:"dns_servers"`
	OnBoot         bool       `json:"on_boot"`
	Tags           []string   `json:"tags"`
	AgentEnabled   bool       `json:"agent_enabled"`
	AgentTrim      bool       `json:"agent_trim"`
	SerialConsole  bool       `json:"serial_console"`
	UserDataFileID string     `json:"user_data_file_id"`
	ExtraDisks     []DiskSpec `json:"extra_disks"`
	ExtraNICs      []NICSpec  `json:"extra_nics"`
}

func validateExtraNICs(nics []NICSpec) error {
	if len(nics) > 4 {
		return CheckError("Specify at most 4 extra network interfaces.")
	}
	for _, nic := range nics {
		if err := CheckIdent(nic.Bridge, "extra network bridge"); err != nil {
			return err
		}
		if err := CheckVLANID(nic.VLANID); err != nil {
			return err
		}
		mode := nic.IPMode
		if mode == "" {
			mode = "dhcp"
		}
		if _, _, _, err := CheckIPConfig(mode, nic.IPCIDR, nic.Gateway); err != nil {
			return err
		}
	}
	return nil
}

// ValidateLXCSpec enforces strict server-side checks on every LXC field.
func ValidateLXCSpec(name string, m MachineSpec) error {
	for _, err := range []error{
		CheckMachineName(name),
		CheckIdent(m.Node, "Proxmox node"),
		CheckMachineSize(m.Cores, m.Memory, m.DiskGB),
		CheckSwapMB(m.Swap),
		CheckIdent(m.Storage, "Proxmox storage"),
		CheckIdent(m.Bridge, "network bridge"),
		CheckVLANID(m.VLANID),
		CheckTemplateID(m.Template),
	} {
		if err != nil {
			return err
		}
	}
	if m.PoolID != "" {
		if err := CheckIdent(m.PoolID, "resource pool"); err != nil {
			return err
		}
	}
	if _, err := CheckTagsList(m.Tags); err != nil {
		return err
	}
	if _, _, _, err := CheckIPConfig(m.IPMode, m.IPCIDR, m.Gateway); err != nil {
		return err
	}
	if _, err := CheckDNSServers(m.DNSServers); err != nil {
		return err
	}
	if len(m.MountPoints) > 8 {
		return CheckError("Specify at most 8 extra mount points.")
	}
	for _, mp := range m.MountPoints {
		if _, _, _, _, err := CheckMountPoint(mp.Volume, mp.Size, mp.Path); err != nil {
			return err
		}
	}
	return validateExtraNICs(m.ExtraNICs)
}

// ValidateVMSpec enforces strict server-side checks on every QEMU VM field.
func ValidateVMSpec(name string, vm VMSpec) error {
	for _, err := range []error{
		CheckMachineName(name),
		CheckIdent(vm.Node, "Proxmox node"),
		CheckMachineSize(vm.Cores, vm.Memory, vm.DiskGB),
		CheckIdent(vm.Storage, "Proxmox storage"),
		CheckIdent(vm.Bridge, "network bridge"),
		CheckVLANID(vm.VLANID),
		CheckDiskInterface(vm.DiskInterface),
		CheckVMSource(vm.VMSource),
		CheckSSHUser(vm.SSHUser),
		CheckSnippetID(vm.UserDataFileID),
	} {
		if err != nil {
			return err
		}
	}
	if vm.PoolID != "" {
		if err := CheckIdent(vm.PoolID, "resource pool"); err != nil {
			return err
		}
	}
	if _, err := CheckTagsList(vm.Tags); err != nil {
		return err
	}
	if vm.VMSource == "clone" {
		if err := CheckTemplateVMID(vm.TemplateVMID); err != nil {
			return err
		}
	} else if err := CheckCloudImage(vm.CloudImage); err != nil {
		return err
	}
	if _, _, _, err := CheckIPConfig(vm.IPMode, vm.IPCIDR, vm.Gateway); err != nil {
		return err
	}
	if _, err := CheckDNSServers(vm.DNSServers); err != nil {
		return err
	}
	if len(vm.ExtraDisks) > 8 {
		return CheckError("Specify at most 8 extra VM disks.")
	}
	usedIfaces := map[string]bool{vm.DiskInterface: true}
	for _, d := range vm.ExtraDisks {
		if err := CheckIdent(d.Storage, "extra disk storage"); err != nil {
			return err
		}
		if err := CheckDiskInterface(d.Interface); err != nil {
			return err
		}
		if usedIfaces[d.Interface] {
			return CheckError("Duplicate disk interface: " + d.Interface)
		}
		usedIfaces[d.Interface] = true
		if d.SizeGB < 1 || d.SizeGB > 4096 {
			return CheckError("Each extra disk must be between 1 GB and 4096 GB.")
		}
	}
	return validateExtraNICs(vm.ExtraNICs)
}

// Input is everything needed to render terraform/. The Proxmox token secret is
// not here: it stays in secrets/proxmox-<id>.tfvars.json (mode 0600).
type Input struct {
	Endpoint     string
	TokenID      string
	Insecure     bool
	SSHPublicKey string
	Machines     map[string]MachineSpec
	VMs          map[string]VMSpec
}

// managedFiles is the fixed order for View code. State files, .terraform/,
// plans/ and secrets are never part of this list.
var managedFiles = []string{"versions.tf", "provider.tf", "main.tf", "machines.auto.tfvars.json"}

const versionsTF = `# Generated by infra-node. Do not edit by hand.

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "` + ProviderVersion + `"
    }
  }
}
`

const providerVarsHCL = `variable "proxmox_endpoint"     { type = string }
variable "proxmox_token_id"     { type = string }
variable "proxmox_token_secret" { type = string; sensitive = true }
variable "proxmox_insecure"     { type = bool; default = false }
variable "ssh_public_key"       { type = string }
variable "lxc_passwords"        { type = map(string); sensitive = true; default = {} }
`

const providerBlockHCL = `provider "proxmox" {
  endpoint  = var.proxmox_endpoint
  api_token = "${var.proxmox_token_id}=${var.proxmox_token_secret}"
  insecure  = var.proxmox_insecure
}
`

const providerTF = `# Generated by infra-node. Do not edit by hand.
# The API token secret is passed separately from secrets/proxmox-<id>.tfvars.json (0600).

` + providerBlockHCL + "\n" + providerVarsHCL

const machinesVarsHCL = `variable "machines" {
  type = map(object({
    node        = string
    pool_id     = string
    cores       = number
    memory      = number
    swap        = number
    disk_gb     = number
    storage     = string
    bridge      = string
    vlan_id     = number
    template    = string
    os_type     = string
    ip_mode     = string
    ip_cidr     = string
    gateway     = string
    dns_servers = list(string)
    on_boot     = bool
    tags        = list(string)
    features = object({
      nesting = bool
      keyctl  = bool
      fuse    = bool
    })
    mount_points = list(object({
      volume    = string
      size      = string
      path      = string
      read_only = bool
    }))
    extra_nics = list(object({
      bridge  = string
      vlan_id = number
      ip_mode = string
      ip_cidr = string
      gateway = string
    }))
  }))
  default = {}
}

variable "vms" {
  type = map(object({
    node              = string
    pool_id           = string
    cores             = number
    memory            = number
    disk_gb           = number
    storage           = string
    bridge            = string
    vlan_id           = number
    disk_interface    = string
    vm_source         = string
    template_vm_id    = number
    cloud_image       = string
    ssh_user          = string
    ip_mode           = string
    ip_cidr           = string
    gateway           = string
    dns_servers       = list(string)
    on_boot           = bool
    tags              = list(string)
    agent_enabled     = bool
    agent_trim        = bool
    serial_console    = bool
    user_data_file_id = string
    extra_disks = list(object({
      storage   = string
      interface = string
      size_gb   = number
    }))
    extra_nics = list(object({
      bridge  = string
      vlan_id = number
      ip_mode = string
      ip_cidr = string
      gateway = string
    }))
  }))
  default = {}
}
`

const lxcResourceHCL = `resource "proxmox_virtual_environment_container" "machine" {
  for_each = var.machines

  description   = "Managed by infra-node"
  node_name     = each.value.node
  pool_id       = each.value.pool_id != "" ? each.value.pool_id : null
  tags          = length(each.value.tags) > 0 ? each.value.tags : null
  unprivileged  = true
  started       = true
  start_on_boot = each.value.on_boot

  # Ignore runtime power state and creation-only fields that Proxmox does not
  # read back (so Start/Stop, initial passwords, and Adopt do not produce spurious diffs).
  lifecycle {
    ignore_changes = [
      started,
      description,
      operating_system[0].template_file_id,
      initialization[0].user_account,
    ]
  }

  features {
    nesting = each.value.features.nesting
    keyctl  = each.value.features.keyctl
    fuse    = each.value.features.fuse
  }

  cpu      { cores = each.value.cores }
  memory   { dedicated = each.value.memory; swap = each.value.swap }
  disk     { datastore_id = each.value.storage; size = each.value.disk_gb }

  dynamic "mount_point" {
    for_each = each.value.mount_points
    content {
      volume    = mount_point.value.volume
      size      = mount_point.value.size != "" ? mount_point.value.size : null
      path      = mount_point.value.path
      read_only = mount_point.value.read_only
    }
  }

  network_interface {
    name    = "eth0"
    bridge  = each.value.bridge
    vlan_id = each.value.vlan_id > 0 ? each.value.vlan_id : null
  }

  dynamic "network_interface" {
    for_each = { for idx, nic in each.value.extra_nics : idx => nic }
    content {
      name    = "eth${network_interface.key + 1}"
      bridge  = network_interface.value.bridge
      vlan_id = network_interface.value.vlan_id > 0 ? network_interface.value.vlan_id : null
    }
  }

  operating_system {
    template_file_id = each.value.template
    type             = each.value.os_type
  }

  initialization {
    hostname = each.key

    ip_config {
      ipv4 {
        address = each.value.ip_mode == "static" ? each.value.ip_cidr : "dhcp"
        gateway = each.value.ip_mode == "static" && each.value.gateway != "" ? each.value.gateway : null
      }
    }

    dynamic "ip_config" {
      for_each = each.value.extra_nics
      content {
        ipv4 {
          address = ip_config.value.ip_mode == "static" ? ip_config.value.ip_cidr : "dhcp"
          gateway = ip_config.value.ip_mode == "static" && ip_config.value.gateway != "" ? ip_config.value.gateway : null
        }
      }
    }

    dynamic "dns" {
      for_each = length(each.value.dns_servers) > 0 ? [1] : []
      content {
        servers = each.value.dns_servers
      }
    }

    user_account {
      keys     = [var.ssh_public_key]
      password = lookup(var.lxc_passwords, each.key, null)
    }
  }
}
`

const vmResourceHCL = `resource "proxmox_virtual_environment_vm" "vm" {
  for_each = var.vms

  name          = each.key
  description   = "Managed by infra-node"
  node_name     = each.value.node
  pool_id       = each.value.pool_id != "" ? each.value.pool_id : null
  tags          = length(each.value.tags) > 0 ? each.value.tags : null
  started       = true
  on_boot       = each.value.on_boot
  scsi_hardware = "virtio-scsi-single"

  # Ignore runtime power state, imported cloud-init image source, and credentials
  # so Start/Stop and Adopt do not trigger unintended replacements.
  lifecycle {
    ignore_changes = [
      started,
      description,
      disk[0].file_id,
      initialization[0].user_account,
    ]
  }

  operating_system {
    type = "l26"
  }

  agent {
    enabled = each.value.agent_enabled
    trim    = each.value.agent_trim
  }

  dynamic "serial_device" {
    for_each = each.value.serial_console ? [1] : []
    content {
      device = "socket"
    }
  }

  cpu {
    cores = each.value.cores
  }

  memory {
    dedicated = each.value.memory
  }

  dynamic "clone" {
    for_each = each.value.vm_source == "clone" ? [1] : []
    content {
      vm_id = each.value.template_vm_id
      full  = true
    }
  }

  disk {
    datastore_id = each.value.storage
    interface    = each.value.disk_interface
    size         = each.value.disk_gb
    file_id      = each.value.vm_source == "cloud_image" ? each.value.cloud_image : null
    discard      = "on"
    iothread     = true
  }

  dynamic "disk" {
    for_each = each.value.extra_disks
    content {
      datastore_id = disk.value.storage
      interface    = disk.value.interface
      size         = disk.value.size_gb
      discard      = "on"
      iothread     = true
    }
  }

  network_device {
    bridge  = each.value.bridge
    model   = "virtio"
    vlan_id = each.value.vlan_id > 0 ? each.value.vlan_id : null
  }

  dynamic "network_device" {
    for_each = each.value.extra_nics
    content {
      bridge  = network_device.value.bridge
      model   = "virtio"
      vlan_id = network_device.value.vlan_id > 0 ? network_device.value.vlan_id : null
    }
  }

  initialization {
    datastore_id      = each.value.storage
    user_data_file_id = each.value.user_data_file_id != "" ? each.value.user_data_file_id : null

    ip_config {
      ipv4 {
        address = each.value.ip_mode == "static" ? each.value.ip_cidr : "dhcp"
        gateway = each.value.ip_mode == "static" && each.value.gateway != "" ? each.value.gateway : null
      }
    }

    dynamic "ip_config" {
      for_each = each.value.extra_nics
      content {
        ipv4 {
          address = ip_config.value.ip_mode == "static" ? ip_config.value.ip_cidr : "dhcp"
          gateway = ip_config.value.ip_mode == "static" && ip_config.value.gateway != "" ? ip_config.value.gateway : null
        }
      }
    }

    dynamic "dns" {
      for_each = length(each.value.dns_servers) > 0 ? [1] : []
      content {
        servers = each.value.dns_servers
      }
    }

    user_account {
      username = each.value.ssh_user
      keys     = [var.ssh_public_key]
    }
  }
}
`

const outputsHCL = `output "machines" {
  value = {
    for name, c in proxmox_virtual_environment_container.machine : name => {
      vm_id     = c.vm_id
      node_name = c.node_name
      ipv4      = try(c.ipv4["eth0"], "")
    }
  }
}

output "vms" {
  value = {
    for name, v in proxmox_virtual_environment_vm.vm : name => {
      vm_id     = v.vm_id
      node_name = v.node_name
      ipv4      = try([for ip in flatten(v.ipv4_addresses) : ip if !startswith(ip, "127.") && !startswith(ip, "169.254.")][0], "")
    }
  }
}
`

const mainTF = "# Generated by infra-node. Do not edit by hand.\n\n" +
	machinesVarsHCL + "\n" +
	lxcResourceHCL + "\n" +
	vmResourceHCL + "\n" +
	outputsHCL

func InferOSType(template string) string {
	if strings.Contains(strings.ToLower(template), "ubuntu") {
		return "ubuntu"
	}
	return "debian"
}

// ResourceAddress returns the Terraform resource address for a machine by kind.
func ResourceAddress(kind, name string) string {
	if kind == "vm" {
		return fmt.Sprintf(`proxmox_virtual_environment_vm.vm[%q]`, name)
	}
	return fmt.Sprintf(`proxmox_virtual_environment_container.machine[%q]`, name)
}

func normalizeExtraNICs(in []NICSpec) []NICSpec {
	if len(in) == 0 {
		return []NICSpec{}
	}
	out := make([]NICSpec, len(in))
	for i, n := range in {
		if n.IPMode == "" {
			n.IPMode = "dhcp"
		}
		out[i] = n
	}
	return out
}

func normalizeMachines(in map[string]MachineSpec) map[string]MachineSpec {
	out := make(map[string]MachineSpec, len(in))
	for k, m := range in {
		if m.DNSServers == nil {
			m.DNSServers = []string{}
		}
		if m.Tags == nil {
			m.Tags = []string{}
		}
		if m.MountPoints == nil {
			m.MountPoints = []MountPointSpec{}
		}
		m.ExtraNICs = normalizeExtraNICs(m.ExtraNICs)
		out[k] = m
	}
	return out
}

func normalizeVMs(in map[string]VMSpec) map[string]VMSpec {
	out := make(map[string]VMSpec, len(in))
	for k, v := range in {
		if v.DiskInterface == "" {
			v.DiskInterface = "scsi0"
		}
		if v.SSHUser == "" {
			v.SSHUser = "ubuntu"
		}
		if v.DNSServers == nil {
			v.DNSServers = []string{}
		}
		if v.Tags == nil {
			v.Tags = []string{}
		}
		if v.ExtraDisks == nil {
			v.ExtraDisks = []DiskSpec{}
		}
		v.ExtraNICs = normalizeExtraNICs(v.ExtraNICs)
		out[k] = v
	}
	return out
}

func Render(in Input) (map[string]string, error) {
	machines := normalizeMachines(in.Machines)
	vms := normalizeVMs(in.VMs)
	raw, err := json.MarshalIndent(struct {
		Endpoint     string                 `json:"proxmox_endpoint"`
		TokenID      string                 `json:"proxmox_token_id"`
		Insecure     bool                   `json:"proxmox_insecure"`
		SSHPublicKey string                 `json:"ssh_public_key"`
		Machines     map[string]MachineSpec `json:"machines"`
		VMs          map[string]VMSpec      `json:"vms"`
	}{in.Endpoint, in.TokenID, in.Insecure, strings.TrimSpace(in.SSHPublicKey), machines, vms}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode machines.auto.tfvars.json: %w", err)
	}
	return map[string]string{
		"versions.tf":               versionsTF,
		"provider.tf":               providerTF,
		"main.tf":                   mainTF,
		"machines.auto.tfvars.json": string(append(raw, '\n')),
	}, nil
}

// RenderCloudConfig builds a clean #cloud-config snippet when cloud-init
// packages or custom user-data are specified on a QEMU VM.
func RenderCloudConfig(packages []string, customUserData string) string {
	trimmed := strings.TrimSpace(customUserData)
	if len(packages) == 0 && trimmed == "" {
		return ""
	}
	if trimmed != "" && len(packages) == 0 {
		if strings.HasPrefix(trimmed, "#cloud-config") {
			return trimmed + "\n"
		}
		return "#cloud-config\n" + trimmed + "\n"
	}
	var b strings.Builder
	b.WriteString("#cloud-config\n")
	if len(packages) > 0 {
		b.WriteString("package_update: true\n")
		b.WriteString("packages:\n")
		for _, p := range packages {
			b.WriteString("  - " + p + "\n")
		}
	}
	if trimmed != "" {
		for _, line := range strings.Split(trimmed, "\n") {
			if strings.TrimSpace(line) == "#cloud-config" {
				continue
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// RenderMachinePreview returns a standalone HCL resource block and tfvars entry
// for the Live Terraform Preview pane (Stage 7), with secrets masked.
func RenderMachinePreview(kind, name string, lxc *MachineSpec, vm *VMSpec, hasPassword bool, packages []string, userData string) (hcl string, tfvars string, cloudConfig string) {
	if name == "" {
		name = "machine-1"
	}
	if kind == "vm" && vm != nil {
		v := normalizeVMs(map[string]VMSpec{name: *vm})[name]
		var b strings.Builder
		fmt.Fprintf(&b, "resource \"proxmox_virtual_environment_vm\" %q {\n", name)
		fmt.Fprintf(&b, "  name          = %s\n", strconv.Quote(name))
		fmt.Fprintf(&b, "  node_name     = %s\n", strconv.Quote(v.Node))
		if v.PoolID != "" {
			fmt.Fprintf(&b, "  pool_id       = %s\n", strconv.Quote(v.PoolID))
		}
		if len(v.Tags) > 0 {
			fmt.Fprintf(&b, "  tags          = %s\n", quoteStringList(v.Tags))
		}
		fmt.Fprintf(&b, "  on_boot       = %t\n", v.OnBoot)
		fmt.Fprintf(&b, "  agent         { enabled = %t; trim = %t }\n", v.AgentEnabled, v.AgentTrim)
		if v.SerialConsole {
			b.WriteString("  serial_device { device = \"socket\" }\n")
		}
		fmt.Fprintf(&b, "  cpu           { cores = %d }\n", v.Cores)
		fmt.Fprintf(&b, "  memory        { dedicated = %d }\n", v.Memory)
		if v.VMSource == "clone" {
			fmt.Fprintf(&b, "  clone         { vm_id = %d; full = true }\n", v.TemplateVMID)
		}
		if v.VMSource == "cloud_image" {
			fmt.Fprintf(&b, "  disk          { datastore_id = %s; interface = %s; size = %d; file_id = %s }\n",
				strconv.Quote(v.Storage), strconv.Quote(v.DiskInterface), v.DiskGB, strconv.Quote(v.CloudImage))
		} else {
			fmt.Fprintf(&b, "  disk          { datastore_id = %s; interface = %s; size = %d }\n",
				strconv.Quote(v.Storage), strconv.Quote(v.DiskInterface), v.DiskGB)
		}
		for _, ed := range v.ExtraDisks {
			fmt.Fprintf(&b, "  disk          { datastore_id = %s; interface = %s; size = %d }\n",
				strconv.Quote(ed.Storage), strconv.Quote(ed.Interface), ed.SizeGB)
		}
		if v.VLANID > 0 {
			fmt.Fprintf(&b, "  network_device { bridge = %s; model = \"virtio\"; vlan_id = %d }\n", strconv.Quote(v.Bridge), v.VLANID)
		} else {
			fmt.Fprintf(&b, "  network_device { bridge = %s; model = \"virtio\" }\n", strconv.Quote(v.Bridge))
		}
		for _, nic := range v.ExtraNICs {
			if nic.VLANID > 0 {
				fmt.Fprintf(&b, "  network_device { bridge = %s; model = \"virtio\"; vlan_id = %d }\n", strconv.Quote(nic.Bridge), nic.VLANID)
			} else {
				fmt.Fprintf(&b, "  network_device { bridge = %s; model = \"virtio\" }\n", strconv.Quote(nic.Bridge))
			}
		}
		b.WriteString("  initialization {\n")
		fmt.Fprintf(&b, "    datastore_id = %s\n", strconv.Quote(v.Storage))
		if v.UserDataFileID != "" {
			fmt.Fprintf(&b, "    user_data_file_id = %s\n", strconv.Quote(v.UserDataFileID))
		}
		if v.IPMode == "static" {
			fmt.Fprintf(&b, "    ip_config { ipv4 { address = %s; gateway = %s } }\n", strconv.Quote(v.IPCIDR), optionalQuote(v.Gateway))
		} else {
			b.WriteString("    ip_config { ipv4 { address = \"dhcp\" } }\n")
		}
		for _, nic := range v.ExtraNICs {
			if nic.IPMode == "static" {
				fmt.Fprintf(&b, "    ip_config { ipv4 { address = %s; gateway = %s } }\n", strconv.Quote(nic.IPCIDR), optionalQuote(nic.Gateway))
			} else {
				b.WriteString("    ip_config { ipv4 { address = \"dhcp\" } }\n")
			}
		}
		if len(v.DNSServers) > 0 {
			fmt.Fprintf(&b, "    dns       { servers = %s }\n", quoteStringList(v.DNSServers))
		}
		fmt.Fprintf(&b, "    user_account { username = %s; keys = [var.ssh_public_key] }\n", strconv.Quote(v.SSHUser))
		b.WriteString("  }\n}\n")

		raw, _ := json.MarshalIndent(map[string]any{"vms": map[string]VMSpec{name: v}}, "", "  ")
		return b.String(), string(raw), RenderCloudConfig(packages, userData)
	}

	if lxc == nil {
		return "", "", ""
	}
	m := normalizeMachines(map[string]MachineSpec{name: *lxc})[name]
	var b strings.Builder
	fmt.Fprintf(&b, "resource \"proxmox_virtual_environment_container\" %q {\n", name)
	fmt.Fprintf(&b, "  node_name     = %s\n", strconv.Quote(m.Node))
	if m.PoolID != "" {
		fmt.Fprintf(&b, "  pool_id       = %s\n", strconv.Quote(m.PoolID))
	}
	if len(m.Tags) > 0 {
		fmt.Fprintf(&b, "  tags          = %s\n", quoteStringList(m.Tags))
	}
	b.WriteString("  unprivileged  = true\n")
	fmt.Fprintf(&b, "  start_on_boot = %t\n", m.OnBoot)
	fmt.Fprintf(&b, "  features      { nesting = %t; keyctl = %t; fuse = %t }\n", m.Features.Nesting, m.Features.Keyctl, m.Features.Fuse)
	fmt.Fprintf(&b, "  cpu           { cores = %d }\n", m.Cores)
	fmt.Fprintf(&b, "  memory        { dedicated = %d; swap = %d }\n", m.Memory, m.Swap)
	fmt.Fprintf(&b, "  disk          { datastore_id = %s; size = %d }\n", strconv.Quote(m.Storage), m.DiskGB)
	for _, mp := range m.MountPoints {
		if mp.Size != "" {
			fmt.Fprintf(&b, "  mount_point   { volume = %s; size = %s; path = %s; read_only = %t }\n",
				strconv.Quote(mp.Volume), strconv.Quote(mp.Size), strconv.Quote(mp.Path), mp.ReadOnly)
		} else {
			fmt.Fprintf(&b, "  mount_point   { volume = %s; path = %s; read_only = %t }\n",
				strconv.Quote(mp.Volume), strconv.Quote(mp.Path), mp.ReadOnly)
		}
	}
	if m.VLANID > 0 {
		fmt.Fprintf(&b, "  network_interface { name = \"eth0\"; bridge = %s; vlan_id = %d }\n", strconv.Quote(m.Bridge), m.VLANID)
	} else {
		fmt.Fprintf(&b, "  network_interface { name = \"eth0\"; bridge = %s }\n", strconv.Quote(m.Bridge))
	}
	for i, nic := range m.ExtraNICs {
		if nic.VLANID > 0 {
			fmt.Fprintf(&b, "  network_interface { name = \"eth%d\"; bridge = %s; vlan_id = %d }\n", i+1, strconv.Quote(nic.Bridge), nic.VLANID)
		} else {
			fmt.Fprintf(&b, "  network_interface { name = \"eth%d\"; bridge = %s }\n", i+1, strconv.Quote(nic.Bridge))
		}
	}
	fmt.Fprintf(&b, "  operating_system  { template_file_id = %s; type = %s }\n", strconv.Quote(m.Template), strconv.Quote(m.OSType))
	b.WriteString("  initialization {\n")
	fmt.Fprintf(&b, "    hostname = %s\n", strconv.Quote(name))
	if m.IPMode == "static" {
		fmt.Fprintf(&b, "    ip_config { ipv4 { address = %s; gateway = %s } }\n", strconv.Quote(m.IPCIDR), optionalQuote(m.Gateway))
	} else {
		b.WriteString("    ip_config { ipv4 { address = \"dhcp\" } }\n")
	}
	for _, nic := range m.ExtraNICs {
		if nic.IPMode == "static" {
			fmt.Fprintf(&b, "    ip_config { ipv4 { address = %s; gateway = %s } }\n", strconv.Quote(nic.IPCIDR), optionalQuote(nic.Gateway))
		} else {
			b.WriteString("    ip_config { ipv4 { address = \"dhcp\" } }\n")
		}
	}
	if len(m.DNSServers) > 0 {
		fmt.Fprintf(&b, "    dns       { servers = %s }\n", quoteStringList(m.DNSServers))
	}
	if hasPassword {
		fmt.Fprintf(&b, "    user_account { keys = [var.ssh_public_key]; password = var.lxc_passwords[%q] } # (sensitive)\n", name)
	} else {
		b.WriteString("    user_account { keys = [var.ssh_public_key] }\n")
	}
	b.WriteString("  }\n}\n")

	tfPayload := map[string]any{"machines": map[string]MachineSpec{name: m}}
	if hasPassword {
		tfPayload["lxc_passwords"] = map[string]string{name: "(sensitive)"}
	}
	raw, _ := json.MarshalIndent(tfPayload, "", "  ")
	return b.String(), string(raw), ""
}

func quoteStringList(items []string) string {
	q := make([]string, len(items))
	for i, it := range items {
		q[i] = strconv.Quote(it)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func optionalQuote(s string) string {
	if s == "" {
		return "null"
	}
	return strconv.Quote(s)
}

// Write updates only the four managed files, leaving Terraform's own state,
// lock file and .terraform/ directory untouched.
func Write(dir string, files map[string]string) error {
	for _, name := range managedFiles {
		if content, ok := files[name]; ok {
			if err := writePrivate(filepath.Join(dir, name), []byte(content)); err != nil {
				return fmt.Errorf("write %s: %w", name, err)
			}
		}
	}
	return nil
}

// Read reads only the managed generated files in fixed order for View code.
func Read(dir string) ([][2]string, error) {
	var out [][2]string
	for _, name := range managedFiles {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- name is from fixed managedFiles allowlist
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		out = append(out, [2]string{name, string(data)})
	}
	return out, nil
}

// WriteImport writes a temporary imports.tf block for Adopt (IM8).
func WriteImport(dir, name, node string, vmid int) error {
	return WriteImportForKind(dir, "lxc", name, node, vmid)
}

// WriteImportForKind writes a temporary imports.tf block targeting either an LXC
// container or a QEMU VM. Both name and node must already be validated.
func WriteImportForKind(dir, kind, name, node string, vmid int) error {
	content := fmt.Sprintf("# Temporary import block written by infra-node for Adopt.\nimport {\n  to = %s\n  id = %q\n}\n",
		ResourceAddress(kind, name), fmt.Sprintf("%s/%d", node, vmid))
	return writePrivate(filepath.Join(dir, "imports.tf"), []byte(content))
}

// ClearImport removes the temporary imports.tf file if present.
func ClearImport(dir string) {
	_ = os.Remove(filepath.Join(dir, "imports.tf"))
}
