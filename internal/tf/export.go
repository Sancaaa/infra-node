package tf

import (
	"archive/zip"
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ExportInput holds the non-secret infrastructure state required to produce a
// standalone Terraform project archive (.zip) that can be run directly with the
// Terraform CLI or committed to Git. Token secrets, initial passwords, state
// files, backups, SSH private keys, and server paths are never included.
type ExportInput struct {
	BundleName   string // e.g. "infra-node-terraform" or "terraform-web-1"
	Endpoint     string
	TokenID      string
	Insecure     bool
	Machines     map[string]MachineSpec
	VMs          map[string]VMSpec
	CloudConfigs map[string]string // optional machine name -> #cloud-config YAML
}

// ExportBundle builds a deterministic in-memory .zip archive containing a
// standalone Terraform project: README.md, versions.tf, provider.tf,
// variables.tf, main.tf, outputs.tf, terraform.tfvars.example, and any
// cloud-init user-data snippets.
func ExportBundle(in ExportInput) ([]byte, error) {
	files := ExportBundleFiles(in)
	return packZip(files)
}

// ExportBundleFiles renders the non-secret Terraform project files as a map
// (shared by both ExportBundle and outbound GitOps mirroring).
func ExportBundleFiles(in ExportInput) map[string]string {
	machines := normalizeMachines(in.Machines)
	vms := normalizeVMs(in.VMs)

	files := map[string]string{
		"versions.tf":              versionsTF,
		"provider.tf":              "# Standalone Proxmox provider configuration exported by infra-node.\n\n" + providerBlockHCL,
		"variables.tf":             "# Input variables for Proxmox access and machine definitions.\n\n" + providerVarsHCL + "\n" + machinesVarsHCL,
		"main.tf":                  "# Proxmox LXC container and QEMU VM blueprints.\n\n" + lxcResourceHCL + "\n" + vmResourceHCL,
		"outputs.tf":               "# Resource outputs (VM IDs, nodes, and guest IPs).\n\n" + outputsHCL,
		"terraform.tfvars.example": renderTFVarsExample(in, machines, vms),
		"README.md":                renderExportReadme(in.BundleName, machines, vms, len(in.CloudConfigs)),
	}
	for name, cfg := range in.CloudConfigs {
		if strings.TrimSpace(cfg) != "" {
			files["snippets/"+name+"-user-data.yaml"] = cfg
		}
	}
	return files
}

func formatHCLStringList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func writeExtraNICsTFVars(b *strings.Builder, indent string, nics []NICSpec) {
	if len(nics) == 0 {
		fmt.Fprintf(b, "%sextra_nics  = []\n", indent)
		return
	}
	fmt.Fprintf(b, "%sextra_nics  = [\n", indent)
	for _, n := range nics {
		b.WriteString(indent + "  {\n")
		fmt.Fprintf(b, "%s    bridge  = %s\n", indent, strconv.Quote(n.Bridge))
		fmt.Fprintf(b, "%s    vlan_id = %d\n", indent, n.VLANID)
		fmt.Fprintf(b, "%s    ip_mode = %s\n", indent, strconv.Quote(n.IPMode))
		fmt.Fprintf(b, "%s    ip_cidr = %s\n", indent, strconv.Quote(n.IPCIDR))
		fmt.Fprintf(b, "%s    gateway = %s\n", indent, strconv.Quote(n.Gateway))
		b.WriteString(indent + "  },\n")
	}
	fmt.Fprintf(b, "%s]\n", indent)
}

func renderTFVarsExample(in ExportInput, machines map[string]MachineSpec, vms map[string]VMSpec) string {
	endpoint := strings.TrimSpace(in.Endpoint)
	if endpoint == "" {
		endpoint = "https://192.168.1.10:8006"
	}
	tokenID := strings.TrimSpace(in.TokenID)
	if tokenID == "" {
		tokenID = "terraform@pve!infra"
	}

	var b strings.Builder
	b.WriteString("# Example Terraform variables exported by infra-node.\n")
	b.WriteString("# Copy to terraform.tfvars (never commit real secrets) and fill in proxmox_token_secret and ssh_public_key.\n\n")
	fmt.Fprintf(&b, "proxmox_endpoint     = %s\n", strconv.Quote(endpoint))
	fmt.Fprintf(&b, "proxmox_token_id     = %s\n", strconv.Quote(tokenID))
	b.WriteString("proxmox_token_secret = \"CHANGE_ME_PROXMOX_API_TOKEN_SECRET\"\n")
	fmt.Fprintf(&b, "proxmox_insecure     = %t\n", in.Insecure)
	b.WriteString("ssh_public_key       = \"ssh-ed25519 AAAA_REPLACE_WITH_YOUR_SSH_PUBLIC_KEY\"\n")
	b.WriteString("lxc_passwords        = {}\n\n")

	if len(machines) == 0 {
		b.WriteString("machines = {}\n\n")
	} else {
		names := make([]string, 0, len(machines))
		for k := range machines {
			names = append(names, k)
		}
		sort.Strings(names)
		b.WriteString("machines = {\n")
		for _, name := range names {
			m := machines[name]
			fmt.Fprintf(&b, "  %s = {\n", strconv.Quote(name))
			fmt.Fprintf(&b, "    node        = %s\n", strconv.Quote(m.Node))
			fmt.Fprintf(&b, "    pool_id     = %s\n", strconv.Quote(m.PoolID))
			fmt.Fprintf(&b, "    cores       = %d\n", m.Cores)
			fmt.Fprintf(&b, "    memory      = %d\n", m.Memory)
			fmt.Fprintf(&b, "    swap        = %d\n", m.Swap)
			fmt.Fprintf(&b, "    disk_gb     = %d\n", m.DiskGB)
			fmt.Fprintf(&b, "    storage     = %s\n", strconv.Quote(m.Storage))
			fmt.Fprintf(&b, "    bridge      = %s\n", strconv.Quote(m.Bridge))
			fmt.Fprintf(&b, "    vlan_id     = %d\n", m.VLANID)
			fmt.Fprintf(&b, "    template    = %s\n", strconv.Quote(m.Template))
			fmt.Fprintf(&b, "    os_type     = %s\n", strconv.Quote(m.OSType))
			fmt.Fprintf(&b, "    ip_mode     = %s\n", strconv.Quote(m.IPMode))
			fmt.Fprintf(&b, "    ip_cidr     = %s\n", strconv.Quote(m.IPCIDR))
			fmt.Fprintf(&b, "    gateway     = %s\n", strconv.Quote(m.Gateway))
			fmt.Fprintf(&b, "    dns_servers = %s\n", formatHCLStringList(m.DNSServers))
			fmt.Fprintf(&b, "    on_boot     = %t\n", m.OnBoot)
			fmt.Fprintf(&b, "    tags        = %s\n", formatHCLStringList(m.Tags))
			b.WriteString("    features    = {\n")
			fmt.Fprintf(&b, "      nesting = %t\n", m.Features.Nesting)
			fmt.Fprintf(&b, "      keyctl  = %t\n", m.Features.Keyctl)
			fmt.Fprintf(&b, "      fuse    = %t\n", m.Features.Fuse)
			b.WriteString("    }\n")
			if len(m.MountPoints) == 0 {
				b.WriteString("    mount_points = []\n")
			} else {
				b.WriteString("    mount_points = [\n")
				for _, mp := range m.MountPoints {
					b.WriteString("      {\n")
					fmt.Fprintf(&b, "        volume    = %s\n", strconv.Quote(mp.Volume))
					fmt.Fprintf(&b, "        size      = %s\n", strconv.Quote(mp.Size))
					fmt.Fprintf(&b, "        path      = %s\n", strconv.Quote(mp.Path))
					fmt.Fprintf(&b, "        read_only = %t\n", mp.ReadOnly)
					b.WriteString("      },\n")
				}
				b.WriteString("    ]\n")
			}
			writeExtraNICsTFVars(&b, "    ", m.ExtraNICs)
			b.WriteString("  }\n")
		}
		b.WriteString("}\n\n")
	}

	if len(vms) == 0 {
		b.WriteString("vms = {}\n")
	} else {
		names := make([]string, 0, len(vms))
		for k := range vms {
			names = append(names, k)
		}
		sort.Strings(names)
		b.WriteString("vms = {\n")
		for _, name := range names {
			v := vms[name]
			fmt.Fprintf(&b, "  %s = {\n", strconv.Quote(name))
			fmt.Fprintf(&b, "    node              = %s\n", strconv.Quote(v.Node))
			fmt.Fprintf(&b, "    pool_id           = %s\n", strconv.Quote(v.PoolID))
			fmt.Fprintf(&b, "    cores             = %d\n", v.Cores)
			fmt.Fprintf(&b, "    memory            = %d\n", v.Memory)
			fmt.Fprintf(&b, "    disk_gb           = %d\n", v.DiskGB)
			fmt.Fprintf(&b, "    storage           = %s\n", strconv.Quote(v.Storage))
			fmt.Fprintf(&b, "    bridge            = %s\n", strconv.Quote(v.Bridge))
			fmt.Fprintf(&b, "    vlan_id           = %d\n", v.VLANID)
			fmt.Fprintf(&b, "    disk_interface    = %s\n", strconv.Quote(v.DiskInterface))
			fmt.Fprintf(&b, "    vm_source         = %s\n", strconv.Quote(v.VMSource))
			fmt.Fprintf(&b, "    template_vm_id    = %d\n", v.TemplateVMID)
			fmt.Fprintf(&b, "    cloud_image       = %s\n", strconv.Quote(v.CloudImage))
			fmt.Fprintf(&b, "    ssh_user          = %s\n", strconv.Quote(v.SSHUser))
			fmt.Fprintf(&b, "    ip_mode           = %s\n", strconv.Quote(v.IPMode))
			fmt.Fprintf(&b, "    ip_cidr           = %s\n", strconv.Quote(v.IPCIDR))
			fmt.Fprintf(&b, "    gateway           = %s\n", strconv.Quote(v.Gateway))
			fmt.Fprintf(&b, "    dns_servers       = %s\n", formatHCLStringList(v.DNSServers))
			fmt.Fprintf(&b, "    on_boot           = %t\n", v.OnBoot)
			fmt.Fprintf(&b, "    tags              = %s\n", formatHCLStringList(v.Tags))
			fmt.Fprintf(&b, "    agent_enabled     = %t\n", v.AgentEnabled)
			fmt.Fprintf(&b, "    agent_trim        = %t\n", v.AgentTrim)
			fmt.Fprintf(&b, "    serial_console    = %t\n", v.SerialConsole)
			fmt.Fprintf(&b, "    user_data_file_id = %s\n", strconv.Quote(v.UserDataFileID))
			if len(v.ExtraDisks) == 0 {
				b.WriteString("    extra_disks       = []\n")
			} else {
				b.WriteString("    extra_disks       = [\n")
				for _, ed := range v.ExtraDisks {
					b.WriteString("      {\n")
					fmt.Fprintf(&b, "        storage   = %s\n", strconv.Quote(ed.Storage))
					fmt.Fprintf(&b, "        interface = %s\n", strconv.Quote(ed.Interface))
					fmt.Fprintf(&b, "        size_gb   = %d\n", ed.SizeGB)
					b.WriteString("      },\n")
				}
				b.WriteString("    ]\n")
			}
			writeExtraNICsTFVars(&b, "    ", v.ExtraNICs)
			b.WriteString("  }\n")
		}
		b.WriteString("}\n")
	}
	return b.String()
}

func renderExportReadme(bundleName string, machines map[string]MachineSpec, vms map[string]VMSpec, snippetCount int) string {
	title := strings.TrimSpace(bundleName)
	if title == "" {
		title = "infra-node Terraform Export"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	b.WriteString("Standalone Terraform project exported from `infra-node` using `bpg/proxmox` ")
	fmt.Fprintf(&b, "(`%s`).\n\n", ProviderVersion)
	b.WriteString("No Proxmox API token secrets, initial passwords, Terraform state files, backups, SSH private keys, or server paths are included in this archive.\n\n")
	fmt.Fprintf(&b, "- **LXC containers**: %d\n", len(machines))
	fmt.Fprintf(&b, "- **QEMU VMs (Cloud-Init)**: %d\n", len(vms))
	if snippetCount > 0 {
		fmt.Fprintf(&b, "- **Cloud-init snippets**: %d (upload files in `snippets/` to your Proxmox `snippets` storage)\n", snippetCount)
	}
	b.WriteString("\n## Quick start\n\n```sh\n")
	b.WriteString("cp terraform.tfvars.example terraform.tfvars\n")
	b.WriteString("# Edit terraform.tfvars and set proxmox_token_secret + ssh_public_key\n\n")
	b.WriteString("terraform init\n")
	b.WriteString("terraform plan\n")
	b.WriteString("terraform apply\n")
	b.WriteString("```\n")
	return b.String()
}

func packZip(files map[string]string) ([]byte, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fixedTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, p := range paths {
		hdr := &zip.FileHeader{
			Name:     p,
			Method:   zip.Deflate,
			Modified: fixedTime,
		}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("zip create %s: %w", p, err)
		}
		if _, err := w.Write([]byte(files[p])); err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("zip write %s: %w", p, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zip close: %w", err)
	}
	return buf.Bytes(), nil
}
