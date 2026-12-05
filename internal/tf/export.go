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
// Terraform CLI or committed to Git. Token secrets, state files, backups, SSH
// private keys, and server paths are never included.
type ExportInput struct {
	BundleName string // e.g. "infra-node-terraform" or "terraform-web-1"
	Endpoint   string
	TokenID    string
	Insecure   bool
	Machines   map[string]MachineSpec
	VMs        map[string]VMSpec
}

// ExportBundle builds a deterministic in-memory .zip archive containing a
// standalone Terraform project: README.md, versions.tf, provider.tf,
// variables.tf, main.tf, outputs.tf, and terraform.tfvars.example.
func ExportBundle(in ExportInput) ([]byte, error) {
	machines := in.Machines
	if machines == nil {
		machines = map[string]MachineSpec{}
	}
	vms := normalizeVMs(in.VMs)

	files := map[string]string{
		"versions.tf":              versionsTF,
		"provider.tf":              "# Standalone Proxmox provider configuration exported by infra-node.\n\n" + providerBlockHCL,
		"variables.tf":             "# Input variables for Proxmox access and machine definitions.\n\n" + providerVarsHCL + "\n" + machinesVarsHCL,
		"main.tf":                  "# Proxmox LXC container and QEMU VM blueprints.\n\n" + lxcResourceHCL + "\n" + vmResourceHCL,
		"outputs.tf":               "# Resource outputs (VM IDs, nodes, and guest IPs).\n\n" + outputsHCL,
		"terraform.tfvars.example": renderTFVarsExample(in, machines, vms),
		"README.md":                renderExportReadme(in.BundleName, machines, vms),
	}
	return packZip(files)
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
	b.WriteString("ssh_public_key       = \"ssh-ed25519 AAAA_REPLACE_WITH_YOUR_SSH_PUBLIC_KEY\"\n\n")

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
			fmt.Fprintf(&b, "    node     = %s\n", strconv.Quote(m.Node))
			fmt.Fprintf(&b, "    cores    = %d\n", m.Cores)
			fmt.Fprintf(&b, "    memory   = %d\n", m.Memory)
			fmt.Fprintf(&b, "    disk_gb  = %d\n", m.DiskGB)
			fmt.Fprintf(&b, "    storage  = %s\n", strconv.Quote(m.Storage))
			fmt.Fprintf(&b, "    bridge   = %s\n", strconv.Quote(m.Bridge))
			fmt.Fprintf(&b, "    template = %s\n", strconv.Quote(m.Template))
			fmt.Fprintf(&b, "    os_type  = %s\n", strconv.Quote(m.OSType))
			fmt.Fprintf(&b, "    ip_mode  = %s\n", strconv.Quote(m.IPMode))
			fmt.Fprintf(&b, "    ip_cidr  = %s\n", strconv.Quote(m.IPCIDR))
			fmt.Fprintf(&b, "    gateway  = %s\n", strconv.Quote(m.Gateway))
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
			dnsQuoted := make([]string, len(v.DNSServers))
			for i, d := range v.DNSServers {
				dnsQuoted[i] = strconv.Quote(d)
			}
			fmt.Fprintf(&b, "  %s = {\n", strconv.Quote(name))
			fmt.Fprintf(&b, "    node           = %s\n", strconv.Quote(v.Node))
			fmt.Fprintf(&b, "    cores          = %d\n", v.Cores)
			fmt.Fprintf(&b, "    memory         = %d\n", v.Memory)
			fmt.Fprintf(&b, "    disk_gb        = %d\n", v.DiskGB)
			fmt.Fprintf(&b, "    storage        = %s\n", strconv.Quote(v.Storage))
			fmt.Fprintf(&b, "    bridge         = %s\n", strconv.Quote(v.Bridge))
			fmt.Fprintf(&b, "    vlan_id        = %d\n", v.VLANID)
			fmt.Fprintf(&b, "    disk_interface = %s\n", strconv.Quote(v.DiskInterface))
			fmt.Fprintf(&b, "    vm_source      = %s\n", strconv.Quote(v.VMSource))
			fmt.Fprintf(&b, "    template_vm_id = %d\n", v.TemplateVMID)
			fmt.Fprintf(&b, "    cloud_image    = %s\n", strconv.Quote(v.CloudImage))
			fmt.Fprintf(&b, "    ssh_user       = %s\n", strconv.Quote(v.SSHUser))
			fmt.Fprintf(&b, "    ip_mode        = %s\n", strconv.Quote(v.IPMode))
			fmt.Fprintf(&b, "    ip_cidr        = %s\n", strconv.Quote(v.IPCIDR))
			fmt.Fprintf(&b, "    gateway        = %s\n", strconv.Quote(v.Gateway))
			fmt.Fprintf(&b, "    dns_servers    = [%s]\n", strings.Join(dnsQuoted, ", "))
			b.WriteString("  }\n")
		}
		b.WriteString("}\n")
	}
	return b.String()
}

func renderExportReadme(bundleName string, machines map[string]MachineSpec, vms map[string]VMSpec) string {
	title := strings.TrimSpace(bundleName)
	if title == "" {
		title = "infra-node Terraform Export"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	b.WriteString("Standalone Terraform project exported from `infra-node` using `bpg/proxmox` ")
	fmt.Fprintf(&b, "(`%s`).\n\n", ProviderVersion)
	b.WriteString("No Proxmox API token secrets, Terraform state files, backups, SSH private keys, or server paths are included in this archive.\n\n")
	fmt.Fprintf(&b, "- **LXC containers**: %d\n", len(machines))
	fmt.Fprintf(&b, "- **QEMU VMs (Cloud-Init)**: %d\n\n", len(vms))
	b.WriteString("## Quick start\n\n```sh\n")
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
