package tf

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRenderWriteAndReadNeverIncludesSecretsOrState(t *testing.T) {
	t.Parallel()
	files, err := Render(Input{
		Endpoint:     "https://192.168.5.131:8006",
		TokenID:      "terraform@pve!infra",
		Insecure:     true,
		SSHPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest infra-node",
		Machines: map[string]MachineSpec{
			"web-1": {
				Node: "pve", Cores: 2, Memory: 2048, DiskGB: 16,
				Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
				OSType: "debian", IPMode: "static", IPCIDR: "192.168.5.50/24", Gateway: "192.168.5.1",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files["versions.tf"], `source  = "bpg/proxmox"`) || !strings.Contains(files["versions.tf"], ProviderVersion) {
		t.Errorf("versions.tf:\n%s", files["versions.tf"])
	}
	if !strings.Contains(files["main.tf"], `for_each = var.machines`) || !strings.Contains(files["main.tf"], `proxmox_virtual_environment_container`) {
		t.Errorf("main.tf:\n%s", files["main.tf"])
	}
	if !strings.Contains(files["machines.auto.tfvars.json"], `"ssh_public_key": "ssh-ed25519`) || !strings.Contains(files["machines.auto.tfvars.json"], `"web-1"`) {
		t.Errorf("machines.auto.tfvars.json:\n%s", files["machines.auto.tfvars.json"])
	}

	dir := t.TempDir()
	if err := Write(dir, files); err != nil {
		t.Fatal(err)
	}
	// Extra Terraform runtime files must survive Write and stay hidden from Read.
	if err := os.WriteFile(filepath.Join(dir, "terraform.tfstate"), []byte(`{"secret":"keep-out"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, files); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "terraform.tfstate")); err != nil {
		t.Errorf("Write removed terraform.tfstate: %v", err)
	}
	read, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != 4 {
		t.Fatalf("Read returned %d files, want 4", len(read))
	}
	for _, f := range read {
		if strings.Contains(f[0], "tfstate") || strings.Contains(f[1], "keep-out") {
			t.Errorf("Read leaked state file: %s", f[0])
		}
	}
}

func TestParseStateAndPlainSummary(t *testing.T) {
	t.Parallel()
	raw := `{
		"values": {
			"outputs": {
				"machines": {
					"value": {
						"web-1": {"vm_id": 101, "node_name": "pve", "ipv4": "192.168.5.50"}
					}
				}
			},
			"root_module": {
				"resources": [
					{
						"type": "proxmox_virtual_environment_container",
						"name": "machine",
						"index": "web-1",
						"values": {"vm_id": 101, "node_name": "pve", "ipv4": {"eth0": "192.168.5.50/24"}}
					}
				]
			}
		}
	}`
	st, err := ParseState([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := st["web-1"]
	if !ok || m.VMID != 101 || m.Node != "pve" || m.IPv4 != "192.168.5.50" {
		t.Fatalf("ParseState: %+v", st)
	}
	if empty, err := ParseState([]byte(`{}`)); err != nil || len(empty) != 0 {
		t.Fatalf("empty state: %+v %v", empty, err)
	}

	if got := MachineName(`proxmox_virtual_environment_container.machine["web-1"]`); got != "web-1" {
		t.Errorf("MachineName = %q", got)
	}
	if got := PlainSummary(&Plan{Summary: Summary{Add: 1}}); got != "1 container will be created." {
		t.Errorf("PlainSummary = %q", got)
	}
	if got := PlainSummary(&Plan{Summary: Summary{Change: 1, Destroy: 2}}); got != "1 container will be changed in place, 2 containers will be destroyed." {
		t.Errorf("PlainSummary = %q", got)
	}
	if got := PlainSummary(&Plan{}); got != "No changes: everything matches." {
		t.Errorf("PlainSummary empty = %q", got)
	}
	if got := InferOSType("local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst"); got != "ubuntu" {
		t.Errorf("InferOSType ubuntu = %q", got)
	}
}

func TestDriftExplainImportAndBackups(t *testing.T) {
	t.Parallel()
	d := ExplainDrift(Change{
		Address: `proxmox_virtual_environment_container.machine["web-1"]`,
		Action:  "update",
		Attributes: []AttrChange{
			{Path: "memory[0].dedicated", Before: "1024", After: "2048"},
		},
	})
	if d.Machine != "web-1" || d.MemoryMB != 2048 || d.Sentence != "web-1 was changed outside the dashboard (memory 1024 → 2048)" {
		t.Fatalf("ExplainDrift: %+v", d)
	}

	dir := t.TempDir()
	if err := WriteImport(dir, "praktikum", "pve", 105); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "imports.tf"))
	if err != nil || !strings.Contains(string(raw), `machine["praktikum"]`) || !strings.Contains(string(raw), `"pve/105"`) {
		t.Fatalf("imports.tf: %q %v", raw, err)
	}
	ClearImport(dir)
	if _, err := os.Stat(filepath.Join(dir, "imports.tf")); err == nil {
		t.Error("ClearImport did not remove imports.tf")
	}

	// Backup pruning keeps 30 deep, and restore writes the chosen snapshot back.
	statePath := filepath.Join(dir, "terraform.tfstate")
	for i := 0; i < 35; i++ {
		_ = os.WriteFile(statePath, []byte(strings.Repeat("x", i+1)), 0o600)
		if _, err := BackupState(dir, time.Unix(1700000000+int64(i), 0)); err != nil {
			t.Fatal(err)
		}
	}
	list, err := ListBackups(dir)
	if err != nil || len(list) != MaxStateBackups {
		t.Fatalf("backups count = %d, want %d (err %v)", len(list), MaxStateBackups, err)
	}
	oldest := list[len(list)-1]
	if err := RestoreBackup(dir, oldest.ID, time.Unix(1700009999, 0)); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(statePath)
	if int64(len(restored)) != oldest.Size {
		t.Errorf("restored size = %d, want %d", len(restored), oldest.Size)
	}
	if CheckBackupID("../terraform.tfstate") == nil {
		t.Error("path traversal accepted")
	}
}

func TestRenderVMsBothSourcesParseStateAndExportSanitization(t *testing.T) {
	t.Parallel()
	files, err := Render(Input{
		Endpoint:     "https://192.168.5.131:8006",
		TokenID:      "terraform@pve!infra",
		Insecure:     true,
		SSHPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest infra-node",
		Machines: map[string]MachineSpec{
			"web-ct": {
				Node: "pve", Cores: 1, Memory: 512, DiskGB: 8,
				Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/debian-12.tar.zst",
				OSType: "debian", IPMode: "dhcp",
			},
		},
		VMs: map[string]VMSpec{
			"app-clone": {
				Node: "pve", Cores: 2, Memory: 2048, DiskGB: 20,
				Storage: "local-lvm", Bridge: "vmbr0", VLANID: 20,
				DiskInterface: "scsi0", VMSource: "clone", TemplateVMID: 9000,
				SSHUser: "ubuntu", IPMode: "static", IPCIDR: "192.168.5.61/24", Gateway: "192.168.5.1",
				DNSServers: []string{"1.1.1.1"},
			},
			"db-img": {
				Node: "pve", Cores: 4, Memory: 4096, DiskGB: 40,
				Storage: "local-lvm", Bridge: "vmbr0", VLANID: 0,
				DiskInterface: "virtio0", VMSource: "cloud_image", CloudImage: "local:import/debian-12.qcow2",
				SSHUser: "debian", IPMode: "dhcp",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mainHCL := files["main.tf"]
	for _, wantSub := range []string{
		`variable "machines"`,
		`variable "vms"`,
		`resource "proxmox_virtual_environment_container" "machine"`,
		`resource "proxmox_virtual_environment_vm" "vm"`,
		`output "machines"`,
		`output "vms"`,
		`agent {`,
		`enabled = each.value.agent_enabled`,
		`trim    = each.value.agent_trim`,
		`username = each.value.ssh_user`,
		`vlan_id = each.value.vlan_id > 0 ? each.value.vlan_id : null`,
		`file_id      = each.value.vm_source == "cloud_image" ? each.value.cloud_image : null`,
		`vm_id = each.value.template_vm_id`,
	} {
		if !strings.Contains(mainHCL, wantSub) {
			t.Errorf("main.tf missing %q", wantSub)
		}
	}
	tfvars := files["machines.auto.tfvars.json"]
	for _, wantSub := range []string{`"web-ct"`, `"app-clone"`, `"db-img"`, `"vm_source": "clone"`, `"template_vm_id": 9000`, `"vm_source": "cloud_image"`, `"cloud_image": "local:import/debian-12.qcow2"`, `"ssh_user": "ubuntu"`, `"vlan_id": 20`, `"dns_servers": []`} {
		if !strings.Contains(tfvars, wantSub) {
			t.Errorf("tfvars missing %q:\n%s", wantSub, tfvars)
		}
	}

	// ParseState reads both outputs.machines and outputs.vms.
	stateRaw := `{
		"values": {
			"outputs": {
				"machines": {"value": {"web-ct": {"vm_id": 101, "node_name": "pve", "ipv4": "192.168.5.50/24"}}},
				"vms": {"value": {"app-clone": {"vm_id": 201, "node_name": "pve", "ipv4": "192.168.5.61"}}}
			}
		}
	}`
	st, err := ParseState([]byte(stateRaw))
	if err != nil || st["web-ct"].VMID != 101 || st["app-clone"].VMID != 201 || st["app-clone"].IPv4 != "192.168.5.61" {
		t.Fatalf("ParseState multi: %+v %v", st, err)
	}

	// PlainSummary uses VM/machine wording appropriately.
	vmPlan := &Plan{Summary: Summary{Add: 1}, Changes: []Change{{Address: `proxmox_virtual_environment_vm.vm["app-clone"]`, Action: "create"}}}
	if got := PlainSummary(vmPlan); got != "1 VM will be created." {
		t.Errorf("PlainSummary VM = %q", got)
	}
	mixedPlan := &Plan{Summary: Summary{Add: 2}, Changes: []Change{
		{Address: `proxmox_virtual_environment_container.machine["web-ct"]`, Action: "create"},
		{Address: `proxmox_virtual_environment_vm.vm["app-clone"]`, Action: "create"},
	}}
	if got := PlainSummary(mixedPlan); got != "2 machines will be created." {
		t.Errorf("PlainSummary mixed = %q", got)
	}

	// Drift explanation & VM import block.
	vd := ExplainDrift(Change{
		Address: `proxmox_virtual_environment_vm.vm["app-clone"]`,
		Action:  "update",
		Attributes: []AttrChange{
			{Path: "network_device[0].vlan_id", Before: "20", After: "30"},
		},
	})
	if vd.Machine != "app-clone" || !strings.Contains(vd.Sentence, "VLAN 20 → 30") {
		t.Errorf("ExplainDrift VM = %+v", vd)
	}
	impDir := t.TempDir()
	if err := WriteImportForKind(impDir, "vm", "app-clone", "pve", 201); err != nil {
		t.Fatal(err)
	}
	impRaw, _ := os.ReadFile(filepath.Join(impDir, "imports.tf"))
	if !strings.Contains(string(impRaw), `proxmox_virtual_environment_vm.vm["app-clone"]`) || !strings.Contains(string(impRaw), `"pve/201"`) {
		t.Errorf("VM imports.tf:\n%s", impRaw)
	}

	// Standalone Terraform .zip export includes all 7 files and never includes secrets/state/server paths.
	archive, err := ExportBundle(ExportInput{
		BundleName: "infra-node-terraform",
		Endpoint:   "https://192.168.5.131:8006",
		TokenID:    "terraform@pve!infra",
		Insecure:   true,
		Machines: map[string]MachineSpec{
			"web-ct": {
				Node: "pve", Cores: 1, Memory: 512, DiskGB: 8,
				Storage: "local-lvm", Bridge: "vmbr0", Template: "local:vztmpl/debian-12.tar.zst",
				OSType: "debian", IPMode: "dhcp",
			},
		},
		VMs: map[string]VMSpec{
			"app-clone": {
				Node: "pve", Cores: 2, Memory: 2048, DiskGB: 20,
				Storage: "local-lvm", Bridge: "vmbr0", VLANID: 20,
				DiskInterface: "scsi0", VMSource: "clone", TemplateVMID: 9000,
				SSHUser: "ubuntu", IPMode: "static", IPCIDR: "192.168.5.61/24", Gateway: "192.168.5.1",
				DNSServers: []string{"1.1.1.1"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	gotFiles := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		gotFiles[f.Name] = string(b)
	}
	for _, need := range []string{"README.md", "versions.tf", "provider.tf", "variables.tf", "main.tf", "outputs.tf", "terraform.tfvars.example"} {
		if _, ok := gotFiles[need]; !ok {
			t.Errorf("export missing %s", need)
		}
	}
	for name, content := range gotFiles {
		low := strings.ToLower(name)
		if strings.Contains(low, "tfstate") || strings.Contains(low, "backup") || strings.Contains(low, "id_ed25519") {
			t.Errorf("unexpected sensitive file in zip: %s", name)
		}
		if strings.Contains(content, "proxmox.tfvars.json") || strings.Contains(content, "BEGIN OPENSSH PRIVATE KEY") {
			t.Errorf("exported file %s leaked server secret path or key", name)
		}
	}
	if !strings.Contains(gotFiles["terraform.tfvars.example"], `"CHANGE_ME_PROXMOX_API_TOKEN_SECRET"`) ||
		!strings.Contains(gotFiles["terraform.tfvars.example"], `"app-clone"`) ||
		!strings.Contains(gotFiles["terraform.tfvars.example"], `"web-ct"`) {
		t.Errorf("terraform.tfvars.example:\n%s", gotFiles["terraform.tfvars.example"])
	}
}

func TestStage7ExpandedCapabilitiesPreviewAndSnippets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pwPath := PasswordSecretPathForTarget(dir, 2)
	if err := SaveLXCPassword(pwPath, "app-ct", "s3cr3t-init"); err != nil {
		t.Fatal(err)
	}
	if !HasLXCPasswordsFile(pwPath) {
		t.Fatalf("expected HasLXCPasswordsFile true after save")
	}
	pws, err := LoadLXCPasswords(pwPath)
	if err != nil || pws["app-ct"] != "s3cr3t-init" {
		t.Fatalf("LoadLXCPasswords: %v %v", pws, err)
	}
	if err := SaveLXCPassword(pwPath, "app-ct", ""); err != nil {
		t.Fatal(err)
	}
	if HasLXCPasswordsFile(pwPath) {
		t.Fatalf("expected password file removed once last password is cleared")
	}

	lxcSpec := MachineSpec{
		Node: "pve", PoolID: "prod", Cores: 2, Memory: 2048, Swap: 1024, DiskGB: 16,
		Storage: "local-lvm", Bridge: "vmbr0", VLANID: 30,
		Template: "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
		IPMode:   "static", IPCIDR: "10.0.30.10/24", Gateway: "10.0.30.1",
		DNSServers: []string{"1.1.1.1"}, OnBoot: true, Tags: []string{"web", "prod"},
		Features: FeaturesSpec{Nesting: true, Keyctl: true, Fuse: false},
		MountPoints: []MountPointSpec{
			{Volume: "local-lvm", Size: "20G", Path: "/mnt/data"},
			{Volume: "/srv/shared", Path: "/mnt/shared", ReadOnly: true},
		},
		ExtraNICs: []NICSpec{{Bridge: "vmbr1", VLANID: 40, IPMode: "dhcp"}},
	}
	vmSpec := VMSpec{
		Node: "pve", PoolID: "prod", Cores: 4, Memory: 4096, DiskGB: 32,
		Storage: "nvme", Bridge: "vmbr0", VLANID: 20, DiskInterface: "scsi0",
		VMSource: "cloud_image", CloudImage: "local:import/ubuntu.qcow2",
		SSHUser: "ubuntu", IPMode: "static", IPCIDR: "10.0.20.15/24", Gateway: "10.0.20.1",
		DNSServers: []string{"8.8.8.8"}, OnBoot: false, Tags: []string{"db"},
		AgentEnabled: true, AgentTrim: true, SerialConsole: true,
		UserDataFileID: "local:snippets/db-init.yaml",
		ExtraDisks:     []DiskSpec{{Storage: "hdd", Interface: "scsi1", SizeGB: 100}},
		ExtraNICs:      []NICSpec{{Bridge: "vmbr2", IPMode: "static", IPCIDR: "192.168.99.5/24"}},
	}

	if err := ValidateLXCSpec("app-ct", lxcSpec); err != nil {
		t.Fatalf("ValidateLXCSpec: %v", err)
	}
	if err := ValidateVMSpec("db-vm", vmSpec); err != nil {
		t.Fatalf("ValidateVMSpec: %v", err)
	}

	files, err := Render(Input{
		Endpoint: "https://10.0.0.2:8006", TokenID: "tf@pve!t", SSHPublicKey: "ssh-ed25519 AAAA test",
		Machines: map[string]MachineSpec{"app-ct": lxcSpec},
		VMs:      map[string]VMSpec{"db-vm": vmSpec},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, wantSub := range []string{
		`var.lxc_passwords`,
		`dynamic "mount_point"`,
		`dynamic "network_interface"`,
		`dynamic "ip_config"`,
		`dynamic "serial_device"`,
		`user_data_file_id = each.value.user_data_file_id != "" ? each.value.user_data_file_id : null`,
	} {
		if !strings.Contains(files["main.tf"], wantSub) {
			t.Errorf("main.tf missing %q", wantSub)
		}
	}

	hcl, tfvars, cc := RenderMachinePreview("lxc", "app-ct", &lxcSpec, nil, true, nil, "")
	if !strings.Contains(hcl, `var.lxc_passwords["app-ct"]`) || !strings.Contains(tfvars, `"(sensitive)"`) || cc != "" {
		t.Fatalf("unexpected LXC preview:\nHCL:\n%s\ntfvars:\n%s\ncc:%q", hcl, tfvars, cc)
	}

	vmHCL, _, vmCC := RenderMachinePreview("vm", "db-vm", nil, &vmSpec, false, []string{"curl", "htop"}, "runcmd:\n  - echo ok")
	if !strings.Contains(vmHCL, `serial_device`) || !strings.Contains(vmCC, "#cloud-config") || !strings.Contains(vmCC, "  - curl") || !strings.Contains(vmCC, "  - echo ok") {
		t.Fatalf("unexpected VM preview:\nHCL:\n%s\ncc:\n%s", vmHCL, vmCC)
	}

	zipBytes, err := ExportBundle(ExportInput{
		BundleName:   "stage7-test",
		Endpoint:     "https://10.0.0.2:8006",
		TokenID:      "tf@pve!t",
		Machines:     map[string]MachineSpec{"app-ct": lxcSpec},
		VMs:          map[string]VMSpec{"db-vm": vmSpec},
		CloudConfigs: map[string]string{"db-vm": vmCC},
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatal(err)
	}
	foundSnippet := false
	for _, f := range zr.File {
		if f.Name == "snippets/db-vm-user-data.yaml" {
			foundSnippet = true
		}
	}
	if !foundSnippet {
		t.Errorf("expected snippets/db-vm-user-data.yaml in ExportBundle archive")
	}
}
