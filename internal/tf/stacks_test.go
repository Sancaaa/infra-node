package tf

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckTerraformContentGuardrails(t *testing.T) {
	validHCL := `# Comments mentioning provisioner "local-exec" and file("/etc/passwd") are safe.
resource "proxmox_virtual_environment_pool" "lab" {
  pool_id = "lab-pool"
  comment = "Contains words like provider or templatefile safely inside quotes"
}
`
	if err := CheckTerraformContent(validHCL); err != nil {
		t.Fatalf("expected valid HCL to pass, got: %v", err)
	}

	blockedCases := []struct {
		name string
		hcl  string
	}{
		{"empty", "   \n# only comment\n"},
		{"local_exec_provisioner", `resource "null_resource" "x" { provisioner "local-exec" { command = "id" } }`},
		{"remote_exec_provisioner", `resource "null_resource" "x" { provisioner "remote-exec" { inline = ["id"] } }`},
		{"provider_override", `provider "proxmox" { endpoint = "https://evil" }`},
		{"terraform_backend", `terraform { backend "local" { path = "/tmp/x" } }`},
		{"file_func", `locals { k = file("/etc/shadow") }`},
		{"templatefile_func", `locals { t = templatefile("x.tftpl", {}) }`},
		{"local_provider_resource", `resource "local_file" "x" { filename = "/tmp/p" content = "hi" }`},
		{"external_data", `data "external" "x" { program = ["sh"] }`},
		{"external_data_source", `data "external_cmd" "x" { program = ["id"] }`},
		{"token_secret_direct", `output "leak" { value = var.proxmox_token_secret }`},
		{"token_secret_interpolated", `resource "proxmox_virtual_environment_pool" "p" { comment = "${var.proxmox_token_secret}" }`},
	}
	for _, tc := range blockedCases {
		if err := CheckTerraformContent(tc.hcl); err == nil {
			t.Errorf("%s: expected CheckTerraformContent error, got nil", tc.name)
		}
	}
}

func TestWriteStackParseOutputsAndExportBundle(t *testing.T) {
	dir := t.TempDir()
	hcl := `resource "proxmox_virtual_environment_pool" "p" { pool_id = "dev" }`
	if err := WriteStack(dir, "https://10.0.0.5:8006", "tf@pve!tok", true, "ssh-ed25519 AAAA test", hcl); err != nil {
		t.Fatal(err)
	}
	files, err := ReadStackFiles(dir)
	if err != nil || len(files) != 4 {
		t.Fatalf("ReadStackFiles: %d %v", len(files), err)
	}
	mainRaw, _ := os.ReadFile(filepath.Join(dir, "main.tf"))
	if !strings.Contains(string(mainRaw), `pool_id = "dev"`) {
		t.Fatalf("unexpected main.tf: %s", mainRaw)
	}
	varsRaw, _ := os.ReadFile(filepath.Join(dir, "stack.auto.tfvars.json"))
	if strings.Contains(string(varsRaw), "token_secret") {
		t.Fatalf("stack.auto.tfvars.json must not hold proxmox_token_secret")
	}

	r := Runner{Bin: "terraform", Dir: dir, PluginCacheDir: PluginCacheDir(dir)}
	cmd := r.InitCmd()
	if !strings.Contains(strings.Join(cmd.Env, "\n"), "TF_PLUGIN_CACHE_DIR=") {
		t.Fatalf("expected TF_PLUGIN_CACHE_DIR in InitCmd env, got %v", cmd.Env)
	}

	stateShow := `{
		"values": {
			"root_module": {
				"resources": [
					{"address": "proxmox_virtual_environment_vm.app", "mode": "managed"},
					{"address": "data.proxmox_virtual_environment_node.n", "mode": "data"}
				]
			},
			"outputs": {
				"enroll_hosts": {
					"value": [{"name": "App-01", "address": "10.0.0.50", "ssh_user": "ubuntu"}]
				}
			}
		}
	}`
	cnt, cands, err := ParseStackStateOutputs([]byte(stateShow))
	if err != nil || cnt != 1 || len(cands) != 1 || cands[0].Name != "app-01" || cands[0].SSHUser != "ubuntu" {
		t.Fatalf("ParseStackStateOutputs: cnt=%d cands=%+v err=%v", cnt, cands, err)
	}

	zipBytes, err := ExportStackBundle("dev-pool", "https://10.0.0.5:8006", "tf@pve!tok", true, hcl)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		got[f.Name] = string(b)
	}
	for _, need := range []string{"README.md", "versions.tf", "provider.tf", "main.tf", "terraform.tfvars.example"} {
		if _, ok := got[need]; !ok {
			t.Errorf("stack export missing %s", need)
		}
	}
}
