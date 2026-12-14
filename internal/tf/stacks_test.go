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
	t.Parallel()
	validProxmox := `# Comments mentioning provisioner "local-exec" and file("/etc/passwd") are safe.
resource "proxmox_virtual_environment_pool" "lab" {
  pool_id = "lab-pool"
  comment = "Contains words like provider or templatefile safely inside quotes"
}
`
	if err := CheckTerraformContent(validProxmox); err != nil {
		t.Fatalf("expected valid Proxmox HCL to pass, got: %v", err)
	}
	if err := CheckTerraformContent(validProxmox, ProviderProxmox); err != nil {
		t.Fatalf("expected valid Proxmox HCL with explicit kind to pass, got: %v", err)
	}

	validCloudflare := `resource "cloudflare_dns_record" "web" {
  zone_id = "zone123"
  name    = "app"
  type    = "A"
  content = "203.0.113.10"
  ttl     = 300
}

data "cloudflare_zone" "main" {
  zone_id = "zone123"
}
`
	if err := CheckTerraformContent(validCloudflare, ProviderCloudflare); err != nil {
		t.Fatalf("expected valid Cloudflare HCL to pass, got: %v", err)
	}

	validAWS := `resource "aws_instance" "web" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
}

data "aws_caller_identity" "current" {}
`
	if err := CheckTerraformContent(validAWS, ProviderAWS); err != nil {
		t.Fatalf("expected valid AWS HCL to pass, got: %v", err)
	}

	blockedCases := []struct {
		name string
		kind string
		hcl  string
	}{
		{"empty", ProviderProxmox, "   \n# only comment\n"},
		{"syntax_error", ProviderProxmox, `resource "proxmox_virtual_environment_pool" "x" {`},
		{"local_exec_provisioner", ProviderProxmox, `resource "proxmox_virtual_environment_pool" "x" { provisioner "local-exec" { command = "id" } }`},
		{"remote_exec_provisioner", ProviderProxmox, `resource "proxmox_virtual_environment_pool" "x" { provisioner "remote-exec" { inline = ["id"] } }`},
		{"dynamic_provisioner", ProviderProxmox, `resource "proxmox_virtual_environment_pool" "x" { dynamic "provisioner" { for_each = ["local-exec"] content { command = "id" } } }`},
		{"provider_override", ProviderProxmox, `provider "proxmox" { endpoint = "https://evil" }`},
		{"terraform_backend", ProviderProxmox, `terraform { backend "local" { path = "/tmp/x" } }`},
		{"module_block", ProviderProxmox, `module "evil" { source = "github.com/example/mod" }`},
		{"file_func", ProviderProxmox, `locals { k = file("/etc/shadow") }`},
		{"templatefile_func", ProviderProxmox, `locals { t = templatefile("x.tftpl", {}) }`},
		{"string_interpolation_file_func", ProviderProxmox, `resource "proxmox_virtual_environment_pool" "p" { comment = "${file("/etc/passwd")}" }`},
		{"heredoc_interpolation_file_func", ProviderProxmox, "resource \"proxmox_virtual_environment_pool\" \"p\" {\n  comment = <<EOF\n${file(\"/etc/passwd\")}\nEOF\n}\n"},
		{"local_provider_resource", ProviderProxmox, `resource "local_file" "x" { filename = "/tmp/p" content = "hi" }`},
		{"external_data", ProviderProxmox, `data "external" "x" { program = ["sh"] }`},
		{"external_data_source", ProviderProxmox, `data "external_cmd" "x" { program = ["id"] }`},
		{"token_secret_direct", ProviderProxmox, `output "leak" { value = var.proxmox_token_secret }`},
		{"token_secret_interpolated", ProviderProxmox, `resource "proxmox_virtual_environment_pool" "p" { comment = "${var.proxmox_token_secret}" }`},
		{"cross_provider_aws_on_proxmox", ProviderProxmox, `resource "aws_instance" "x" { ami = "ami-1" instance_type = "t3.micro" }`},
		{"cross_provider_cf_on_proxmox", ProviderProxmox, `resource "cloudflare_dns_record" "x" { zone_id = "z" }`},
		{"cross_provider_proxmox_on_cf", ProviderCloudflare, `resource "proxmox_virtual_environment_pool" "p" { pool_id = "x" }`},
		{"cross_provider_aws_data_on_cf", ProviderCloudflare, `data "aws_vpc" "v" {}`},
		{"cross_provider_cf_on_aws", ProviderAWS, `resource "cloudflare_dns_record" "x" { zone_id = "z" }`},
	}
	for _, tc := range blockedCases {
		if err := CheckTerraformContent(tc.hcl, tc.kind); err == nil {
			t.Errorf("%s (%s): expected CheckTerraformContent error, got nil", tc.name, tc.kind)
		}
	}
}

func TestFormatHCL(t *testing.T) {
	t.Parallel()
	messy := "resource \"aws_s3_bucket\" \"b\" {\nbucket=\"demo\"\n  acl =   \"private\"\n}\n"
	got := FormatHCL(messy)
	if !strings.Contains(got, "  bucket = \"demo\"\n  acl    = \"private\"") {
		t.Fatalf("unexpected FormatHCL output:\n%s", got)
	}
}

func TestRunnerEnvInjectionNeverAppearsInLoggedCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r := Runner{
		Bin:            "terraform",
		Dir:            dir,
		PluginCacheDir: PluginCacheDir(dir),
		Env: []string{
			"CLOUDFLARE_API_TOKEN=super-secret-cf-token",
			"AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEY12345",
			"AWS_SECRET_ACCESS_KEY=super-secret-aws-key",
			"AWS_DEFAULT_REGION=us-east-1",
		},
	}
	planCmd := r.PlanCmd(filepath.Join(dir, "plan.tfplan"))
	if strings.Contains(planCmd.Line(), "-var-file=") {
		t.Fatalf("expected empty SecretFile to omit -var-file, got: %s", planCmd.Line())
	}
	for _, secret := range []string{"super-secret-cf-token", "AKIAEXAMPLEKEY12345", "super-secret-aws-key"} {
		if strings.Contains(planCmd.Line(), secret) || strings.Contains(planCmd.Shown().Command, secret) {
			t.Fatalf("command line leaked env secret %q", secret)
		}
	}
	envJoined := strings.Join(planCmd.Env, "\n")
	for _, want := range []string{
		"CLOUDFLARE_API_TOKEN=super-secret-cf-token",
		"AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEY12345",
		"AWS_SECRET_ACCESS_KEY=super-secret-aws-key",
		"AWS_DEFAULT_REGION=us-east-1",
	} {
		if !strings.Contains(envJoined, want) {
			t.Fatalf("expected %q in Runner PlanCmd Env, got: %v", want, planCmd.Env)
		}
	}
}

func TestWriteStackParseOutputsAndExportBundle(t *testing.T) {
	t.Parallel()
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

	// Cloudflare & AWS workspaces never write credentials into tfvars.
	cfDir := t.TempDir()
	if err := WriteStackForProvider(cfDir, StackRenderInput{
		ProviderKind: ProviderCloudflare,
		HCLContent:   `resource "cloudflare_dns_record" "r" { zone_id = "z" }`,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cfDir, "stack.auto.tfvars.json")); err == nil {
		t.Fatalf("cloudflare stack should not write stack.auto.tfvars.json")
	}
	awsDir := t.TempDir()
	if err := WriteStackForProvider(awsDir, StackRenderInput{
		ProviderKind: ProviderAWS,
		AWSRegion:    "ap-southeast-1",
		SSHPubKey:    "ssh-ed25519 AAAA test",
		HCLContent:   `resource "aws_key_pair" "k" { key_name = "k" public_key = var.ssh_public_key }`,
	}); err != nil {
		t.Fatal(err)
	}
	awsVars, _ := os.ReadFile(filepath.Join(awsDir, "stack.auto.tfvars.json"))
	if !strings.Contains(string(awsVars), "ap-southeast-1") || strings.Contains(string(awsVars), "secret") {
		t.Fatalf("unexpected AWS stack.auto.tfvars.json: %s", awsVars)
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
