package tf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const MaxStackBytes = 256 * 1024

var stackManagedFiles = []string{"versions.tf", "provider.tf", "main.tf", "stack.auto.tfvars.json"}

func PluginCacheDir(dataDir string) string {
	return filepath.Join(dataDir, "terraform", ".plugin-cache")
}

func StackWorkspaceDir(dataDir string, stackID int64) string {
	return filepath.Join(dataDir, "terraform", "stacks", fmt.Sprintf("%d", stackID))
}

// WriteStack renders an isolated Custom Terraform Stack workspace.
// versions.tf and provider.tf remain locked to infra-node's generated
// provider configuration so stack HCL cannot override credentials or backends.
func WriteStack(dir, endpoint, tokenID string, insecure bool, sshPubKey, hclContent string) error {
	vars := map[string]any{
		"proxmox_endpoint": endpoint,
		"proxmox_token_id": tokenID,
		"proxmox_insecure": insecure,
		"ssh_public_key":   sshPubKey,
	}
	raw, err := json.MarshalIndent(vars, "", "  ")
	if err != nil {
		return fmt.Errorf("encode stack variables: %w", err)
	}
	body := hclContent
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	files := map[string]string{
		"versions.tf":            versionsTF,
		"provider.tf":            providerTF,
		"main.tf":                body,
		"stack.auto.tfvars.json": string(append(raw, '\n')),
	}
	for _, name := range stackManagedFiles {
		if err := writePrivate(filepath.Join(dir, name), []byte(files[name])); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

func ReadStackFiles(dir string) ([][2]string, error) {
	var out [][2]string
	for _, name := range stackManagedFiles {
		data, err := os.ReadFile(filepath.Join(dir, name))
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

// ------------------------------------------------------------------ Static HCL Guardrails

var (
	hclProvisionerRe   = regexp.MustCompile(`\bprovisioner\b`)
	hclProviderRe      = regexp.MustCompile(`(?m)^\s*provider\b|\bprovider\s+"`)
	hclTerraformBlkRe  = regexp.MustCompile(`\bterraform\s*\{`)
	hclHostFuncRe      = regexp.MustCompile(`\b(file|filebase64|fileset|templatefile|fileexists|dirname|abspath|pathexpand)\s*\(`)
	hclTokenSecretRe   = regexp.MustCompile(`\bvar\s*\.\s*proxmox_token_secret\b`)
	hclForbiddenResRe  = regexp.MustCompile(`(?m)\b(resource|data)\s+"(local|external)_[a-z0-9_]+"`)
	hclForbiddenSrcRe  = regexp.MustCompile(`"hashicorp/(local|external)"|"registry\.terraform\.io/hashicorp/(local|external)"`)
	hclDynamicProvRe   = regexp.MustCompile(`\bbackend\s+"|\brequired_providers\s*\{`)
)

// scanHCLLexemes returns two sanitized views of hcl:
// - noComments: comments replaced with spaces (preserving strings & heredocs so secret interpolations are visible)
// - noStrings: both comments and string/heredoc bodies replaced with spaces (avoiding false positives on identifiers in strings)
func scanHCLLexemes(hcl string) (noComments, noStrings string) {
	var cBuf, sBuf strings.Builder
	cBuf.Grow(len(hcl))
	sBuf.Grow(len(hcl))

	writeBoth := func(b byte) {
		cBuf.WriteByte(b)
		sBuf.WriteByte(b)
	}
	writeCommentSpace := func(b byte) {
		if b == '\n' {
			writeBoth('\n')
		} else {
			writeBoth(' ')
		}
	}

	n := len(hcl)
	for i := 0; i < n; {
		ch := hcl[i]
		// Line comments: # or //
		if ch == '#' || (ch == '/' && i+1 < n && hcl[i+1] == '/') {
			for i < n && hcl[i] != '\n' {
				writeCommentSpace(hcl[i])
				i++
			}
			continue
		}
		// Block comments: /* ... */
		if ch == '/' && i+1 < n && hcl[i+1] == '*' {
			writeCommentSpace('/')
			writeCommentSpace('*')
			i += 2
			for i < n {
				if hcl[i] == '*' && i+1 < n && hcl[i+1] == '/' {
					writeCommentSpace('*')
					writeCommentSpace('/')
					i += 2
					break
				}
				writeCommentSpace(hcl[i])
				i++
			}
			continue
		}
		// Double-quoted strings
		if ch == '"' {
			writeBoth('"')
			i++
			for i < n {
				if hcl[i] == '\\' && i+1 < n {
					cBuf.WriteByte(hcl[i])
					cBuf.WriteByte(hcl[i+1])
					sBuf.WriteByte(' ')
					sBuf.WriteByte(' ')
					i += 2
					continue
				}
				if hcl[i] == '"' {
					writeBoth('"')
					i++
					break
				}
				cBuf.WriteByte(hcl[i])
				if hcl[i] == '\n' {
					sBuf.WriteByte('\n')
				} else {
					sBuf.WriteByte(' ')
				}
				i++
			}
			continue
		}
		// Heredocs: <<EOF or <<-EOF
		if ch == '<' && i+1 < n && hcl[i+1] == '<' {
			start := i
			j := i + 2
			if j < n && hcl[j] == '-' {
				j++
			}
			tagStart := j
			for j < n && ((hcl[j] >= 'A' && hcl[j] <= 'Z') || (hcl[j] >= 'a' && hcl[j] <= 'z') || (hcl[j] >= '0' && hcl[j] <= '9') || hcl[j] == '_') {
				j++
			}
			delim := hcl[tagStart:j]
			if delim != "" && j < n && (hcl[j] == '\n' || (hcl[j] == '\r' && j+1 < n && hcl[j+1] == '\n')) {
				cBuf.WriteString(hcl[start:j])
				sBuf.WriteString(hcl[start:j])
				i = j
				for i < n {
					lineStart := i
					nl := strings.IndexByte(hcl[i:], '\n')
					var lineEnd int
					if nl < 0 {
						lineEnd = n
					} else {
						lineEnd = i + nl + 1
					}
					trimmed := strings.TrimSpace(hcl[lineStart:lineEnd])
					if trimmed == delim {
						cBuf.WriteString(hcl[lineStart:lineEnd])
						sBuf.WriteString(hcl[lineStart:lineEnd])
						i = lineEnd
						break
					}
					cBuf.WriteString(hcl[lineStart:lineEnd])
					for k := lineStart; k < lineEnd; k++ {
						if hcl[k] == '\n' {
							sBuf.WriteByte('\n')
						} else {
							sBuf.WriteByte(' ')
						}
					}
					i = lineEnd
				}
				continue
			}
		}
		writeBoth(ch)
		i++
	}
	return cBuf.String(), sBuf.String()
}

// CheckTerraformContent enforces static HCL guardrails for Custom Terraform Stacks
// before writing or planning: forbids provisioners, provider/terraform blocks,
// local/external providers, host file-reading functions, and var.proxmox_token_secret.
func CheckTerraformContent(hcl string) error {
	if strings.TrimSpace(hcl) == "" {
		return CheckError("Stack HCL cannot be empty.")
	}
	if len(hcl) > MaxStackBytes || strings.ContainsRune(hcl, '\x00') {
		return CheckError(fmt.Sprintf("Stack HCL must be plain UTF-8 text under %d KB.", MaxStackBytes>>10))
	}
	noComments, noStrings := scanHCLLexemes(hcl)
	switch {
	case hclProvisionerRe.MatchString(noStrings):
		return CheckError("Custom stacks cannot use Terraform provisioner blocks (local-exec / remote-exec); configure guests via Ansible instead.")
	case hclProviderRe.MatchString(noStrings):
		return CheckError("Custom stacks cannot declare provider blocks; infra-node binds provider.tf automatically to the selected Target.")
	case hclTerraformBlkRe.MatchString(noStrings) || hclDynamicProvRe.MatchString(noStrings):
		return CheckError("Custom stacks cannot declare terraform/backend/required_providers blocks; versions.tf is managed by infra-node.")
	case hclHostFuncRe.MatchString(noStrings):
		return CheckError("Custom stacks cannot call host filesystem functions (file, filebase64, fileset, templatefile, fileexists, pathexpand, dirname, abspath).")
	case hclForbiddenResRe.MatchString(noComments) || hclForbiddenSrcRe.MatchString(noComments):
		return CheckError("Custom stacks cannot use local_* or external_* resources/data sources.")
	case hclTokenSecretRe.MatchString(noComments):
		return CheckError("Custom stacks cannot reference var.proxmox_token_secret directly.")
	}
	return nil
}

// ------------------------------------------------------------------ Validate & Generic State Helpers

type ValidateDiagnostic struct {
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Detail   string `json:"detail"`
}

func ParseValidateJSON(data []byte) (bool, []string) {
	var doc struct {
		Valid       bool                 `json:"valid"`
		Diagnostics []ValidateDiagnostic `json:"diagnostics"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		msg := strings.TrimSpace(string(data))
		if msg == "" {
			return false, []string{"terraform validate failed."}
		}
		return false, []string{msg}
	}
	var out []string
	for _, d := range doc.Diagnostics {
		line := strings.TrimSpace(d.Summary)
		if d.Detail != "" {
			if line != "" {
				line += ": " + strings.TrimSpace(d.Detail)
			} else {
				line = strings.TrimSpace(d.Detail)
			}
		}
		if line != "" {
			if d.Severity != "" {
				out = append(out, d.Severity+": "+line)
			} else {
				out = append(out, line)
			}
		}
	}
	return doc.Valid, out
}

// CountStateFileResources inspects <dir>/terraform.tfstate directly to count
// managed resources without spawning a terraform subprocess.
func CountStateFileResources(dir string) int {
	raw, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if err != nil || len(raw) == 0 {
		return 0
	}
	var doc struct {
		Resources []struct {
			Mode      string `json:"mode"`
			Instances []any  `json:"instances"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0
	}
	count := 0
	for _, r := range doc.Resources {
		if r.Mode == "" || r.Mode == "managed" {
			if len(r.Instances) > 0 {
				count += len(r.Instances)
			} else {
				count++
			}
		}
	}
	return count
}

type EnrolledHostCandidate struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	SSHUser string `json:"ssh_user"`
}

type stateModule struct {
	Resources []struct {
		Address string `json:"address"`
		Mode    string `json:"mode"`
	} `json:"resources"`
	ChildModules []stateModule `json:"child_modules"`
}

func countStateModuleResources(m stateModule) int {
	n := 0
	for _, r := range m.Resources {
		if r.Mode == "" || r.Mode == "managed" {
			n++
		}
	}
	for _, c := range m.ChildModules {
		n += countStateModuleResources(c)
	}
	return n
}

// ParseStackStateOutputs reads `terraform show -json` output to count active
// managed resources and extract the optional `output "enroll_hosts"` list.
func ParseStackStateOutputs(data []byte) (int, []EnrolledHostCandidate, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return 0, []EnrolledHostCandidate{}, nil
	}
	var doc struct {
		Values struct {
			RootModule stateModule `json:"root_module"`
			Outputs    map[string]struct {
				Value json.RawMessage `json:"value"`
			} `json:"outputs"`
		} `json:"values"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, nil, fmt.Errorf("parse stack state JSON: %w", err)
	}
	count := countStateModuleResources(doc.Values.RootModule)
	candidates := []EnrolledHostCandidate{}
	if out, ok := doc.Values.Outputs["enroll_hosts"]; ok && len(out.Value) > 0 {
		var list []EnrolledHostCandidate
		if err := json.Unmarshal(out.Value, &list); err == nil {
			for _, c := range list {
				c.Name = strings.ToLower(strings.TrimSpace(c.Name))
				c.Address = strings.TrimSpace(c.Address)
				c.SSHUser = strings.TrimSpace(c.SSHUser)
				if c.SSHUser == "" {
					c.SSHUser = "root"
				}
				if c.Name != "" && c.Address != "" {
					candidates = append(candidates, c)
				}
			}
		}
	}
	return count, candidates, nil
}

func ExportStackBundle(stackName, endpoint, tokenID string, insecure bool, hclContent string) ([]byte, error) {
	body := hclContent
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	tfvarsExample := fmt.Sprintf("# Fill in proxmox_token_secret before running terraform plan/apply.\nproxmox_endpoint     = %q\nproxmox_token_id     = %q\nproxmox_token_secret = \"CHANGE_ME_PROXMOX_API_TOKEN_SECRET\"\nproxmox_insecure     = %t\nssh_public_key       = \"ssh-ed25519 AAAA... user@host\"\n",
		endpoint, tokenID, insecure)
	readme := fmt.Sprintf("# %s — Custom Terraform Stack Export\n\nExported from infra-node without API token secrets or state files.\n\n## Usage\n\n```sh\ncp terraform.tfvars.example terraform.tfvars\n# edit terraform.tfvars with your proxmox_token_secret and ssh_public_key\nterraform init\nterraform plan\nterraform apply\n```\n", stackName)
	return packZip(map[string]string{
		"README.md":                readme,
		"versions.tf":              versionsTF,
		"provider.tf":              "# Standalone Proxmox provider configuration exported by infra-node.\n\n" + providerBlockHCL + "\n" + providerVarsHCL,
		"main.tf":                  body,
		"terraform.tfvars.example": tfvarsExample,
	})
}
