package ansible

import (
	"archive/zip"
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ExportInput contains the non-secret data required to produce a portable
// Ansible bundle (.zip) that can be committed to Git or run from any CLI.
// Vault ciphertexts, vault passwords, server private key paths, and im_access
// keys are deliberately excluded.
type ExportInput struct {
	BundleName          string // e.g. "tune" for single playbook or "infra-node-ansible"
	Hosts               []Host
	Groups              []Group
	Playbooks           map[string]string // playbook name -> YAML content
	IncludeRoles        bool              // include site.yml, host plans, and embedded library roles
	Plans               map[string]HostPlan
	SecretNames         []string // names of referenced secrets (written as placeholders only)
	GlobalVars          []Var    // plain global vars written to group_vars/all.yml
	GlobalEncryptedKeys []string // redacted global encrypted var keys written to group_vars/all.yml.example
}

// ExportBundle builds an in-memory .zip archive containing portable Ansible
// files (README.md, ansible.cfg, inventory.ini, playbooks/*.yml, optional
// roles/site.yml, and group_vars/all.yml.example for any referenced secrets).
func ExportBundle(in ExportInput) ([]byte, error) {
	files, err := ExportBundleFiles(in)
	if err != nil {
		return nil, err
	}
	return packZip(files)
}

// ExportBundleFiles renders the redacted Ansible repository tree without packing
// a zip archive (shared by both ExportBundle and outbound GitOps mirroring).
func ExportBundleFiles(in ExportInput) (map[string]string, error) {
	files := map[string]string{}

	files["ansible.cfg"] = exportAnsibleCfg()
	files["inventory.ini"] = exportInventory(in.Hosts, in.Groups)

	// Collect secret names referenced by exported playbooks or group/host vars.
	secretSet := map[string]bool{}
	for _, name := range in.SecretNames {
		if CheckSecretName(name) == nil {
			secretSet[name] = true
		}
	}
	for _, content := range in.Playbooks {
		for _, m := range jinjaSecretVarRe.FindAllStringSubmatch(content, -1) {
			secretSet[m[1]] = true
		}
	}

	// Non-secret global vars.
	if len(in.GlobalVars) > 0 {
		for _, v := range in.GlobalVars {
			if name, ok := SecretRef(v.Value); ok {
				secretSet[name] = true
			}
		}
		files["group_vars/all.yml"] = exportVarsYAML(in.GlobalVars)
	}

	// Non-secret group_vars and host_vars, plus *.example for scoped encrypted vars.
	for _, g := range in.Groups {
		if len(g.Vars) > 0 {
			for _, v := range g.Vars {
				if name, ok := SecretRef(v.Value); ok {
					secretSet[name] = true
				}
			}
			files["group_vars/"+g.Name+".yml"] = exportVarsYAML(g.Vars)
		}
		if exKeys := collectEncryptedKeys(g.EncryptedKeys, g.EncryptedVars); len(exKeys) > 0 {
			files["group_vars/"+g.Name+".yml.example"] = exportExampleVaultYAML("group_vars/"+g.Name+".yml", exKeys)
		}
	}
	for _, h := range in.Hosts {
		var vars []Var
		for _, v := range h.Vars {
			if name, ok := SecretRef(v.Value); ok {
				secretSet[name] = true
			}
			vars = append(vars, v)
		}
		if exKeys := collectEncryptedKeys(h.EncryptedKeys, h.EncryptedVars); len(exKeys) > 0 {
			files["host_vars/"+h.Name+".yml.example"] = exportExampleVaultYAML("host_vars/"+h.Name+".yml", exKeys)
		}
		if in.IncludeRoles {
			if plan, ok := in.Plans[h.Name]; ok && len(plan.Roles) > 0 {
				files["host_vars/"+h.Name+".yml"] = exportHostVarsYAML(vars, plan)
				for _, r := range plan.Roles {
					for _, val := range plan.Params[r] {
						if s, ok := val.(string); ok {
							if name, isRef := SecretRef(s); isRef {
								secretSet[name] = true
							}
						}
					}
				}
				continue
			}
		}
		if len(vars) > 0 {
			files["host_vars/"+h.Name+".yml"] = exportVarsYAML(vars)
		}
	}

	// Playbooks.
	pbNames := make([]string, 0, len(in.Playbooks))
	for name, content := range in.Playbooks {
		pbNames = append(pbNames, name)
		if !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		files["playbooks/"+name+".yml"] = content
	}
	sort.Strings(pbNames)

	// Optional embedded library roles + site.yml.
	if in.IncludeRoles {
		files["site.yml"] = exportSiteYAML()
		for path, content := range RoleFiles() {
			files[path] = content
		}
	}

	// Placeholder vault file when any secret or global encrypted var is present (never real ciphertexts!).
	secretList := make([]string, 0, len(secretSet))
	for name := range secretSet {
		secretList = append(secretList, name)
	}
	sort.Strings(secretList)
	globalExampleKeys := collectEncryptedKeys(in.GlobalEncryptedKeys, nil)
	if len(secretList) > 0 || len(globalExampleKeys) > 0 {
		exMap := yamlMap()
		seen := map[string]bool{}
		for _, name := range secretList {
			k := SecretVar(name)
			seen[k] = true
			exMap.Content = append(exMap.Content, yamlKey(k), yamlQuoted("CHANGE_ME_USE_ANSIBLE_VAULT"))
		}
		for _, k := range globalExampleKeys {
			if seen[k] {
				continue
			}
			exMap.Content = append(exMap.Content, yamlKey(k), yamlQuoted("CHANGE_ME_USE_ANSIBLE_VAULT"))
		}
		files["group_vars/all.yml.example"] = "# Example secrets file — never commit plaintext secrets.\n" +
			"# Copy to group_vars/all.yml and encrypt values with `ansible-vault encrypt_string`.\n---\n" +
			yamlEncode(exMap)
	}

	files["README.md"] = exportReadme(in.BundleName, pbNames, secretList, in.IncludeRoles)

	return files, nil
}

func exportAnsibleCfg() string {
	return `# Portable Ansible configuration exported by infra-node.
# Adjust private_key_file and vault_password_file for your local environment.

[defaults]
inventory = inventory.ini
host_key_checking = True
stdout_callback = default
# private_key_file = ~/.ssh/id_ed25519
# vault_password_file = .vault_pass

[ssh_connection]
pipelining = True
`
}

func exportInventory(hosts []Host, groups []Group) string {
	sortedHosts := append([]Host{}, hosts...)
	sort.Slice(sortedHosts, func(i, j int) bool { return sortedHosts[i].Name < sortedHosts[j].Name })

	var b strings.Builder
	b.WriteString("# Inventory exported by infra-node\n")
	if len(sortedHosts) == 0 {
		b.WriteString("# Add your managed hosts below, for example:\n")
		b.WriteString("# web-1 ansible_host=192.168.1.50 ansible_port=22 ansible_user=root\n")
	} else {
		for _, h := range sortedHosts {
			port := h.Port
			if port == 0 {
				port = 22
			}
			if jumpSpec, err := ProxyJumpSpec(h.JumpHost, h.JumpUser, h.JumpPort); err == nil && jumpSpec != "" {
				fmt.Fprintf(&b, "%s ansible_host=%s ansible_port=%d ansible_user=%s ansible_ssh_common_args='-o ProxyJump=%s'\n", h.Name, h.Address, port, h.User, jumpSpec)
			} else {
				fmt.Fprintf(&b, "%s ansible_host=%s ansible_port=%d ansible_user=%s\n", h.Name, h.Address, port, h.User)
			}
		}
	}

	sortedGroups := append([]Group{}, groups...)
	sort.Slice(sortedGroups, func(i, j int) bool { return sortedGroups[i].Name < sortedGroups[j].Name })
	for _, g := range sortedGroups {
		fmt.Fprintf(&b, "\n[%s]\n", g.Name)
		members := append([]string{}, g.Hosts...)
		sort.Strings(members)
		for _, m := range members {
			b.WriteString(m + "\n")
		}
	}
	return b.String()
}

func collectEncryptedKeys(keys []string, enc map[string]string) []string {
	set := map[string]bool{}
	for _, k := range keys {
		if k != "" {
			set[k] = true
		}
	}
	for k := range enc {
		if k != "" {
			set[k] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func exportExampleVaultYAML(targetPath string, keys []string) string {
	exMap := yamlMap()
	for _, k := range keys {
		exMap.Content = append(exMap.Content, yamlKey(k), yamlQuoted("CHANGE_ME_USE_ANSIBLE_VAULT"))
	}
	return "# Example encrypted variables — never commit plaintext secrets.\n" +
		fmt.Sprintf("# Merge into %s and encrypt values with `ansible-vault encrypt_string`.\n---\n", targetPath) +
		yamlEncode(exMap)
}

func exportVarsYAML(vars []Var) string {
	return "---\n" + yamlEncode(varsMapNode(vars))
}

func exportHostVarsYAML(vars []Var, plan HostPlan) string {
	m := varsMapNode(vars)
	if len(plan.Roles) > 0 {
		m.Content = append(m.Content, yamlKey("im_roles"), yamlFlowQuotedSeq(plan.Roles))
		for _, role := range plan.Roles {
			params := plan.Params[role]
			keys := make([]string, 0, len(params))
			for k := range params {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				m.Content = append(m.Content, yamlKey(k), yamlParamNode(params[k]))
			}
		}
	}
	return "---\n" + yamlEncode(m)
}

func exportSiteYAML() string {
	tasks := yamlSeq()
	for _, role := range Library {
		tasks.Content = append(tasks.Content, yamlMap(
			yamlKey("name"), yamlPlain("Apply role "+role.Name),
			yamlKey("ansible.builtin.include_role"), yamlMap(yamlKey("name"), yamlPlain(role.Name)),
			yamlKey("when"), yamlPlain(fmt.Sprintf("%q in (im_roles | default([]))", role.Name)),
			yamlKey("tags"), &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle, Content: []*yaml.Node{yamlPlain(role.Name)}},
		))
	}
	play := yamlMap(
		yamlKey("name"), yamlPlain("Configure managed hosts"),
		yamlKey("hosts"), yamlPlain("all"),
		yamlKey("become"), yamlBool(true),
		yamlKey("tasks"), tasks,
	)
	return "# Site playbook exported by infra-node\n" + yamlEncode(yamlSeq(play))
}

func exportReadme(bundleName string, pbNames, secretList []string, includeRoles bool) string {
	var b strings.Builder
	title := bundleName
	if title == "" {
		title = "infra-node Ansible Export"
	}
	fmt.Fprintf(&b, "# %s\n\n", title)
	b.WriteString("Exported from `infra-node`. No secrets, vault passwords, or SSH private keys are included in this archive.\n\n")
	b.WriteString("## Quick start\n\n```bash\n")
	if len(pbNames) == 1 {
		fmt.Fprintf(&b, "# Dry-run preview first:\nansible-playbook playbooks/%s.yml --check --diff\n\n", pbNames[0])
		fmt.Fprintf(&b, "# Apply:\nansible-playbook playbooks/%s.yml\n", pbNames[0])
	} else if includeRoles {
		b.WriteString("# Dry-run preview of site template configs:\nansible-playbook site.yml --check --diff\n\n")
		b.WriteString("# Apply site template configs:\nansible-playbook site.yml\n")
	} else {
		b.WriteString("ansible-playbook playbooks/<name>.yml --check --diff\n")
	}
	b.WriteString("```\n")
	if len(secretList) > 0 {
		b.WriteString("\n## Secrets\n\n")
		b.WriteString("This bundle references the following Ansible Vault variables (placeholders are in `group_vars/all.yml.example`):\n\n")
		for _, name := range secretList {
			fmt.Fprintf(&b, "- `%s`\n", SecretVar(name))
		}
		b.WriteString("\nCopy `group_vars/all.yml.example` to `group_vars/all.yml` and encrypt each value with `ansible-vault encrypt_string`.\n")
	}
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
