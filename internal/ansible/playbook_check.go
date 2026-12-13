package ansible

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Static guardrails for custom playbooks. Custom playbooks may manage remote
// hosts over SSH, never execute commands or read files/secrets on the
// dashboard host (the Ansible control plane).

var (
	playbookFallbackRules = []struct {
		re  *regexp.Regexp
		msg string
	}{
		{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])['"]?local_action['"]?\s*:`), "Custom playbooks cannot use local_action because it runs on the dashboard host instead of the managed hosts."},
		{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])['"]?ansible_(?:connection|ssh_\w+|scp_\w+|sftp_\w+|private_key_file)['"]?\s*[:=]`), "Custom playbooks cannot override Ansible connection or SSH transport variables."},
		{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])['"]?connection['"]?\s*:\s*['"]?(?:(?:[\w.]+\.)?local\b|\{\{|\{%)`), "Custom playbooks cannot use a local or dynamic connection (connection: local runs on the dashboard host)."},
		{regexp.MustCompile(`(?i)\b(?:lookup|query)\s*\(`), "Custom playbooks cannot use Ansible lookup or query plugins because they run on the dashboard host."},
		{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])['"]?with_(?:file|pipe|env|password|ini|csvfile|lines|first_found|fileglob|vars|varnames|filetree|template|config|unvault|url|dig|dnstxt|unix_chkpwd)['"]?\s*:`), "Custom playbooks cannot use Ansible lookup or query plugins because they run on the dashboard host."},
		{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])(?:when|failed_when|changed_when|until|that)\s*:[^\n]*\bq\s*\(`), "Custom playbooks cannot use Ansible lookup or query plugins because they run on the dashboard host."},
		{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])['"]?(?:ansible\.(?:builtin|legacy)\.)?add_host['"]?\s*:`), "Custom playbooks cannot add dynamic hosts with add_host."},
	}
	varsFilesFallbackRule = struct {
		re  *regexp.Regexp
		msg string
	}{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])['"]?vars_files['"]?\s*:`), "Custom playbooks cannot read files from the dashboard host with vars_files."}
	includeVarsFallbackRule = struct {
		re  *regexp.Regexp
		msg string
	}{regexp.MustCompile(`(?im)(?:^|[\s,{}\-])['"]?(?:ansible\.(?:builtin|legacy)\.)?include_vars['"]?\s*:`), "Custom playbooks cannot read files from the dashboard host with vars_files or include_vars."}
	unsafePathLineRe    = regexp.MustCompile(`(?im)(?:file|dir|src|include_vars)\s*:\s*['"]?(?:/|\.\.|~|[A-Za-z]:\\|\{\{|\{%)`)
	jinjaBlockRe        = regexp.MustCompile(`(?s)\{\{.*?\}\}|\{%.*?%\}`)
	anyLookupCallRe     = regexp.MustCompile(`(?i)\b(?:lookup|query|q)\s*\(`)
	localConnValRe      = regexp.MustCompile(`(?i)^\s*(?:(?:[\w.]+\.)?local\b|\{\{|\{%)`)
	transportAssignRe   = regexp.MustCompile(`(?i)\bansible_(?:connection|ssh_\w+|scp_\w+|sftp_\w+|private_key_file)\s*=`)
	withLookupPluginRe  = regexp.MustCompile(`^with_(?:file|pipe|env|password|ini|csvfile|lines|first_found|fileglob|vars|varnames|filetree|template|config|unvault|url|dig|dnstxt|unix_chkpwd)$`)
	delegateKeyRe       = regexp.MustCompile(`(?i)(?:^|[\s,{}\-])['"]?delegate_to['"]?\s*:`)
	hostsKeyRe          = regexp.MustCompile(`(?i)(?:^|[\s,{}\-])['"]?hosts['"]?\s*:`)
	localTargetRe       = regexp.MustCompile(`(?i)\{\{|\{%|\b(?:localhost|ip6-localhost|ip6-loopback|127\.\d+\.\d+\.\d+|0\.0\.0\.0)\b|(?:^|[^0-9a-f:])(?:::1?|0:0:0:0:0:0:0:1)(?:$|[^0-9a-f:])`)
)

// CheckPlaybookOptions configures repo-scoped file confinement during validation.
type CheckPlaybookOptions struct {
	AllowRelativeRepoFiles bool
	RepoRoot               string
}

// ValidateRepoRelativePath verifies that raw is a clean relative path strictly
// confined inside repoRoot (blocking leading '/', '..', Windows drives, Jinja
// expressions, '.git', and escaping symlinks).
func ValidateRepoRelativePath(raw, repoRoot string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return CheckError("Repo-scoped file path cannot be empty.")
	}
	if strings.ContainsAny(s, "\x00\r\n\\") || strings.Contains(s, "{{") || strings.Contains(s, "{%") {
		return CheckError(fmt.Sprintf("Repo-scoped file path %q contains disallowed characters or dynamic Jinja expressions.", raw))
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") || (len(s) >= 2 && s[1] == ':') {
		return CheckError(fmt.Sprintf("Repo-scoped file path %q must be relative to the synced repository (absolute paths are blocked).", raw))
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." || seg == ".git" {
			return CheckError(fmt.Sprintf("Repo-scoped file path %q cannot traverse outside the repository or read .git.", raw))
		}
	}
	cleaned := path.Clean(strings.TrimPrefix(s, "./"))
	if cleaned == "." || cleaned == "" || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return CheckError(fmt.Sprintf("Repo-scoped file path %q must point to a file inside the synced repository.", raw))
	}
	if strings.TrimSpace(repoRoot) == "" {
		return nil
	}

	rootReal, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		return CheckError(fmt.Sprintf("Could not inspect repository root for %q: %v", cleaned, err))
	}
	candidate := filepath.Join(rootReal, filepath.FromSlash(cleaned))
	if _, err := os.Lstat(candidate); err != nil {
		return CheckError(fmt.Sprintf("Referenced repository file %q does not exist inside the synced repository.", cleaned))
	}
	targetReal, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return CheckError(fmt.Sprintf("Referenced repository file %q could not be resolved inside the synced repository.", cleaned))
	}
	relReal, err := filepath.Rel(rootReal, targetReal)
	if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) || filepath.IsAbs(relReal) {
		return CheckError(fmt.Sprintf("Referenced repository file %q escapes the synced repository root.", cleaned))
	}
	return nil
}

// CheckPlaybookContent refuses custom playbook constructs that execute on or
// read files/environment variables from the dashboard host (control plane).
// It parses the YAML into an AST (yaml.Node); if syntax is broken, it falls
// back to static regex checks before letting ansible-playbook --syntax-check
// return the syntax error.
func CheckPlaybookContent(content string) error {
	return CheckPlaybookContentWithOptions(content, CheckPlaybookOptions{})
}

// CheckPlaybookContentWithOptions runs the AST security check, optionally allowing
// relative include_vars and ansible.builtin.template paths confined inside RepoRoot
// for Git-synced playbooks.
func CheckPlaybookContentWithOptions(content string, opts CheckPlaybookOptions) error {
	docs, err := parseYAMLDocs(content)
	if err != nil {
		return checkPlaybookRegexWithOptions(content, opts)
	}
	active := map[*yaml.Node]bool{}
	for i := range docs {
		if err := walkCheckNode(&docs[i], false, false, 0, active, opts); err != nil {
			return err
		}
	}
	return nil
}

// UsesShellOrRawModule reports whether any task in a YAML playbook uses the
// shell or raw Ansible module, ignoring comments and string literals.
func UsesShellOrRawModule(content string) bool {
	docs, err := parseYAMLDocs(content)
	if err != nil {
		return false
	}
	active := map[*yaml.Node]bool{}
	for i := range docs {
		if nodeUsesShellOrRaw(&docs[i], false, 0, active) {
			return true
		}
	}
	return false
}

func parseYAMLDocs(content string) ([]yaml.Node, error) {
	dec := yaml.NewDecoder(strings.NewReader(content))
	var docs []yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, err
		}
		docs = append(docs, doc)
	}
}

func resolveAlias(n *yaml.Node, active map[*yaml.Node]bool, depth int) (*yaml.Node, func(), bool) {
	if n == nil || depth > 64 {
		return nil, func() {}, false
	}
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil || active[n.Alias] {
			return nil, func() {}, false
		}
		active[n.Alias] = true
		return n.Alias, func() { delete(active, n.Alias) }, true
	}
	return n, func() {}, true
}

func checkIncludeVarsNode(val *yaml.Node, depth int, active map[*yaml.Node]bool, opts CheckPlaybookOptions) error {
	n, release, ok := resolveAlias(val, active, depth)
	if !ok {
		return CheckError("include_vars target could not be resolved.")
	}
	defer release()

	switch n.Kind {
	case yaml.ScalarNode:
		return ValidateRepoRelativePath(n.Value, opts.RepoRoot)
	case yaml.MappingNode:
		foundTarget := false
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode, kRel, kOK := resolveAlias(n.Content[i], active, depth+1)
			if !kOK {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(kNode.Value))
			kRel()
			if k == "file" || k == "dir" {
				foundTarget = true
				vals := collectScalars(n.Content[i+1], depth+1, active)
				if len(vals) != 1 {
					return CheckError("include_vars " + k + " must be a single static relative path inside the repository.")
				}
				if err := ValidateRepoRelativePath(vals[0], opts.RepoRoot); err != nil {
					return err
				}
			}
		}
		if !foundTarget {
			return CheckError("Git-synced include_vars must specify a relative 'file' or 'dir' path inside the repository.")
		}
		return nil
	default:
		return CheckError("Git-synced include_vars must specify a relative path inside the repository.")
	}
}

func checkTemplateNode(val *yaml.Node, depth int, active map[*yaml.Node]bool, opts CheckPlaybookOptions) error {
	n, release, ok := resolveAlias(val, active, depth)
	if !ok {
		return CheckError("ansible.builtin.template arguments could not be resolved.")
	}
	defer release()

	if n.Kind != yaml.MappingNode {
		return CheckError("ansible.builtin.template must be a mapping with a relative 'src' path.")
	}
	foundSrc := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		kNode, kRel, kOK := resolveAlias(n.Content[i], active, depth+1)
		if !kOK {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kNode.Value))
		kRel()
		if k == "src" {
			foundSrc = true
			vals := collectScalars(n.Content[i+1], depth+1, active)
			if len(vals) != 1 {
				return CheckError("ansible.builtin.template 'src' must be a single static relative path inside the repository.")
			}
			if err := ValidateRepoRelativePath(vals[0], opts.RepoRoot); err != nil {
				return err
			}
		}
	}
	if !foundSrc {
		return CheckError("Git-synced ansible.builtin.template must specify a relative 'src' path inside the repository.")
	}
	return nil
}

func walkCheckNode(node *yaml.Node, inExprKey, inTask bool, depth int, active map[*yaml.Node]bool, opts CheckPlaybookOptions) error {
	n, release, ok := resolveAlias(node, active, depth)
	if !ok {
		return nil
	}
	defer release()

	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range n.Content {
			if err := walkCheckNode(child, inExprKey, inTask, depth+1, active, opts); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if hasForbiddenLookup(n.Value, inExprKey) {
			return CheckError("Custom playbooks cannot use Ansible lookup or query plugins because they run on the dashboard host.")
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode, kRel, kOK := resolveAlias(n.Content[i], active, depth+1)
			if !kOK {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(kNode.Value))
			kRel()
			val := n.Content[i+1]

			switch {
			case key == "local_action":
				return CheckError("Custom playbooks cannot use local_action because it runs on the dashboard host instead of the managed hosts.")
			case isTransportKey(key):
				return CheckError("Custom playbooks cannot override Ansible connection or SSH transport variables.")
			case key == "vars_files":
				return CheckError("Custom playbooks cannot read files from the dashboard host with vars_files.")
			case key == "include_vars" || key == "ansible.builtin.include_vars" || key == "ansible.legacy.include_vars":
				if !opts.AllowRelativeRepoFiles {
					return CheckError("Custom playbooks cannot read files from the dashboard host with vars_files or include_vars.")
				}
				if err := checkIncludeVarsNode(val, depth+1, active, opts); err != nil {
					return err
				}
			case inTask && (key == "template" || key == "ansible.builtin.template" || key == "ansible.legacy.template"):
				if !opts.AllowRelativeRepoFiles {
					return CheckError("Custom playbooks cannot read local template files with ansible.builtin.template unless synced from a Git repository.")
				}
				if err := checkTemplateNode(val, depth+1, active, opts); err != nil {
					return err
				}
			case key == "add_host" || key == "ansible.builtin.add_host" || key == "ansible.legacy.add_host":
				return CheckError("Custom playbooks cannot add dynamic hosts with add_host.")
			case withLookupPluginRe.MatchString(key):
				return CheckError("Custom playbooks cannot use Ansible lookup or query plugins because they run on the dashboard host.")
			case key == "connection":
				for _, s := range collectScalars(val, depth+1, active) {
					if localConnValRe.MatchString(s) {
						return CheckError("Custom playbooks cannot use a local or dynamic connection (connection: local runs on the dashboard host).")
					}
				}
			case key == "delegate_to":
				for _, s := range collectScalars(val, depth+1, active) {
					if localTargetRe.MatchString(s) {
						return CheckError("Custom playbooks cannot delegate tasks to localhost or the dashboard host.")
					}
				}
			case key == "hosts":
				for _, s := range collectScalars(val, depth+1, active) {
					if localTargetRe.MatchString(s) {
						return CheckError("Custom playbooks cannot target localhost in hosts.")
					}
				}
			case key == "set_fact" || key == "ansible.builtin.set_fact" || key == "ansible.legacy.set_fact":
				for _, s := range collectScalars(val, depth+1, active) {
					if transportAssignRe.MatchString(s) {
						return CheckError("Custom playbooks cannot override Ansible connection or SSH transport variables.")
					}
				}
			}

			nextExpr := inExprKey || key == "when" || key == "failed_when" || key == "changed_when" || key == "until" || key == "that" || key == "loop"
			nextTask := false
			switch key {
			case "tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always":
				nextTask = true
			}
			if err := walkCheckNode(val, nextExpr, nextTask, depth+1, active, opts); err != nil {
				return err
			}
		}
	}
	return nil
}

func isTransportKey(key string) bool {
	return key == "ansible_connection" ||
		key == "ansible_private_key_file" ||
		strings.HasPrefix(key, "ansible_ssh_") ||
		strings.HasPrefix(key, "ansible_scp_") ||
		strings.HasPrefix(key, "ansible_sftp_")
}

func hasForbiddenLookup(val string, inExprKey bool) bool {
	if inExprKey && anyLookupCallRe.MatchString(val) {
		return true
	}
	for _, block := range jinjaBlockRe.FindAllString(val, -1) {
		if anyLookupCallRe.MatchString(block) {
			return true
		}
	}
	return false
}

func collectScalars(node *yaml.Node, depth int, active map[*yaml.Node]bool) []string {
	n, release, ok := resolveAlias(node, active, depth)
	if !ok {
		return nil
	}
	defer release()

	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		var out []string
		for _, child := range n.Content {
			out = append(out, collectScalars(child, depth+1, active)...)
		}
		return out
	}
	return nil
}

func nodeUsesShellOrRaw(node *yaml.Node, inTask bool, depth int, active map[*yaml.Node]bool) bool {
	n, release, ok := resolveAlias(node, active, depth)
	if !ok {
		return false
	}
	defer release()

	switch n.Kind {
	case yaml.DocumentNode:
		for _, child := range n.Content {
			if nodeUsesShellOrRaw(child, false, depth+1, active) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, child := range n.Content {
			if nodeUsesShellOrRaw(child, inTask, depth+1, active) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode, kRel, kOK := resolveAlias(n.Content[i], active, depth+1)
			if !kOK {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(kNode.Value))
			kRel()
			val := n.Content[i+1]

			if inTask && (key == "shell" || key == "ansible.builtin.shell" || key == "ansible.legacy.shell" ||
				key == "raw" || key == "ansible.builtin.raw" || key == "ansible.legacy.raw") {
				return true
			}
			nextTask := false
			switch key {
			case "tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always":
				nextTask = true
			}
			if nodeUsesShellOrRaw(val, nextTask, depth+1, active) {
				return true
			}
		}
	}
	return false
}

// checkPlaybookRegex runs line-based fallback checks when YAML has syntax errors,
// preventing control-plane escapes while letting ansible-playbook --syntax-check
// report invalid YAML syntax errors clearly.
func checkPlaybookRegex(content string) error {
	return checkPlaybookRegexWithOptions(content, CheckPlaybookOptions{})
}

func checkPlaybookRegexWithOptions(content string, opts CheckPlaybookOptions) error {
	clean := stripYAMLCommentsFallback(content)
	for _, rule := range playbookFallbackRules {
		if rule.re.MatchString(clean) {
			return CheckError(rule.msg)
		}
	}
	if varsFilesFallbackRule.re.MatchString(clean) {
		return CheckError(varsFilesFallbackRule.msg)
	}
	if !opts.AllowRelativeRepoFiles && includeVarsFallbackRule.re.MatchString(clean) {
		return CheckError(includeVarsFallbackRule.msg)
	}
	if opts.AllowRelativeRepoFiles && unsafePathLineRe.MatchString(clean) {
		return CheckError("Repo-scoped include_vars and template paths must stay inside the synced repository.")
	}
	for _, block := range jinjaBlockRe.FindAllString(clean, -1) {
		if anyLookupCallRe.MatchString(block) {
			return CheckError("Custom playbooks cannot use Ansible lookup or query plugins because they run on the dashboard host.")
		}
	}
	if fallbackKeyHasLocalTarget(clean, delegateKeyRe) {
		return CheckError("Custom playbooks cannot delegate tasks to localhost or the dashboard host.")
	}
	if fallbackKeyHasLocalTarget(clean, hostsKeyRe) {
		return CheckError("Custom playbooks cannot target localhost in hosts.")
	}
	return nil
}

func stripYAMLCommentsFallback(content string) string {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		var quote byte
		for j := 0; j < len(line); j++ {
			c := line[j]
			if quote != 0 {
				if c == '\\' && quote == '"' {
					j++
				} else if c == quote {
					quote = 0
				}
			} else if c == '\'' || c == '"' {
				quote = c
			} else if c == '#' && (j == 0 || line[j-1] == ' ' || line[j-1] == '\t') {
				line = line[:j]
				break
			}
		}
		lines[i] = strings.TrimRight(line, "\r")
	}
	return strings.Join(lines, "\n")
}

func fallbackKeyHasLocalTarget(clean string, keyRe *regexp.Regexp) bool {
	lines := strings.Split(clean, "\n")
	for i, line := range lines {
		loc := keyRe.FindStringIndex(line)
		if loc == nil {
			continue
		}
		if val := strings.TrimSpace(line[loc[1]:]); val != "" {
			if strings.Contains(line[:loc[0]], "{") {
				if cut := strings.IndexByte(val, '}'); cut >= 0 {
					val = val[:cut]
				}
			}
			if localTargetRe.MatchString(val) {
				return true
			}
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			trimmed := strings.TrimSpace(lines[j])
			if trimmed == "" {
				continue
			}
			if localTargetRe.MatchString(trimmed) {
				return true
			}
			if !strings.HasPrefix(trimmed, "-") {
				break
			}
		}
	}
	return false
}
