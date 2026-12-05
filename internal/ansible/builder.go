package ansible

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Guided Ansible Task Builder (OD-43).
// Instead of writing raw YAML from scratch, admins compose an ordered list of
// curated, idempotent task blocks. The server validates every field, converts
// secret:<name> references into {{ secret_<name> }} with automatic no_log: true,
// renders deterministic YAML, and runs CheckPlaybookContent as a final guardrail.

const (
	BuilderVersion = 1
	maxBuilderTask = 50
	maxTextBytes   = 32 << 10
)

// TaskField describes one parameter of a task block for the dynamic UI form.
type TaskField struct {
	Key            string   `json:"key"`
	Label          string   `json:"label"`
	Help           string   `json:"help,omitempty"`
	Type           string   `json:"type"` // string, textarea, bool, choice, list
	Default        any      `json:"default"`
	Choices        []string `json:"choices,omitempty"`
	Required       bool     `json:"required,omitempty"`
	Placeholder    string   `json:"placeholder,omitempty"`
	SupportsSecret bool     `json:"supports_secret,omitempty"`
}

// TaskTypeDef describes one curated task block in the Task Builder catalog.
type TaskTypeDef struct {
	Type        string      `json:"type"`
	Title       string      `json:"title"`
	Module      string      `json:"module"`
	Description string      `json:"description"`
	Fields      []TaskField `json:"fields"`
}

// BuilderSpec is the structured JSON stored in playbooks.builder_json.
type BuilderSpec struct {
	Version     int           `json:"version"`
	Description string        `json:"description,omitempty"`
	Hosts       string        `json:"hosts,omitempty"`
	Become      bool          `json:"become"`
	Tasks       []BuilderTask `json:"tasks"`
}

// BuilderTask is one ordered step inside a BuilderSpec.
type BuilderTask struct {
	Type   string         `json:"type"`
	Name   string         `json:"name,omitempty"`
	Params map[string]any `json:"params"`
}

// BuilderWarning is a non-blocking guardrail warning surfaced in the UI preview.
type BuilderWarning struct {
	Code    string `json:"code"`
	Task    int    `json:"task,omitempty"` // 1-based task index
	Message string `json:"message"`
}

// BuilderResult holds the rendered YAML, referenced secret names, guardrail
// warnings, and the normalized BuilderSpec ready to be saved.
type BuilderResult struct {
	YAML       string           `json:"yaml"`
	SecretRefs []string         `json:"secret_refs"`
	Warnings   []BuilderWarning `json:"warnings"`
	Spec       BuilderSpec      `json:"spec"`
}

// TaskCatalog is the curated list of safe task blocks exposed via GET /api/playbooks/catalog.
var TaskCatalog = []TaskTypeDef{
	{
		Type:        "apt_packages",
		Title:       "Install or remove apt packages",
		Module:      "ansible.builtin.apt",
		Description: "Manage Debian/Ubuntu packages idempotently with optional apt cache refresh.",
		Fields: []TaskField{
			{Key: "packages", Label: "Packages", Type: "list", Default: []string{}, Required: true, Placeholder: "nginx\ncurl", Help: "One package name per line."},
			{Key: "state", Label: "State", Type: "choice", Default: "present", Choices: []string{"present", "latest", "absent"}},
			{Key: "update_cache", Label: "Refresh apt package cache (valid 1 hour)", Type: "bool", Default: true},
		},
	},
	{
		Type:        "copy_file",
		Title:       "Write file or config",
		Module:      "ansible.builtin.copy",
		Description: "Write a managed file with explicit owner/mode and optional service restart handler.",
		Fields: []TaskField{
			{Key: "dest", Label: "Destination path", Type: "string", Default: "", Required: true, Placeholder: "/etc/myapp/config.conf", Help: "Absolute path on the remote host."},
			{Key: "content", Label: "File content", Type: "textarea", Default: "", Required: true, SupportsSecret: true, Placeholder: "key=value", Help: "Supports {{ secret_<name> }} or secret:<name>. Using a secret automatically adds no_log: true."},
			{Key: "owner", Label: "Owner", Type: "string", Default: "root", Placeholder: "root"},
			{Key: "group", Label: "Group", Type: "string", Default: "root", Placeholder: "root"},
			{Key: "mode", Label: "Permissions (octal)", Type: "string", Default: "0644", Placeholder: "0644"},
			{Key: "notify_service", Label: "Restart service on change (optional)", Type: "string", Default: "", Placeholder: "nginx", Help: "Systemd unit name. Adds an idempotent handler automatically."},
		},
	},
	{
		Type:        "systemd_service",
		Title:       "Manage systemd service",
		Module:      "ansible.builtin.systemd",
		Description: "Start, stop, reload or restart a systemd unit and control boot enablement.",
		Fields: []TaskField{
			{Key: "name", Label: "Service name", Type: "string", Default: "", Required: true, Placeholder: "nginx"},
			{Key: "state", Label: "State", Type: "choice", Default: "started", Choices: []string{"started", "restarted", "reloaded", "stopped"}},
			{Key: "enabled", Label: "Start on boot (enabled)", Type: "bool", Default: true},
			{Key: "daemon_reload", Label: "Reload systemd daemon first", Type: "bool", Default: false},
		},
	},
	{
		Type:        "ufw_rule",
		Title:       "Configure firewall rule (UFW)",
		Module:      "community.general.ufw",
		Description: "Allow, limit or deny traffic on a port with optional source CIDR restriction.",
		Fields: []TaskField{
			{Key: "port", Label: "Port or range", Type: "string", Default: "", Required: true, Placeholder: "443 or 8000:8100"},
			{Key: "proto", Label: "Protocol", Type: "choice", Default: "tcp", Choices: []string{"tcp", "udp", "any"}},
			{Key: "rule", Label: "Action", Type: "choice", Default: "allow", Choices: []string{"allow", "limit", "deny"}},
			{Key: "from_ip", Label: "Source IP / CIDR", Type: "string", Default: "any", Placeholder: "any or 10.0.0.0/24", Help: "Restrict sensitive ports (22, 5432, 3306, 6379) to a specific CIDR."},
		},
	},
	{
		Type:        "docker_compose",
		Title:       "Deploy Docker Compose stack",
		Module:      "ansible.builtin.copy + command",
		Description: "Create project directory, write compose.yml and optional .env (mode 0600), and run docker compose.",
		Fields: []TaskField{
			{Key: "project_dir", Label: "Project directory", Type: "string", Default: "/opt/app", Required: true, Placeholder: "/opt/myapp"},
			{Key: "compose_yaml", Label: "compose.yml", Type: "textarea", Default: "", Required: true, SupportsSecret: true, Placeholder: "services:\n  app:\n    image: nginx:alpine\n    restart: unless-stopped", Help: "Supports {{ secret_<name> }} or secret:<name>."},
			{Key: "env_vars", Label: ".env entries (optional)", Type: "textarea", Default: "", SupportsSecret: true, Placeholder: "APP_ENV=production\nDB_PASS=secret:db_password", Help: "One KEY=VALUE per line. Saved with mode 0600; secret references add no_log: true."},
			{Key: "pull", Label: "Pull latest images before up", Type: "bool", Default: true},
			{Key: "state", Label: "Stack action", Type: "choice", Default: "up", Choices: []string{"up", "restart", "down"}},
		},
	},
	{
		Type:        "cron_job",
		Title:       "Schedule cron job",
		Module:      "ansible.builtin.cron",
		Description: "Create or remove a named cron entry for a system user.",
		Fields: []TaskField{
			{Key: "job_name", Label: "Cron entry name", Type: "string", Default: "", Required: true, Placeholder: "nightly-cleanup"},
			{Key: "user", Label: "Run as user", Type: "string", Default: "root", Placeholder: "root"},
			{Key: "minute", Label: "Minute", Type: "string", Default: "0", Placeholder: "0"},
			{Key: "hour", Label: "Hour", Type: "string", Default: "2", Placeholder: "2"},
			{Key: "day", Label: "Day of month", Type: "string", Default: "*", Placeholder: "*"},
			{Key: "month", Label: "Month", Type: "string", Default: "*", Placeholder: "*"},
			{Key: "weekday", Label: "Day of week", Type: "string", Default: "*", Placeholder: "*"},
			{Key: "job", Label: "Command", Type: "string", Default: "", Required: true, Placeholder: "/usr/local/bin/cleanup.sh"},
			{Key: "state", Label: "State", Type: "choice", Default: "present", Choices: []string{"present", "absent"}},
		},
	},
	{
		Type:        "controlled_shell",
		Title:       "Run guarded shell command",
		Module:      "ansible.builtin.shell",
		Description: "Escape hatch for commands not covered by modules. Requires creates or changed_when for idempotency.",
		Fields: []TaskField{
			{Key: "cmd", Label: "Command", Type: "textarea", Default: "", Required: true, Placeholder: "sysctl --system"},
			{Key: "chdir", Label: "Working directory (optional)", Type: "string", Default: "", Placeholder: "/opt/app"},
			{Key: "creates", Label: "Creates path (idempotency guard)", Type: "string", Default: "", Placeholder: "/var/lib/app/.initialized", Help: "Skip command if this file or directory already exists."},
			{Key: "changed_when", Label: "changed_when expression", Type: "string", Default: "", Placeholder: "false", Help: "Required if Creates path is empty (for example: false)."},
		},
	},
}

var (
	builderHostsRe   = regexp.MustCompile(`^[A-Za-z0-9_.*:,-]{1,64}$`)
	absPathRe        = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]{1,200}$`)
	fileModeRe       = regexp.MustCompile(`^0?[0-7]{3,4}$`)
	unitNameRe       = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,64}$`)
	cronFieldRe      = regexp.MustCompile(`^(\*|[0-9*/,-]{1,24})$`)
	cronNameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,79}$`)
	envKeyRe         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	inlineSecretRe   = regexp.MustCompile(`\bsecret:([a-z][a-z0-9_]{0,31})\b`)
	jinjaSecretVarRe = regexp.MustCompile(`\{\{\s*secret_([a-z][a-z0-9_]{0,31})\s*\}\}`)
	badSecretRefRe   = regexp.MustCompile(`\bsecret:([^\s"'` + "`" + `]+)`)
)

var sensitivePorts = map[int]string{
	22:    "SSH",
	3306:  "MySQL/MariaDB",
	5432:  "PostgreSQL",
	6379:  "Redis",
	9200:  "Elasticsearch",
	27017: "MongoDB",
}

// RenderBuilder validates a BuilderSpec, substitutes secret:<name> references,
// collects guardrail warnings, and renders deterministic Ansible YAML.
func RenderBuilder(spec BuilderSpec) (BuilderResult, error) {
	clean := BuilderSpec{
		Version:     BuilderVersion,
		Description: strings.TrimSpace(spec.Description),
		Hosts:       strings.TrimSpace(spec.Hosts),
		Become:      spec.Become,
	}
	if clean.Description == "" {
		clean.Description = "Managed playbook"
	}
	if len(clean.Description) > 120 || strings.ContainsAny(clean.Description, "\r\n\x00") {
		return BuilderResult{}, CheckError("Playbook description must be a single line of at most 120 characters.")
	}
	if clean.Hosts == "" {
		clean.Hosts = "all"
	}
	if !builderHostsRe.MatchString(clean.Hosts) || localTargetRe.MatchString(clean.Hosts) {
		return BuilderResult{}, CheckError("Target hosts must be \"all\" or a valid group/host pattern (never localhost).")
	}
	if len(spec.Tasks) == 0 {
		return BuilderResult{}, CheckError("Add at least one task before previewing or saving.")
	}
	if len(spec.Tasks) > maxBuilderTask {
		return BuilderResult{}, CheckError(fmt.Sprintf("A builder playbook can have at most %d tasks.", maxBuilderTask))
	}

	taskNodes := yamlSeq()
	secretSet := map[string]bool{}
	handlerOrder := []string{}
	handlerSeen := map[string]bool{}
	addHandler := func(unit string) {
		if !handlerSeen[unit] {
			handlerSeen[unit] = true
			handlerOrder = append(handlerOrder, unit)
		}
	}

	warnings := []BuilderWarning{}
	clean.Tasks = make([]BuilderTask, 0, len(spec.Tasks))

	for i, task := range spec.Tasks {
		idx := i + 1
		taskName := strings.TrimSpace(task.Name)
		if len(taskName) > 120 || strings.ContainsAny(taskName, "\r\n\x00") {
			return BuilderResult{}, CheckError(fmt.Sprintf("Task %d: name must be a single line of at most 120 characters.", idx))
		}
		params := task.Params
		if params == nil {
			params = map[string]any{}
		}

		switch task.Type {
		case "apt_packages":
			pkgs, err := cleanListParam(params["packages"], pkgRe, 50, fmt.Sprintf("Task %d (Packages)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if len(pkgs) == 0 {
				return BuilderResult{}, CheckError(fmt.Sprintf("Task %d: list at least one apt package.", idx))
			}
			state, err := cleanChoiceParam(params["state"], "present", []string{"present", "latest", "absent"}, fmt.Sprintf("Task %d (State)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			updateCache, err := cleanBoolParam(params["update_cache"], true, fmt.Sprintf("Task %d (Update cache)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if taskName == "" {
				taskName = fmt.Sprintf("Manage apt packages (%s)", state)
			}
			pkgSeq := yamlSeq()
			for _, pkg := range pkgs {
				pkgSeq.Content = append(pkgSeq.Content, yamlQuoted(pkg))
			}
			aptArgs := yamlMap(yamlKey("name"), pkgSeq, yamlKey("state"), yamlPlain(state))
			if updateCache && state != "absent" {
				aptArgs.Content = append(aptArgs.Content,
					yamlKey("update_cache"), yamlBool(true),
					yamlKey("cache_valid_time"), yamlInt(3600),
				)
			}
			taskNodes.Content = append(taskNodes.Content, yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.apt"), aptArgs,
			))
			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type: task.Type, Name: taskName,
				Params: map[string]any{"packages": pkgs, "state": state, "update_cache": updateCache},
			})

		case "copy_file":
			dest, err := cleanPathParam(params["dest"], true, fmt.Sprintf("Task %d (Destination path)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			rawContent, err := cleanTextParam(params["content"], true, maxTextBytes, fmt.Sprintf("Task %d (File content)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			owner, err := cleanRegexParam(params["owner"], "root", loginRe, fmt.Sprintf("Task %d (Owner)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			group, err := cleanRegexParam(params["group"], "root", loginRe, fmt.Sprintf("Task %d (Group)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			mode, err := cleanRegexParam(params["mode"], "0644", fileModeRe, fmt.Sprintf("Task %d (Permissions)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			notifyUnit, err := cleanOptionalRegexParam(params["notify_service"], unitNameRe, fmt.Sprintf("Task %d (Restart service)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			renderedContent, refs, err := substituteSecrets(rawContent, fmt.Sprintf("Task %d", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			for _, ref := range refs {
				secretSet[ref] = true
			}
			if taskName == "" {
				taskName = "Write " + dest
			}
			copyTask := yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.copy"), yamlMap(
					yamlKey("dest"), yamlQuoted(dest),
					yamlKey("owner"), yamlQuoted(owner),
					yamlKey("group"), yamlQuoted(group),
					yamlKey("mode"), yamlQuoted(mode),
					yamlKey("content"), yamlText(renderedContent),
				),
			)
			if len(refs) > 0 {
				copyTask.Content = append(copyTask.Content, yamlKey("no_log"), yamlBool(true))
			}
			if notifyUnit != "" {
				addHandler(notifyUnit)
				copyTask.Content = append(copyTask.Content, yamlKey("notify"), yamlQuoted("Restart "+notifyUnit))
			}
			taskNodes.Content = append(taskNodes.Content, copyTask)
			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type: task.Type, Name: taskName,
				Params: map[string]any{
					"dest": dest, "content": rawContent, "owner": owner,
					"group": group, "mode": mode, "notify_service": notifyUnit,
				},
			})

		case "systemd_service":
			unit, err := cleanRegexParam(params["name"], "", unitNameRe, fmt.Sprintf("Task %d (Service name)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			state, err := cleanChoiceParam(params["state"], "started", []string{"started", "restarted", "reloaded", "stopped"}, fmt.Sprintf("Task %d (State)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			enabled, err := cleanBoolParam(params["enabled"], true, fmt.Sprintf("Task %d (Enabled)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			daemonReload, err := cleanBoolParam(params["daemon_reload"], false, fmt.Sprintf("Task %d (Daemon reload)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if taskName == "" {
				taskName = fmt.Sprintf("Ensure %s is %s", unit, state)
			}
			sysArgs := yamlMap(
				yamlKey("name"), yamlQuoted(unit),
				yamlKey("state"), yamlPlain(state),
				yamlKey("enabled"), yamlBool(enabled),
			)
			if daemonReload {
				sysArgs.Content = append(sysArgs.Content, yamlKey("daemon_reload"), yamlBool(true))
			}
			taskNodes.Content = append(taskNodes.Content, yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.systemd"), sysArgs,
			))
			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type: task.Type, Name: taskName,
				Params: map[string]any{"name": unit, "state": state, "enabled": enabled, "daemon_reload": daemonReload},
			})

		case "ufw_rule":
			port, startPort, endPort, err := cleanUFWPort(params["port"], idx)
			if err != nil {
				return BuilderResult{}, err
			}
			proto, err := cleanChoiceParam(params["proto"], "tcp", []string{"tcp", "udp", "any"}, fmt.Sprintf("Task %d (Protocol)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			rule, err := cleanChoiceParam(params["rule"], "allow", []string{"allow", "limit", "deny"}, fmt.Sprintf("Task %d (Action)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			fromIP, isPublic, err := cleanUFWFromIP(params["from_ip"], idx)
			if err != nil {
				return BuilderResult{}, err
			}
			if rule == "allow" && isPublic {
				if svc, ok := sensitivePortInRange(startPort, endPort); ok {
					warnings = append(warnings, BuilderWarning{
						Code:    "public_sensitive_port",
						Task:    idx,
						Message: fmt.Sprintf("Task %d opens sensitive port %s (%s) to %s. Restrict Source IP / CIDR if possible.", idx, port, svc, fromIP),
					})
				}
			}
			if taskName == "" {
				taskName = fmt.Sprintf("UFW %s port %s/%s from %s", rule, port, proto, fromIP)
			}
			ufwArgs := yamlMap(yamlKey("rule"), yamlPlain(rule), yamlKey("port"), yamlQuoted(port))
			if proto != "any" {
				ufwArgs.Content = append(ufwArgs.Content, yamlKey("proto"), yamlPlain(proto))
			}
			if fromIP != "any" {
				ufwArgs.Content = append(ufwArgs.Content, yamlKey("from_ip"), yamlQuoted(fromIP))
			}
			taskNodes.Content = append(taskNodes.Content, yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("community.general.ufw"), ufwArgs,
			))
			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type: task.Type, Name: taskName,
				Params: map[string]any{"port": port, "proto": proto, "rule": rule, "from_ip": fromIP},
			})

		case "docker_compose":
			projectDir, err := cleanPathParam(params["project_dir"], true, fmt.Sprintf("Task %d (Project directory)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			rawCompose, err := cleanTextParam(params["compose_yaml"], true, maxTextBytes, fmt.Sprintf("Task %d (compose.yml)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			rawEnv, err := cleanTextParam(params["env_vars"], false, maxTextBytes, fmt.Sprintf("Task %d (.env entries)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if rawEnv != "" {
				if err := validateEnvLines(rawEnv, idx); err != nil {
					return BuilderResult{}, err
				}
			}
			pull, err := cleanBoolParam(params["pull"], true, fmt.Sprintf("Task %d (Pull)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			state, err := cleanChoiceParam(params["state"], "up", []string{"up", "restart", "down"}, fmt.Sprintf("Task %d (Stack action)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			renderedCompose, composeRefs, err := substituteSecrets(rawCompose, fmt.Sprintf("Task %d compose.yml", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			renderedEnv, envRefs, err := substituteSecrets(rawEnv, fmt.Sprintf("Task %d .env", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			for _, ref := range append(composeRefs, envRefs...) {
				secretSet[ref] = true
			}
			if taskName == "" {
				taskName = "Deploy Docker Compose in " + projectDir
			}

			taskNodes.Content = append(taskNodes.Content, yamlMap(
				yamlKey("name"), yamlQuoted(taskName+" (directory)"),
				yamlKey("ansible.builtin.file"), yamlMap(
					yamlKey("path"), yamlQuoted(projectDir),
					yamlKey("state"), yamlPlain("directory"),
					yamlKey("mode"), yamlQuoted("0755"),
				),
			))

			composeTask := yamlMap(
				yamlKey("name"), yamlQuoted(taskName+" (compose.yml)"),
				yamlKey("ansible.builtin.copy"), yamlMap(
					yamlKey("dest"), yamlQuoted(strings.TrimRight(projectDir, "/")+"/compose.yml"),
					yamlKey("mode"), yamlQuoted("0644"),
					yamlKey("content"), yamlText(renderedCompose),
				),
			)
			if len(composeRefs) > 0 {
				composeTask.Content = append(composeTask.Content, yamlKey("no_log"), yamlBool(true))
			}
			taskNodes.Content = append(taskNodes.Content, composeTask)

			if strings.TrimSpace(rawEnv) != "" {
				envTask := yamlMap(
					yamlKey("name"), yamlQuoted(taskName+" (.env)"),
					yamlKey("ansible.builtin.copy"), yamlMap(
						yamlKey("dest"), yamlQuoted(strings.TrimRight(projectDir, "/")+"/.env"),
						yamlKey("mode"), yamlQuoted("0600"),
						yamlKey("content"), yamlText(renderedEnv),
					),
				)
				if len(envRefs) > 0 {
					envTask.Content = append(envTask.Content, yamlKey("no_log"), yamlBool(true))
				}
				taskNodes.Content = append(taskNodes.Content, envTask)
			}

			if pull && state != "down" {
				taskNodes.Content = append(taskNodes.Content, yamlMap(
					yamlKey("name"), yamlQuoted(taskName+" (pull images)"),
					yamlKey("ansible.builtin.command"), yamlMap(
						yamlKey("cmd"), yamlQuoted("docker compose pull --quiet"),
						yamlKey("chdir"), yamlQuoted(projectDir),
					),
					yamlKey("changed_when"), yamlBool(false),
				))
			}

			composeCmd := "docker compose up -d --remove-orphans"
			switch state {
			case "restart":
				composeCmd = "docker compose up -d --force-recreate --remove-orphans"
			case "down":
				composeCmd = "docker compose down"
			}
			regName := fmt.Sprintf("compose_result_%d", idx)
			taskNodes.Content = append(taskNodes.Content, yamlMap(
				yamlKey("name"), yamlQuoted(taskName+" ("+state+")"),
				yamlKey("ansible.builtin.command"), yamlMap(
					yamlKey("cmd"), yamlQuoted(composeCmd),
					yamlKey("chdir"), yamlQuoted(projectDir),
				),
				yamlKey("register"), yamlPlain(regName),
				yamlKey("changed_when"), yamlQuoted(fmt.Sprintf("'Started' in %s.stderr or 'Recreated' in %s.stderr or 'Removed' in %s.stderr", regName, regName, regName)),
			))

			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type: task.Type, Name: taskName,
				Params: map[string]any{
					"project_dir": projectDir, "compose_yaml": rawCompose,
					"env_vars": rawEnv, "pull": pull, "state": state,
				},
			})

		case "cron_job":
			jobName, err := cleanRegexParam(params["job_name"], "", cronNameRe, fmt.Sprintf("Task %d (Cron entry name)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			user, err := cleanRegexParam(params["user"], "root", loginRe, fmt.Sprintf("Task %d (User)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			minute, err := cleanRegexParam(params["minute"], "0", cronFieldRe, fmt.Sprintf("Task %d (Minute)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			hour, err := cleanRegexParam(params["hour"], "2", cronFieldRe, fmt.Sprintf("Task %d (Hour)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			day, err := cleanRegexParam(params["day"], "*", cronFieldRe, fmt.Sprintf("Task %d (Day)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			month, err := cleanRegexParam(params["month"], "*", cronFieldRe, fmt.Sprintf("Task %d (Month)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			weekday, err := cleanRegexParam(params["weekday"], "*", cronFieldRe, fmt.Sprintf("Task %d (Weekday)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			state, err := cleanChoiceParam(params["state"], "present", []string{"present", "absent"}, fmt.Sprintf("Task %d (State)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			jobCmd, err := cleanSingleLineParam(params["job"], state == "present", 500, fmt.Sprintf("Task %d (Command)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if taskName == "" {
				taskName = fmt.Sprintf("Cron %s (%s)", jobName, state)
			}
			cronArgs := yamlMap(
				yamlKey("name"), yamlQuoted(jobName),
				yamlKey("user"), yamlQuoted(user),
				yamlKey("state"), yamlPlain(state),
			)
			if state == "present" {
				cronArgs.Content = append(cronArgs.Content,
					yamlKey("minute"), yamlQuoted(minute),
					yamlKey("hour"), yamlQuoted(hour),
					yamlKey("day"), yamlQuoted(day),
					yamlKey("month"), yamlQuoted(month),
					yamlKey("weekday"), yamlQuoted(weekday),
					yamlKey("job"), yamlQuoted(jobCmd),
				)
			}
			taskNodes.Content = append(taskNodes.Content, yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.cron"), cronArgs,
			))
			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type: task.Type, Name: taskName,
				Params: map[string]any{
					"job_name": jobName, "user": user, "minute": minute, "hour": hour,
					"day": day, "month": month, "weekday": weekday, "job": jobCmd, "state": state,
				},
			})

		case "controlled_shell":
			cmdText, err := cleanTextParam(params["cmd"], true, 2000, fmt.Sprintf("Task %d (Command)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			chdir, err := cleanPathParam(params["chdir"], false, fmt.Sprintf("Task %d (Working directory)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			creates, err := cleanPathParam(params["creates"], false, fmt.Sprintf("Task %d (Creates path)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			changedWhen, err := cleanSingleLineParam(params["changed_when"], false, 200, fmt.Sprintf("Task %d (changed_when)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if creates == "" && changedWhen == "" {
				return BuilderResult{}, CheckError(fmt.Sprintf("Task %d (Guarded shell): set either \"Creates path\" or \"changed_when\" so the task stays idempotent.", idx))
			}
			renderedCmd, refs, err := substituteSecrets(cmdText, fmt.Sprintf("Task %d", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			for _, ref := range refs {
				secretSet[ref] = true
			}
			warnings = append(warnings, BuilderWarning{
				Code:    "controlled_shell",
				Task:    idx,
				Message: fmt.Sprintf("Task %d runs a raw shell command. Verify behavior with Preview (--check --diff) before applying.", idx),
			})
			if taskName == "" {
				taskName = "Run guarded shell command"
			}
			shellArgs := yamlMap(yamlKey("cmd"), yamlText(renderedCmd))
			if chdir != "" {
				shellArgs.Content = append(shellArgs.Content, yamlKey("chdir"), yamlQuoted(chdir))
			}
			if creates != "" {
				shellArgs.Content = append(shellArgs.Content, yamlKey("creates"), yamlQuoted(creates))
			}
			shellTask := yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.shell"), shellArgs,
			)
			if changedWhen != "" {
				shellTask.Content = append(shellTask.Content, yamlKey("changed_when"), yamlPlain(changedWhen))
			}
			if len(refs) > 0 {
				shellTask.Content = append(shellTask.Content, yamlKey("no_log"), yamlBool(true))
			}
			taskNodes.Content = append(taskNodes.Content, shellTask)
			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type: task.Type, Name: taskName,
				Params: map[string]any{
					"cmd": cmdText, "chdir": chdir, "creates": creates, "changed_when": changedWhen,
				},
			})

		default:
			return BuilderResult{}, CheckError(fmt.Sprintf("Task %d: unknown task type %q.", idx, task.Type))
		}
	}

	play := yamlMap(
		yamlKey("name"), yamlQuoted(clean.Description),
		yamlKey("hosts"), yamlPlain(clean.Hosts),
		yamlKey("become"), yamlBool(clean.Become),
		yamlKey("tasks"), taskNodes,
	)
	if len(handlerOrder) > 0 {
		handlerSeq := yamlSeq()
		for _, unit := range handlerOrder {
			handlerSeq.Content = append(handlerSeq.Content, yamlMap(
				yamlKey("name"), yamlQuoted("Restart "+unit),
				yamlKey("ansible.builtin.systemd"), yamlMap(
					yamlKey("name"), yamlQuoted(unit),
					yamlKey("state"), yamlPlain("restarted"),
				),
			))
		}
		play.Content = append(play.Content, yamlKey("handlers"), handlerSeq)
	}

	yamlTextOutput := "# Generated by infra-node Task Builder.\n" + yamlEncode(yamlSeq(play))
	// Defense-in-depth: rendered YAML must also satisfy all static control-plane guardrails.
	if err := CheckPlaybookContent(yamlTextOutput); err != nil {
		return BuilderResult{}, err
	}

	secretRefs := make([]string, 0, len(secretSet))
	for name := range secretSet {
		secretRefs = append(secretRefs, name)
	}
	sort.Strings(secretRefs)

	return BuilderResult{
		YAML:       yamlTextOutput,
		SecretRefs: secretRefs,
		Warnings:   warnings,
		Spec:       clean,
	}, nil
}

// MarshalBuilderSpec encodes a normalized BuilderSpec into compact JSON for SQLite.
func MarshalBuilderSpec(spec BuilderSpec) (string, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// --------------------------------------------------------- parameter helpers

func substituteSecrets(text, ctxLabel string) (string, []string, error) {
	if text == "" {
		return "", nil, nil
	}
	// Check for malformed secret:... references first so typos do not leak literally.
	for _, m := range badSecretRefRe.FindAllStringSubmatch(text, -1) {
		if !secretRe.MatchString(m[1]) {
			return "", nil, CheckError(fmt.Sprintf("%s: %q is not a valid secret reference (use secret:<lowercase_name>).", ctxLabel, m[0]))
		}
	}
	seen := map[string]bool{}
	replaced := inlineSecretRe.ReplaceAllStringFunc(text, func(match string) string {
		name := strings.TrimPrefix(match, "secret:")
		seen[name] = true
		return "{{ " + SecretVar(name) + " }}"
	})
	for _, m := range jinjaSecretVarRe.FindAllStringSubmatch(replaced, -1) {
		seen[m[1]] = true
	}
	refs := make([]string, 0, len(seen))
	for name := range seen {
		refs = append(refs, name)
	}
	sort.Strings(refs)
	return replaced, refs, nil
}

func cleanBoolParam(v any, def bool, label string) (bool, error) {
	if v == nil {
		return def, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, CheckError(label + ": must be true or false.")
	}
	return b, nil
}

func cleanChoiceParam(v any, def string, choices []string, label string) (string, error) {
	s := def
	if v != nil {
		str, ok := v.(string)
		if !ok {
			return "", CheckError(label + ": must be text.")
		}
		if trimmed := strings.TrimSpace(str); trimmed != "" {
			s = trimmed
		}
	}
	for _, c := range choices {
		if s == c {
			return s, nil
		}
	}
	return "", CheckError(fmt.Sprintf("%s: must be one of %s.", label, strings.Join(choices, ", ")))
}

func cleanRegexParam(v any, def string, re *regexp.Regexp, label string) (string, error) {
	s := def
	if v != nil {
		str, ok := v.(string)
		if !ok {
			return "", CheckError(label + ": must be text.")
		}
		if trimmed := strings.TrimSpace(str); trimmed != "" {
			s = trimmed
		}
	}
	if s == "" || !re.MatchString(s) {
		return "", CheckError(fmt.Sprintf("%s: %q is not valid.", label, s))
	}
	return s, nil
}

func cleanOptionalRegexParam(v any, re *regexp.Regexp, label string) (string, error) {
	if v == nil {
		return "", nil
	}
	str, ok := v.(string)
	if !ok {
		return "", CheckError(label + ": must be text.")
	}
	s := strings.TrimSpace(str)
	if s == "" {
		return "", nil
	}
	if !re.MatchString(s) {
		return "", CheckError(fmt.Sprintf("%s: %q is not valid.", label, s))
	}
	return s, nil
}

func cleanPathParam(v any, required bool, label string) (string, error) {
	if v == nil {
		if required {
			return "", CheckError(label + ": is required.")
		}
		return "", nil
	}
	str, ok := v.(string)
	if !ok {
		return "", CheckError(label + ": must be text.")
	}
	s := strings.TrimSpace(str)
	if s == "" {
		if required {
			return "", CheckError(label + ": is required.")
		}
		return "", nil
	}
	if !absPathRe.MatchString(s) || strings.Contains(s, "..") {
		return "", CheckError(fmt.Sprintf("%s: %q must be a clean absolute path without \"..\".", label, s))
	}
	return s, nil
}

func cleanTextParam(v any, required bool, maxBytes int, label string) (string, error) {
	if v == nil {
		if required {
			return "", CheckError(label + ": is required.")
		}
		return "", nil
	}
	str, ok := v.(string)
	if !ok {
		return "", CheckError(label + ": must be text.")
	}
	if strings.ContainsRune(str, 0) || !utf8.ValidString(str) {
		return "", CheckError(label + ": must be valid UTF-8 text without NUL bytes.")
	}
	if len(str) > maxBytes {
		return "", CheckError(fmt.Sprintf("%s: exceeds maximum size of %d KB.", label, maxBytes>>10))
	}
	if required && strings.TrimSpace(str) == "" {
		return "", CheckError(label + ": is required.")
	}
	return strings.ReplaceAll(str, "\r\n", "\n"), nil
}

func cleanSingleLineParam(v any, required bool, maxLen int, label string) (string, error) {
	text, err := cleanTextParam(v, required, maxLen, label)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(text)
	if strings.ContainsAny(s, "\r\n") {
		return "", CheckError(label + ": must be a single line.")
	}
	return s, nil
}

func cleanListParam(v any, re *regexp.Regexp, maxItems int, label string) ([]string, error) {
	var items []string
	switch t := v.(type) {
	case nil:
		return []string{}, nil
	case []string:
		items = t
	case []any:
		for _, x := range t {
			s, ok := x.(string)
			if !ok {
				return nil, CheckError(label + ": every entry must be text.")
			}
			items = append(items, s)
		}
	case string:
		items = strings.Split(t, "\n")
	default:
		return nil, CheckError(label + ": must be a list of strings.")
	}
	out := []string{}
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if re != nil && !re.MatchString(item) {
			return nil, CheckError(fmt.Sprintf("%s: %q is not valid.", label, shorten(item)))
		}
		out = append(out, item)
	}
	if maxItems > 0 && len(out) > maxItems {
		return nil, CheckError(fmt.Sprintf("%s: at most %d items.", label, maxItems))
	}
	return out, nil
}

func cleanUFWPort(v any, idx int) (port string, start, end int, err error) {
	s, ok := v.(string)
	if !ok {
		return "", 0, 0, CheckError(fmt.Sprintf("Task %d (Port): enter a port number (1-65535) or range (e.g. 8000:8100).", idx))
	}
	s = strings.TrimSpace(s)
	if strings.Contains(s, ":") {
		a, b, _ := strings.Cut(s, ":")
		p1, err1 := strconv.Atoi(a)
		p2, err2 := strconv.Atoi(b)
		if err1 != nil || err2 != nil || p1 < 1 || p2 > 65535 || p1 >= p2 {
			return "", 0, 0, CheckError(fmt.Sprintf("Task %d (Port): %q is not a valid port range (use start:end within 1-65535).", idx, s))
		}
		return fmt.Sprintf("%d:%d", p1, p2), p1, p2, nil
	}
	p, perr := strconv.Atoi(s)
	if perr != nil || p < 1 || p > 65535 {
		return "", 0, 0, CheckError(fmt.Sprintf("Task %d (Port): %q must be a port from 1 to 65535 or a start:end range.", idx, s))
	}
	return strconv.Itoa(p), p, p, nil
}

func cleanUFWFromIP(v any, idx int) (clean string, isPublic bool, err error) {
	if v == nil {
		return "any", true, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, CheckError(fmt.Sprintf("Task %d (Source IP / CIDR): must be text.", idx))
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "any") {
		return "any", true, nil
	}
	if strings.Contains(s, "/") {
		ip, ipNet, perr := net.ParseCIDR(s)
		if perr != nil || ip.To4() == nil {
			return "", false, CheckError(fmt.Sprintf("Task %d (Source IP / CIDR): %q must be an IPv4 address, CIDR (e.g. 10.0.0.0/24), or \"any\".", idx, s))
		}
		ones, _ := ipNet.Mask.Size()
		return ipNet.String(), ones == 0, nil
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return "", false, CheckError(fmt.Sprintf("Task %d (Source IP / CIDR): %q must be an IPv4 address, CIDR (e.g. 10.0.0.0/24), or \"any\".", idx, s))
	}
	return ip.To4().String(), ip.To4().String() == "0.0.0.0", nil
}

func sensitivePortInRange(start, end int) (string, bool) {
	ports := make([]int, 0, len(sensitivePorts))
	for p := range sensitivePorts {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	for _, p := range ports {
		if p >= start && p <= end {
			return sensitivePorts[p], true
		}
	}
	return "", false
}

func validateEnvLines(raw string, idx int) error {
	for lineNo, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, _, ok := strings.Cut(trimmed, "=")
		if !ok || !envKeyRe.MatchString(strings.TrimSpace(key)) {
			return CheckError(fmt.Sprintf("Task %d (.env line %d): expected KEY=VALUE with a valid environment variable name.", idx, lineNo+1))
		}
	}
	return nil
}
