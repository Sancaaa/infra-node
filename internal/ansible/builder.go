package ansible

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Guided Ansible Task Builder (OD-43).
// Instead of writing raw YAML from scratch, admins compose an ordered list of
// curated, idempotent task blocks. The server validates every field, converts
// secret:<name> references into {{ secret_<name> }} with automatic no_log: true,
// renders deterministic YAML, and runs CheckPlaybookContent as a final guardrail.

const (
	BuilderVersion = 2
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
	Version           int           `json:"version"`
	Description       string        `json:"description,omitempty"`
	Hosts             string        `json:"hosts,omitempty"`
	Become            bool          `json:"become"`
	Serial            string        `json:"serial,omitempty"`
	MaxFailPercentage *int          `json:"max_fail_percentage,omitempty"`
	GatherFacts       *bool         `json:"gather_facts,omitempty"`
	Tasks             []BuilderTask `json:"tasks"`
}

// BuilderTask is one ordered step inside a BuilderSpec.
type BuilderTask struct {
	Type         string         `json:"type"`
	Name         string         `json:"name,omitempty"`
	Tags         []string       `json:"tags,omitempty"`
	When         string         `json:"when,omitempty"`
	BecomeUser   string         `json:"become_user,omitempty"`
	IgnoreErrors bool           `json:"ignore_errors,omitempty"`
	Params       map[string]any `json:"params"`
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
			{Key: "validate", Label: "Validate command (optional)", Type: "string", Default: "", Placeholder: "nginx -t -c %s", Help: "Command executed before replacing the file (use %s for the staging file path)."},
			{Key: "backup", Label: "Keep timestamped backup on target host", Type: "bool", Default: false},
			{Key: "notify_service", Label: "Notify service on change (optional)", Type: "string", Default: "", Placeholder: "nginx", Help: "Systemd unit name. Adds an idempotent handler automatically."},
			{Key: "notify_mode", Label: "Handler action", Type: "choice", Default: "restarted", Choices: []string{"restarted", "reloaded"}},
			{Key: "notify_daemon_reload", Label: "Run daemon_reload in handler", Type: "bool", Default: false},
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
	{
		Type:        "http_healthcheck",
		Title:       "Wait for HTTP endpoint readiness",
		Module:      "ansible.builtin.uri",
		Description: "Poll an HTTP/HTTPS endpoint from the target host until the expected status code responds.",
		Fields: []TaskField{
			{Key: "url", Label: "URL", Type: "string", Default: "", Required: true, Placeholder: "http://127.0.0.1:8080/healthz", Help: "URL checked from the managed host."},
			{Key: "method", Label: "HTTP method", Type: "choice", Default: "GET", Choices: []string{"GET", "HEAD", "POST"}},
			{Key: "status_code", Label: "Expected status code(s)", Type: "string", Default: "200", Placeholder: "200 or 200,204"},
			{Key: "retries", Label: "Retries", Type: "string", Default: "10", Placeholder: "10"},
			{Key: "delay", Label: "Delay between retries (sec)", Type: "string", Default: "3", Placeholder: "3"},
			{Key: "timeout", Label: "Request timeout (sec)", Type: "string", Default: "10", Placeholder: "10"},
			{Key: "validate_certs", Label: "Verify TLS certificates", Type: "bool", Default: true},
		},
	},
	{
		Type:        "file_path",
		Title:       "Manage directory, file, or symlink",
		Module:      "ansible.builtin.file",
		Description: "Create or remove directories, files, permissions, ownership, or symlinks idempotently.",
		Fields: []TaskField{
			{Key: "path", Label: "Target path", Type: "string", Default: "", Required: true, Placeholder: "/var/lib/myapp"},
			{Key: "state", Label: "State", Type: "choice", Default: "directory", Choices: []string{"directory", "file", "touch", "absent", "link"}},
			{Key: "src", Label: "Symlink source (when state=link)", Type: "string", Default: "", Placeholder: "/opt/myapp/current"},
			{Key: "owner", Label: "Owner", Type: "string", Default: "root", Placeholder: "root"},
			{Key: "group", Label: "Group", Type: "string", Default: "root", Placeholder: "root"},
			{Key: "mode", Label: "Permissions (octal)", Type: "string", Default: "0755", Placeholder: "0755"},
			{Key: "recurse", Label: "Recurse ownership/mode (directories only)", Type: "bool", Default: false},
		},
	},
	{
		Type:        "line_in_file",
		Title:       "Ensure line in config file",
		Module:      "ansible.builtin.lineinfile",
		Description: "Add, replace, or remove a matching line in a configuration file with optional validation and handler.",
		Fields: []TaskField{
			{Key: "path", Label: "File path", Type: "string", Default: "", Required: true, Placeholder: "/etc/sysctl.conf"},
			{Key: "regexp", Label: "Match regex (optional)", Type: "string", Default: "", Placeholder: "^#?net\\.ipv4\\.ip_forward"},
			{Key: "line", Label: "Line text", Type: "string", Default: "", SupportsSecret: true, Placeholder: "net.ipv4.ip_forward = 1"},
			{Key: "state", Label: "State", Type: "choice", Default: "present", Choices: []string{"present", "absent"}},
			{Key: "insertafter", Label: "Insert after regex (optional)", Type: "string", Default: "", Placeholder: "EOF"},
			{Key: "create", Label: "Create file if missing", Type: "bool", Default: false},
			{Key: "backup", Label: "Keep backup on change", Type: "bool", Default: false},
			{Key: "validate", Label: "Validate command (optional)", Type: "string", Default: "", Placeholder: "visudo -cf %s"},
			{Key: "notify_service", Label: "Notify service on change (optional)", Type: "string", Default: "", Placeholder: "ssh"},
			{Key: "notify_mode", Label: "Handler action", Type: "choice", Default: "reloaded", Choices: []string{"restarted", "reloaded"}},
		},
	},
	{
		Type:        "download_file",
		Title:       "Download file with checksum",
		Module:      "ansible.builtin.get_url",
		Description: "Download a remote artifact to the target host with digest verification.",
		Fields: []TaskField{
			{Key: "url", Label: "Source URL", Type: "string", Default: "", Required: true, Placeholder: "https://example.com/app.tar.gz"},
			{Key: "dest", Label: "Destination path", Type: "string", Default: "", Required: true, Placeholder: "/opt/app/app.tar.gz"},
			{Key: "checksum", Label: "Checksum (recommended)", Type: "string", Default: "", Placeholder: "sha256:abcdef..."},
			{Key: "owner", Label: "Owner", Type: "string", Default: "root", Placeholder: "root"},
			{Key: "group", Label: "Group", Type: "string", Default: "root", Placeholder: "root"},
			{Key: "mode", Label: "Permissions (octal)", Type: "string", Default: "0644", Placeholder: "0644"},
			{Key: "timeout", Label: "Timeout (sec)", Type: "string", Default: "30", Placeholder: "30"},
			{Key: "force", Label: "Always re-download (force)", Type: "bool", Default: false},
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
	serialRe         = regexp.MustCompile(`^([1-9][0-9]{0,3}|[1-9][0-9]?%|100%)$`)
	taskTagRe        = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)
	checksumRe       = regexp.MustCompile(`^(sha256|sha512|sha384|md5):[A-Za-z0-9:/._-]{16,256}$`)
)

type handlerSpec struct {
	Key          string
	Name         string
	Unit         string
	State        string
	DaemonReload bool
}

type taskMeta struct {
	Tags         []string
	When         string
	BecomeUser   string
	IgnoreErrors bool
}

func cleanTaskMeta(task BuilderTask, idx int) (taskMeta, error) {
	tags, err := cleanListParam(task.Tags, taskTagRe, 15, fmt.Sprintf("Task %d (Tags)", idx))
	if err != nil {
		return taskMeta{}, err
	}
	whenExpr, err := cleanSingleLineParam(task.When, false, 250, fmt.Sprintf("Task %d (When)", idx))
	if err != nil {
		return taskMeta{}, err
	}
	if whenExpr != "" && anyLookupCallRe.MatchString(whenExpr) {
		return taskMeta{}, CheckError(fmt.Sprintf("Task %d (When): lookup/query plugins are blocked by guardrails.", idx))
	}
	becomeUser, err := cleanOptionalRegexParam(task.BecomeUser, loginRe, fmt.Sprintf("Task %d (become_user)", idx))
	if err != nil {
		return taskMeta{}, err
	}
	return taskMeta{
		Tags:         tags,
		When:         whenExpr,
		BecomeUser:   becomeUser,
		IgnoreErrors: task.IgnoreErrors,
	}, nil
}

func applyTaskMeta(node *yaml.Node, meta taskMeta) *yaml.Node {
	if meta.When != "" {
		node.Content = append(node.Content, yamlKey("when"), yamlPlain(meta.When))
	}
	if len(meta.Tags) > 0 {
		node.Content = append(node.Content, yamlKey("tags"), yamlFlowQuotedSeq(meta.Tags))
	}
	if meta.BecomeUser != "" {
		node.Content = append(node.Content,
			yamlKey("become"), yamlBool(true),
			yamlKey("become_user"), yamlQuoted(meta.BecomeUser),
		)
	}
	if meta.IgnoreErrors {
		node.Content = append(node.Content, yamlKey("ignore_errors"), yamlBool(true))
	}
	return node
}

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
		Version:           BuilderVersion,
		Description:       strings.TrimSpace(spec.Description),
		Hosts:             strings.TrimSpace(spec.Hosts),
		Become:            spec.Become,
		Serial:            strings.TrimSpace(spec.Serial),
		MaxFailPercentage: spec.MaxFailPercentage,
		GatherFacts:       spec.GatherFacts,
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
	if clean.Serial != "" && !serialRe.MatchString(clean.Serial) {
		return BuilderResult{}, CheckError("Serial batch size must be a positive integer or percentage (e.g. 1 or 25%).")
	}
	if clean.MaxFailPercentage != nil && (*clean.MaxFailPercentage < 0 || *clean.MaxFailPercentage > 100) {
		return BuilderResult{}, CheckError("Max fail percentage must be between 0 and 100.")
	}
	if len(spec.Tasks) == 0 {
		return BuilderResult{}, CheckError("Add at least one task before previewing or saving.")
	}
	if len(spec.Tasks) > maxBuilderTask {
		return BuilderResult{}, CheckError(fmt.Sprintf("A builder playbook can have at most %d tasks.", maxBuilderTask))
	}

	taskNodes := yamlSeq()
	secretSet := map[string]bool{}
	handlerOrder := []handlerSpec{}
	handlerSeen := map[string]bool{}
	addHandler := func(unit, mode string, daemonReload bool) string {
		if mode != "reloaded" {
			mode = "restarted"
		}
		verb := "Restart"
		if mode == "reloaded" {
			verb = "Reload"
		}
		name := verb + " " + unit
		if daemonReload {
			name += " (daemon-reload)"
		}
		key := unit + "|" + mode + "|" + strconv.FormatBool(daemonReload)
		if !handlerSeen[key] {
			handlerSeen[key] = true
			handlerOrder = append(handlerOrder, handlerSpec{
				Key:          key,
				Name:         name,
				Unit:         unit,
				State:        mode,
				DaemonReload: daemonReload,
			})
		}
		return name
	}

	warnings := []BuilderWarning{}
	clean.Tasks = make([]BuilderTask, 0, len(spec.Tasks))

	for i, task := range spec.Tasks {
		idx := i + 1
		taskName := strings.TrimSpace(task.Name)
		if len(taskName) > 120 || strings.ContainsAny(taskName, "\r\n\x00") {
			return BuilderResult{}, CheckError(fmt.Sprintf("Task %d: name must be a single line of at most 120 characters.", idx))
		}
		meta, err := cleanTaskMeta(task, idx)
		if err != nil {
			return BuilderResult{}, err
		}
		params := task.Params
		if params == nil {
			params = map[string]any{}
		}
		emitTask := func(node *yaml.Node) {
			taskNodes.Content = append(taskNodes.Content, applyTaskMeta(node, meta))
		}
		saveCleanTask := func(t string, name string, p map[string]any) {
			clean.Tasks = append(clean.Tasks, BuilderTask{
				Type:         t,
				Name:         name,
				Tags:         meta.Tags,
				When:         meta.When,
				BecomeUser:   meta.BecomeUser,
				IgnoreErrors: meta.IgnoreErrors,
				Params:       p,
			})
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
			emitTask(yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.apt"), aptArgs,
			))
			saveCleanTask(task.Type, taskName, map[string]any{"packages": pkgs, "state": state, "update_cache": updateCache})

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
			validateCmd, err := cleanSingleLineParam(params["validate"], false, 200, fmt.Sprintf("Task %d (Validate command)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			backupFile, err := cleanBoolParam(params["backup"], false, fmt.Sprintf("Task %d (Backup)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			notifyUnit, err := cleanOptionalRegexParam(params["notify_service"], unitNameRe, fmt.Sprintf("Task %d (Notify service)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			notifyMode, err := cleanChoiceParam(params["notify_mode"], "restarted", []string{"restarted", "reloaded"}, fmt.Sprintf("Task %d (Handler action)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			notifyDaemonReload, err := cleanBoolParam(params["notify_daemon_reload"], false, fmt.Sprintf("Task %d (Handler daemon_reload)", idx))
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
			copyArgs := yamlMap(
				yamlKey("dest"), yamlQuoted(dest),
				yamlKey("owner"), yamlQuoted(owner),
				yamlKey("group"), yamlQuoted(group),
				yamlKey("mode"), yamlQuoted(mode),
				yamlKey("content"), yamlText(renderedContent),
			)
			if backupFile {
				copyArgs.Content = append(copyArgs.Content, yamlKey("backup"), yamlBool(true))
			}
			if validateCmd != "" {
				copyArgs.Content = append(copyArgs.Content, yamlKey("validate"), yamlQuoted(validateCmd))
			}
			copyTask := yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.copy"), copyArgs,
			)
			if len(refs) > 0 {
				copyTask.Content = append(copyTask.Content, yamlKey("no_log"), yamlBool(true))
			}
			if notifyUnit != "" {
				hName := addHandler(notifyUnit, notifyMode, notifyDaemonReload)
				copyTask.Content = append(copyTask.Content, yamlKey("notify"), yamlQuoted(hName))
			}
			emitTask(copyTask)
			saveCleanTask(task.Type, taskName, map[string]any{
				"dest": dest, "content": rawContent, "owner": owner,
				"group": group, "mode": mode, "validate": validateCmd,
				"backup": backupFile, "notify_service": notifyUnit,
				"notify_mode": notifyMode, "notify_daemon_reload": notifyDaemonReload,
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
			emitTask(yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.systemd"), sysArgs,
			))
			saveCleanTask(task.Type, taskName, map[string]any{"name": unit, "state": state, "enabled": enabled, "daemon_reload": daemonReload})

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
			emitTask(yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("community.general.ufw"), ufwArgs,
			))
			saveCleanTask(task.Type, taskName, map[string]any{"port": port, "proto": proto, "rule": rule, "from_ip": fromIP})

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

			emitTask(yamlMap(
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
			emitTask(composeTask)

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
				emitTask(envTask)
			}

			if pull && state != "down" {
				emitTask(yamlMap(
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
			emitTask(yamlMap(
				yamlKey("name"), yamlQuoted(taskName+" ("+state+")"),
				yamlKey("ansible.builtin.command"), yamlMap(
					yamlKey("cmd"), yamlQuoted(composeCmd),
					yamlKey("chdir"), yamlQuoted(projectDir),
				),
				yamlKey("register"), yamlPlain(regName),
				yamlKey("changed_when"), yamlQuoted(fmt.Sprintf("'Started' in %s.stderr or 'Recreated' in %s.stderr or 'Removed' in %s.stderr", regName, regName, regName)),
			))

			saveCleanTask(task.Type, taskName, map[string]any{
				"project_dir": projectDir, "compose_yaml": rawCompose,
				"env_vars": rawEnv, "pull": pull, "state": state,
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
			emitTask(yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.cron"), cronArgs,
			))
			saveCleanTask(task.Type, taskName, map[string]any{
				"job_name": jobName, "user": user, "minute": minute, "hour": hour,
				"day": day, "month": month, "weekday": weekday, "job": jobCmd, "state": state,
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
			emitTask(shellTask)
			saveCleanTask(task.Type, taskName, map[string]any{
				"cmd": cmdText, "chdir": chdir, "creates": creates, "changed_when": changedWhen,
			})

		case "http_healthcheck":
			targetURL, err := cleanHTTPURL(params["url"], fmt.Sprintf("Task %d (URL)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			method, err := cleanChoiceParam(params["method"], "GET", []string{"GET", "HEAD", "POST"}, fmt.Sprintf("Task %d (HTTP method)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			statusRaw, codes, err := cleanHTTPStatuses(params["status_code"], fmt.Sprintf("Task %d (Expected status codes)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			retries, err := cleanIntParam(params["retries"], 10, 1, 60, fmt.Sprintf("Task %d (Retries)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			delay, err := cleanIntParam(params["delay"], 3, 1, 60, fmt.Sprintf("Task %d (Delay)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			timeout, err := cleanIntParam(params["timeout"], 10, 1, 120, fmt.Sprintf("Task %d (Timeout)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			validateCerts, err := cleanBoolParam(params["validate_certs"], true, fmt.Sprintf("Task %d (Verify TLS certificates)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if taskName == "" {
				taskName = "Check HTTP health " + targetURL
			}
			codeSeq := yamlSeq()
			codeStrs := make([]string, len(codes))
			for j, c := range codes {
				codeSeq.Content = append(codeSeq.Content, yamlInt(c))
				codeStrs[j] = strconv.Itoa(c)
			}
			regVar := fmt.Sprintf("http_check_%d", idx)
			uriTask := yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.uri"), yamlMap(
					yamlKey("url"), yamlQuoted(targetURL),
					yamlKey("method"), yamlPlain(method),
					yamlKey("status_code"), codeSeq,
					yamlKey("timeout"), yamlInt(timeout),
					yamlKey("validate_certs"), yamlBool(validateCerts),
					yamlKey("return_content"), yamlBool(false),
				),
				yamlKey("register"), yamlPlain(regVar),
				yamlKey("until"), yamlPlain(fmt.Sprintf("%s.status in [%s]", regVar, strings.Join(codeStrs, ", "))),
				yamlKey("retries"), yamlInt(retries),
				yamlKey("delay"), yamlInt(delay),
				yamlKey("changed_when"), yamlBool(false),
			)
			emitTask(uriTask)
			saveCleanTask(task.Type, taskName, map[string]any{
				"url": targetURL, "method": method, "status_code": statusRaw,
				"retries": strconv.Itoa(retries), "delay": strconv.Itoa(delay),
				"timeout": strconv.Itoa(timeout), "validate_certs": validateCerts,
			})

		case "file_path":
			targetPath, err := cleanPathParam(params["path"], true, fmt.Sprintf("Task %d (Target path)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			state, err := cleanChoiceParam(params["state"], "directory", []string{"directory", "file", "touch", "absent", "link"}, fmt.Sprintf("Task %d (State)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			srcPath, err := cleanPathParam(params["src"], state == "link", fmt.Sprintf("Task %d (Symlink source)", idx))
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
			mode, err := cleanRegexParam(params["mode"], "0755", fileModeRe, fmt.Sprintf("Task %d (Permissions)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			recurse, err := cleanBoolParam(params["recurse"], false, fmt.Sprintf("Task %d (Recurse)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if taskName == "" {
				taskName = fmt.Sprintf("Ensure %s (%s)", targetPath, state)
			}
			fileArgs := yamlMap(
				yamlKey("path"), yamlQuoted(targetPath),
				yamlKey("state"), yamlPlain(state),
			)
			if state == "link" {
				fileArgs.Content = append(fileArgs.Content, yamlKey("src"), yamlQuoted(srcPath))
			} else if state != "absent" {
				fileArgs.Content = append(fileArgs.Content,
					yamlKey("owner"), yamlQuoted(owner),
					yamlKey("group"), yamlQuoted(group),
					yamlKey("mode"), yamlQuoted(mode),
				)
				if state == "directory" && recurse {
					fileArgs.Content = append(fileArgs.Content, yamlKey("recurse"), yamlBool(true))
				}
			}
			emitTask(yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.file"), fileArgs,
			))
			saveCleanTask(task.Type, taskName, map[string]any{
				"path": targetPath, "state": state, "src": srcPath,
				"owner": owner, "group": group, "mode": mode, "recurse": recurse,
			})

		case "line_in_file":
			targetPath, err := cleanPathParam(params["path"], true, fmt.Sprintf("Task %d (File path)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			regexLine, err := cleanSingleLineParam(params["regexp"], false, 200, fmt.Sprintf("Task %d (Match regex)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			state, err := cleanChoiceParam(params["state"], "present", []string{"present", "absent"}, fmt.Sprintf("Task %d (State)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			rawLine, err := cleanSingleLineParam(params["line"], state == "present", 500, fmt.Sprintf("Task %d (Line text)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if state == "absent" && regexLine == "" && rawLine == "" {
				return BuilderResult{}, CheckError(fmt.Sprintf("Task %d (Ensure line): set Match regex or Line text when removing a line.", idx))
			}
			insertAfter, err := cleanSingleLineParam(params["insertafter"], false, 120, fmt.Sprintf("Task %d (Insert after)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			createFile, err := cleanBoolParam(params["create"], false, fmt.Sprintf("Task %d (Create file)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			backupFile, err := cleanBoolParam(params["backup"], false, fmt.Sprintf("Task %d (Backup)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			validateCmd, err := cleanSingleLineParam(params["validate"], false, 200, fmt.Sprintf("Task %d (Validate command)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			notifyUnit, err := cleanOptionalRegexParam(params["notify_service"], unitNameRe, fmt.Sprintf("Task %d (Notify service)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			notifyMode, err := cleanChoiceParam(params["notify_mode"], "reloaded", []string{"restarted", "reloaded"}, fmt.Sprintf("Task %d (Handler action)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			renderedLine, refs, err := substituteSecrets(rawLine, fmt.Sprintf("Task %d", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			for _, ref := range refs {
				secretSet[ref] = true
			}
			if taskName == "" {
				taskName = fmt.Sprintf("Ensure line in %s (%s)", targetPath, state)
			}
			lineArgs := yamlMap(
				yamlKey("path"), yamlQuoted(targetPath),
				yamlKey("state"), yamlPlain(state),
			)
			if regexLine != "" {
				lineArgs.Content = append(lineArgs.Content, yamlKey("regexp"), yamlQuoted(regexLine))
			}
			if renderedLine != "" {
				lineArgs.Content = append(lineArgs.Content, yamlKey("line"), yamlQuoted(renderedLine))
			}
			if insertAfter != "" && state == "present" {
				lineArgs.Content = append(lineArgs.Content, yamlKey("insertafter"), yamlQuoted(insertAfter))
			}
			if createFile && state == "present" {
				lineArgs.Content = append(lineArgs.Content, yamlKey("create"), yamlBool(true))
			}
			if backupFile {
				lineArgs.Content = append(lineArgs.Content, yamlKey("backup"), yamlBool(true))
			}
			if validateCmd != "" {
				lineArgs.Content = append(lineArgs.Content, yamlKey("validate"), yamlQuoted(validateCmd))
			}
			lineTask := yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.lineinfile"), lineArgs,
			)
			if len(refs) > 0 {
				lineTask.Content = append(lineTask.Content, yamlKey("no_log"), yamlBool(true))
			}
			if notifyUnit != "" {
				hName := addHandler(notifyUnit, notifyMode, false)
				lineTask.Content = append(lineTask.Content, yamlKey("notify"), yamlQuoted(hName))
			}
			emitTask(lineTask)
			saveCleanTask(task.Type, taskName, map[string]any{
				"path": targetPath, "regexp": regexLine, "line": rawLine, "state": state,
				"insertafter": insertAfter, "create": createFile, "backup": backupFile,
				"validate": validateCmd, "notify_service": notifyUnit, "notify_mode": notifyMode,
			})

		case "download_file":
			srcURL, err := cleanHTTPURL(params["url"], fmt.Sprintf("Task %d (Source URL)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			dest, err := cleanPathParam(params["dest"], true, fmt.Sprintf("Task %d (Destination path)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			checksum, err := cleanSingleLineParam(params["checksum"], false, 300, fmt.Sprintf("Task %d (Checksum)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if checksum != "" && !checksumRe.MatchString(checksum) {
				return BuilderResult{}, CheckError(fmt.Sprintf("Task %d (Checksum): expected algorithm:hex format (for example sha256:...).", idx))
			}
			if checksum == "" {
				warnings = append(warnings, BuilderWarning{
					Code:    "missing_checksum",
					Task:    idx,
					Message: fmt.Sprintf("Task %d downloads %s without a checksum. Add sha256:... to verify artifact integrity.", idx, srcURL),
				})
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
			timeout, err := cleanIntParam(params["timeout"], 30, 1, 300, fmt.Sprintf("Task %d (Timeout)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			force, err := cleanBoolParam(params["force"], false, fmt.Sprintf("Task %d (Force)", idx))
			if err != nil {
				return BuilderResult{}, err
			}
			if taskName == "" {
				taskName = "Download " + dest
			}
			getArgs := yamlMap(
				yamlKey("url"), yamlQuoted(srcURL),
				yamlKey("dest"), yamlQuoted(dest),
				yamlKey("owner"), yamlQuoted(owner),
				yamlKey("group"), yamlQuoted(group),
				yamlKey("mode"), yamlQuoted(mode),
				yamlKey("timeout"), yamlInt(timeout),
			)
			if checksum != "" {
				getArgs.Content = append(getArgs.Content, yamlKey("checksum"), yamlQuoted(checksum))
			}
			if force {
				getArgs.Content = append(getArgs.Content, yamlKey("force"), yamlBool(true))
			}
			emitTask(yamlMap(
				yamlKey("name"), yamlQuoted(taskName),
				yamlKey("ansible.builtin.get_url"), getArgs,
			))
			saveCleanTask(task.Type, taskName, map[string]any{
				"url": srcURL, "dest": dest, "checksum": checksum,
				"owner": owner, "group": group, "mode": mode,
				"timeout": strconv.Itoa(timeout), "force": force,
			})

		default:
			return BuilderResult{}, CheckError(fmt.Sprintf("Task %d: unknown task type %q.", idx, task.Type))
		}
	}

	play := yamlMap(
		yamlKey("name"), yamlQuoted(clean.Description),
		yamlKey("hosts"), yamlPlain(clean.Hosts),
		yamlKey("become"), yamlBool(clean.Become),
	)
	if clean.Serial != "" {
		if strings.HasSuffix(clean.Serial, "%") {
			play.Content = append(play.Content, yamlKey("serial"), yamlQuoted(clean.Serial))
		} else {
			n, _ := strconv.Atoi(clean.Serial)
			play.Content = append(play.Content, yamlKey("serial"), yamlInt(n))
		}
	}
	if clean.MaxFailPercentage != nil {
		play.Content = append(play.Content, yamlKey("max_fail_percentage"), yamlInt(*clean.MaxFailPercentage))
	}
	if clean.GatherFacts != nil && !*clean.GatherFacts {
		play.Content = append(play.Content, yamlKey("gather_facts"), yamlBool(false))
	}
	play.Content = append(play.Content, yamlKey("tasks"), taskNodes)
	if len(handlerOrder) > 0 {
		handlerSeq := yamlSeq()
		for _, h := range handlerOrder {
			sysArgs := yamlMap(
				yamlKey("name"), yamlQuoted(h.Unit),
				yamlKey("state"), yamlPlain(h.State),
			)
			if h.DaemonReload {
				sysArgs.Content = append(sysArgs.Content, yamlKey("daemon_reload"), yamlBool(true))
			}
			handlerSeq.Content = append(handlerSeq.Content, yamlMap(
				yamlKey("name"), yamlQuoted(h.Name),
				yamlKey("ansible.builtin.systemd"), sysArgs,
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

func cleanIntParam(v any, def, min, max int, label string) (int, error) {
	if v == nil {
		return def, nil
	}
	var n int
	switch t := v.(type) {
	case int:
		n = t
	case int64:
		n = int(t)
	case float64:
		n = int(t)
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return def, nil
		}
		parsed, err := strconv.Atoi(s)
		if err != nil {
			return 0, CheckError(label + ": must be a whole number.")
		}
		n = parsed
	default:
		return 0, CheckError(label + ": must be a whole number.")
	}
	if n < min || n > max {
		return 0, CheckError(fmt.Sprintf("%s: must be between %d and %d.", label, min, max))
	}
	return n, nil
}

func cleanHTTPURL(v any, label string) (string, error) {
	s, err := cleanSingleLineParam(v, true, 500, label)
	if err != nil {
		return "", err
	}
	u, perr := url.Parse(s)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", CheckError(label + ": must be a valid http:// or https:// URL.")
	}
	return s, nil
}

func cleanHTTPStatuses(v any, label string) (string, []int, error) {
	s, err := cleanSingleLineParam(v, false, 80, label)
	if err != nil {
		return "", nil, err
	}
	if s == "" {
		s = "200"
	}
	parts := strings.Split(s, ",")
	codes := make([]int, 0, len(parts))
	seen := map[int]bool{}
	var strs []string
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		code, err := strconv.Atoi(trimmed)
		if err != nil || code < 100 || code > 599 {
			return "", nil, CheckError(label + ": expected comma-separated HTTP status codes (100-599).")
		}
		if !seen[code] {
			seen[code] = true
			codes = append(codes, code)
			strs = append(strs, strconv.Itoa(code))
		}
	}
	if len(codes) == 0 {
		return "200", []int{200}, nil
	}
	return strings.Join(strs, ","), codes, nil
}
