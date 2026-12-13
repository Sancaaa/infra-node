package store

import (
	"database/sql"
	"fmt"
)

// migrations are the whole schema, in order. Each one runs once; a new database
// gets all of them, an old one catches up. The database file remembers how many
// have run in SQLite's user_version, so none runs twice. (The same idea as
// headnode's server/migrations.go.)
//
// Never edit or reorder an entry that has shipped: add a new one at the end.
//
// A table is created by the milestone that first uses it, not before. Its
// columns are decided when the feature is built, and a migration that has
// shipped cannot be corrected, only followed by another one. So users, sessions
// and history arrived in IM1, hosts come in IM2, and so on (OD-07).
var migrations = []string{
	// 1 (IM0): small values the dashboard keeps about itself, as name → text. The
	// Proxmox endpoint, the compliance time and the like land here later.
	`CREATE TABLE settings (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	)`,

	// 2 (IM1): the people who may log in. A user is disabled, never deleted, so
	// every History row still points at a real name. Passwords are bcrypt hashes.
	// The CHECK is a second line of defence behind the role list in Go.
	`CREATE TABLE users (
		id            INTEGER PRIMARY KEY,
		username      TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		role          TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
		disabled      INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL
	)`,

	// 3 (IM1): logins. The cookie holds a random token; only its SHA-256 is
	// stored, so a copy of the database cannot be used to become somebody.
	// ip and user_agent are there so the Profile page can tell sessions apart.
	`CREATE TABLE sessions (
		id           TEXT PRIMARY KEY,
		user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at   INTEGER NOT NULL,
		last_used_at INTEGER NOT NULL,
		ip           TEXT NOT NULL DEFAULT '',
		user_agent   TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX sessions_user ON sessions (user_id)`,

	// 4 (IM1): History. No foreign key on user_id and the name is copied in: the
	// record of who did something must outlive any change to that account, and
	// some rows (a failed login) have no account at all (user_id 0).
	`CREATE TABLE history (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		at       INTEGER NOT NULL,
		user_id  INTEGER NOT NULL DEFAULT 0,
		username TEXT NOT NULL DEFAULT '',
		action   TEXT NOT NULL,
		target   TEXT NOT NULL DEFAULT '',
		result   TEXT NOT NULL,
		detail   TEXT NOT NULL DEFAULT '',
		ip       TEXT NOT NULL DEFAULT ''
	)`,

	// 5 (IM2): the hosts the dashboard manages. No password is stored, or ever
	// was: the password typed in Add host is used once and forgotten, and the
	// dashboard logs in with its own key. host_key_fp is the saved host key's
	// fingerprint (the key itself is in keys/known_hosts); presented_fp is the
	// fingerprint of a different key the host showed, while status is
	// 'key_changed'. facts is the JSON the Hosts page shows (OS, CPUs, memory,
	// disks, addresses). sudoers_installed remembers that the dashboard wrote a
	// sudo rule on the host, so Remove can take it out again.
	`CREATE TABLE hosts (
		id                INTEGER PRIMARY KEY,
		name              TEXT NOT NULL UNIQUE,
		address           TEXT NOT NULL,
		port              INTEGER NOT NULL DEFAULT 22,
		username          TEXT NOT NULL,
		sudo_ok           INTEGER NOT NULL DEFAULT 0,
		sudoers_installed INTEGER NOT NULL DEFAULT 0,
		status            TEXT NOT NULL DEFAULT 'unknown',
		status_detail     TEXT NOT NULL DEFAULT '',
		status_at         INTEGER NOT NULL DEFAULT 0,
		host_key_fp       TEXT NOT NULL DEFAULT '',
		presented_fp      TEXT NOT NULL DEFAULT '',
		facts             TEXT NOT NULL DEFAULT '',
		facts_at          INTEGER NOT NULL DEFAULT 0,
		created_at        INTEGER NOT NULL,
		UNIQUE (address, port)
	)`,

	// 6 to 8 (IM3): what the check every minute finds. health is JSON (load,
	// memory, disk, uptime, failed services, whether a reboot or updates are
	// waiting); health_at is when it was taken; last_seen is the last time the
	// host answered, which stays while it is offline so the page can say "last
	// seen 5 minutes ago".
	`ALTER TABLE hosts ADD COLUMN health TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE hosts ADD COLUMN health_at INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE hosts ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0`,

	// 9 to 12 (IM4): groups of hosts, and variables for groups and for single
	// hosts. A host and a group may not share a name (checked in Go): Ansible
	// cannot tell which one "web" means. Deleting a host or a group takes its
	// memberships and variables with it. A variable's value is text: the
	// generated YAML writes numbers and true/false bare and the rest quoted.
	`CREATE TABLE groups (
		id         INTEGER PRIMARY KEY,
		name       TEXT NOT NULL UNIQUE,
		created_at INTEGER NOT NULL
	)`,
	`CREATE TABLE group_hosts (
		group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
		host_id  INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
		PRIMARY KEY (group_id, host_id)
	)`,
	`CREATE TABLE group_vars (
		group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
		key      TEXT NOT NULL,
		value    TEXT NOT NULL,
		PRIMARY KEY (group_id, key)
	)`,
	`CREATE TABLE host_vars (
		host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
		key     TEXT NOT NULL,
		value   TEXT NOT NULL,
		PRIMARY KEY (host_id, key)
	)`,

	// 13 to 17 (IM5): profiles. A profile is a list of roles with the parameters
	// somebody set, given to a group or to a single host (exactly one of the two
	// columns). params is a JSON object; only what was set is kept, so a
	// parameter left alone follows the role's default. applied_roles remembers,
	// for each host and role, the fingerprint of what was last applied (the
	// role's files and its parameters), which is how "changes waiting" is known
	// without running anything. host_config holds how the last run went, and
	// what "Check again" found (idempotent: 1 yes, 0 no, -1 not checked).
	`CREATE TABLE profile_roles (
		id       INTEGER PRIMARY KEY,
		group_id INTEGER REFERENCES groups(id) ON DELETE CASCADE,
		host_id  INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
		role     TEXT NOT NULL,
		params   TEXT NOT NULL DEFAULT '{}',
		CHECK ((group_id IS NULL) <> (host_id IS NULL))
	)`,
	`CREATE UNIQUE INDEX profile_group_role ON profile_roles (group_id, role) WHERE group_id IS NOT NULL`,
	`CREATE UNIQUE INDEX profile_host_role ON profile_roles (host_id, role) WHERE host_id IS NOT NULL`,
	`CREATE TABLE applied_roles (
		host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
		role       TEXT NOT NULL,
		hash       TEXT NOT NULL,
		applied_at INTEGER NOT NULL,
		PRIMARY KEY (host_id, role)
	)`,
	`CREATE TABLE host_config (
		host_id    INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
		result     TEXT NOT NULL DEFAULT '',
		detail     TEXT NOT NULL DEFAULT '',
		run_at     INTEGER NOT NULL DEFAULT 0,
		idempotent INTEGER NOT NULL DEFAULT -1
	)`,

	// 18 to 25 (IM6). Access: the SSH public keys of people (a key is public; the
	// name says whose), and which groups and hosts each may log in to. username
	// is the account on the host, or '' for the user the dashboard logs in as.
	// access_installed remembers what the dashboard put on each host, with the key
	// text, so that a key can be taken off a host even after its row is deleted:
	// that is what "Revoke everywhere" relies on.
	`CREATE TABLE access_keys (
		id         INTEGER PRIMARY KEY,
		name       TEXT NOT NULL UNIQUE,
		public_key TEXT NOT NULL UNIQUE,
		username   TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	)`,
	`CREATE TABLE access_grants (
		id       INTEGER PRIMARY KEY,
		key_id   INTEGER NOT NULL REFERENCES access_keys(id) ON DELETE CASCADE,
		group_id INTEGER REFERENCES groups(id) ON DELETE CASCADE,
		host_id  INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
		CHECK ((group_id IS NULL) <> (host_id IS NULL))
	)`,
	`CREATE UNIQUE INDEX access_grant_group ON access_grants (key_id, group_id) WHERE group_id IS NOT NULL`,
	`CREATE UNIQUE INDEX access_grant_host ON access_grants (key_id, host_id) WHERE host_id IS NOT NULL`,
	`CREATE TABLE access_installed (
		host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
		public_key TEXT NOT NULL,
		username   TEXT NOT NULL,
		name       TEXT NOT NULL,
		PRIMARY KEY (host_id, public_key, username)
	)`,
	// Secrets: only the ciphertext of ansible-vault is kept. There is no column
	// for the value, and no way to read it back.
	`CREATE TABLE secrets (
		name       TEXT PRIMARY KEY,
		ciphertext TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
	// Custom playbooks, written in the editor; they are generated into custom/.
	`CREATE TABLE playbooks (
		name       TEXT PRIMARY KEY,
		content    TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	)`,

	// 26 to 27 (IM7): Proxmox containers managed by Terraform. The Proxmox API
	// token secret is never stored here: it lives in secrets/proxmox.tfvars.json
	// (0600). applied_spec records "cores:memory_mb:disk_gb" of the last apply
	// (empty before creation) so "will change" is known without running a plan.
	`CREATE TABLE machines (
		id             INTEGER PRIMARY KEY,
		name           TEXT NOT NULL UNIQUE,
		node           TEXT NOT NULL,
		vm_id          INTEGER NOT NULL DEFAULT 0,
		cores          INTEGER NOT NULL,
		memory_mb      INTEGER NOT NULL,
		disk_gb        INTEGER NOT NULL,
		storage        TEXT NOT NULL,
		bridge         TEXT NOT NULL,
		template       TEXT NOT NULL,
		ip_mode        TEXT NOT NULL CHECK (ip_mode IN ('static', 'dhcp')),
		ip_cidr        TEXT NOT NULL DEFAULT '',
		gateway        TEXT NOT NULL DEFAULT '',
		auto_configure INTEGER NOT NULL DEFAULT 0,
		group_ids      TEXT NOT NULL DEFAULT '[]',
		host_id        INTEGER REFERENCES hosts(id) ON DELETE SET NULL,
		ip_resolved    TEXT NOT NULL DEFAULT '',
		applied_spec   TEXT NOT NULL DEFAULT '',
		applied_at     INTEGER NOT NULL DEFAULT 0,
		pending_delete INTEGER NOT NULL DEFAULT 0,
		created_at     INTEGER NOT NULL
	)`,
	`CREATE UNIQUE INDEX machines_host ON machines (host_id) WHERE host_id IS NOT NULL`,

	// 28 to 30 (TOTP): mandatory two-factor authentication for every user.
	// totp_secret is an unpadded Base32 secret (never part of User and never
	// returned once enabled); totp_enabled becomes 1 after the first valid code;
	// totp_last_step blocks replaying a code in the same 30-second step.
	`ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0`,

	// 31 (OD-43): structured Task Builder definition for guided playbooks.
	// Empty for raw YAML playbooks so both modes coexist cleanly.
	`ALTER TABLE playbooks ADD COLUMN builder_json TEXT NOT NULL DEFAULT ''`,

	// 32 (OD-43 Stage 2): multi-blueprint machine support (LXC container vs QEMU VM)
	// with VM-specific settings stored in extra_json without disturbing existing LXC rows.
	`ALTER TABLE machines ADD COLUMN kind TEXT NOT NULL DEFAULT 'lxc' CHECK (kind IN ('lxc', 'vm'));
	ALTER TABLE machines ADD COLUMN extra_json TEXT NOT NULL DEFAULT ''`,

	// 33: unified scoped variables and encrypted vault entries (global -> group -> host).
	`CREATE TABLE vault_vars (
		id         INTEGER PRIMARY KEY,
		scope      TEXT    NOT NULL CHECK (scope IN ('global', 'group', 'host')),
		scope_id   INTEGER NOT NULL DEFAULT 0,
		key        TEXT    NOT NULL,
		value      TEXT    NOT NULL DEFAULT '',
		ciphertext TEXT    NOT NULL DEFAULT '',
		is_secret  INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL,
		UNIQUE(scope, scope_id, key)
	);
	CREATE INDEX idx_vault_vars_scope ON vault_vars (scope, scope_id);
	INSERT INTO vault_vars (scope, scope_id, key, value, ciphertext, is_secret, updated_at)
	SELECT 'global', 0, name, '', ciphertext, 1, updated_at FROM secrets;
	INSERT INTO vault_vars (scope, scope_id, key, value, ciphertext, is_secret, updated_at)
	SELECT 'group', group_id, key, value, '', 0, 0 FROM group_vars;
	INSERT INTO vault_vars (scope, scope_id, key, value, ciphertext, is_secret, updated_at)
	SELECT 'host', host_id, key, value, '', 0, 0 FROM host_vars;`,

	// 34 (OD-46 Stage 6): named Proxmox targets with per-target discovery and
	// global defaults, plus machines.target_id binding each machine to its target.
	// Migrates any existing single-target Proxmox settings into target id 1.
	`CREATE TABLE proxmox_targets (
		id             INTEGER PRIMARY KEY,
		name           TEXT NOT NULL UNIQUE,
		endpoint       TEXT NOT NULL,
		token_id       TEXT NOT NULL,
		insecure       INTEGER NOT NULL DEFAULT 0,
		discovery_json TEXT NOT NULL DEFAULT '',
		defaults_json  TEXT NOT NULL DEFAULT '',
		is_default     INTEGER NOT NULL DEFAULT 0,
		created_at     INTEGER NOT NULL
	);
	ALTER TABLE machines ADD COLUMN target_id INTEGER NOT NULL DEFAULT 0;
	INSERT INTO proxmox_targets (id, name, endpoint, token_id, insecure, discovery_json, defaults_json, is_default, created_at)
	SELECT 1, 'default',
		COALESCE((SELECT value FROM settings WHERE key = 'proxmox.endpoint'), ''),
		COALESCE((SELECT value FROM settings WHERE key = 'proxmox.token_id'), ''),
		CASE WHEN (SELECT value FROM settings WHERE key = 'proxmox.insecure') = 'true' THEN 1 ELSE 0 END,
		COALESCE((SELECT value FROM settings WHERE key = 'proxmox.discovery'), ''),
		'',
		1,
		CAST(strftime('%s', 'now') AS INTEGER)
	WHERE EXISTS (SELECT 1 FROM settings WHERE key = 'proxmox.endpoint' AND value != '');
	UPDATE machines SET target_id = 1
	WHERE target_id = 0 AND EXISTS (SELECT 1 FROM proxmox_targets WHERE id = 1);`,

	// 35 (OD-46 Stage 8): Custom Blueprints (Mini Foundry), structured
	// Guardrail Rules, and Operator Draft Machine Requests.
	`CREATE TABLE custom_blueprints (
		id          INTEGER PRIMARY KEY,
		name        TEXT    NOT NULL UNIQUE,
		title       TEXT    NOT NULL,
		description TEXT    NOT NULL DEFAULT '',
		kind        TEXT    NOT NULL CHECK (kind IN ('lxc', 'vm')),
		target_id   INTEGER NOT NULL DEFAULT 0,
		schema_json TEXT    NOT NULL,
		updated_at  INTEGER NOT NULL,
		created_at  INTEGER NOT NULL
	);
	CREATE TABLE guardrail_rules (
		id         INTEGER PRIMARY KEY,
		name       TEXT    NOT NULL UNIQUE,
		kind       TEXT    NOT NULL DEFAULT 'all' CHECK (kind IN ('all', 'lxc', 'vm')),
		field      TEXT    NOT NULL,
		op         TEXT    NOT NULL CHECK (op IN ('required', 'starts_with', 'equals', 'lte', 'in')),
		value      TEXT    NOT NULL DEFAULT '',
		action     TEXT    NOT NULL DEFAULT 'warn' CHECK (action IN ('warn', 'block')),
		message    TEXT    NOT NULL DEFAULT '',
		enabled    INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE machine_requests (
		id            INTEGER PRIMARY KEY,
		requested_by  TEXT    NOT NULL,
		target_id     INTEGER NOT NULL DEFAULT 0,
		name          TEXT    NOT NULL,
		kind          TEXT    NOT NULL CHECK (kind IN ('lxc', 'vm')),
		payload_json  TEXT    NOT NULL,
		note          TEXT    NOT NULL DEFAULT '',
		warnings_json TEXT    NOT NULL DEFAULT '[]',
		status        TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
		decision_by   TEXT    NOT NULL DEFAULT '',
		decision_note TEXT    NOT NULL DEFAULT '',
		machine_id    INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL,
		decided_at    INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX idx_machine_requests_status ON machine_requests (status, created_at);`,

	// 36 (OD-47 Stage 9): Custom Terraform Stacks (raw HCL workspaces
	// completely isolated from Blueprint-managed Machines).
	`CREATE TABLE tf_stacks (
		id              INTEGER PRIMARY KEY,
		name            TEXT    NOT NULL UNIQUE,
		title           TEXT    NOT NULL DEFAULT '',
		description     TEXT    NOT NULL DEFAULT '',
		target_id       INTEGER NOT NULL DEFAULT 0,
		hcl_content     TEXT    NOT NULL DEFAULT '',
		last_applied_at INTEGER NOT NULL DEFAULT 0,
		updated_at      INTEGER NOT NULL,
		created_at      INTEGER NOT NULL
	);`,

	// 37 (OD-49 Stage 10): provider-agnostic non-Proxmox targets (Cloudflare, AWS)
	// and provider_kind binding on Custom Terraform Stacks.
	`CREATE TABLE provider_targets (
		id             INTEGER PRIMARY KEY,
		kind           TEXT    NOT NULL CHECK (kind IN ('cloudflare', 'aws')),
		name           TEXT    NOT NULL UNIQUE,
		config_json    TEXT    NOT NULL DEFAULT '',
		discovery_json TEXT    NOT NULL DEFAULT '',
		defaults_json  TEXT    NOT NULL DEFAULT '',
		is_default     INTEGER NOT NULL DEFAULT 0,
		created_at     INTEGER NOT NULL
	);
	ALTER TABLE tf_stacks ADD COLUMN provider_kind TEXT NOT NULL DEFAULT 'proxmox' CHECK (provider_kind IN ('proxmox', 'cloudflare', 'aws'));`,

	// 38 (OD-49 Stage 11): Guided Cloudflare DNS records managed via Terraform
	// in isolated <data>/terraform/cloudflare/<target_id>/ workspaces.
	`CREATE TABLE dns_records (
		id             INTEGER PRIMARY KEY,
		target_id      INTEGER NOT NULL,
		tf_key         TEXT    NOT NULL,
		zone_id        TEXT    NOT NULL,
		zone_name      TEXT    NOT NULL DEFAULT '',
		name           TEXT    NOT NULL,
		type           TEXT    NOT NULL CHECK (type IN ('A', 'AAAA', 'CNAME', 'TXT', 'MX')),
		content        TEXT    NOT NULL,
		ttl            INTEGER NOT NULL DEFAULT 1,
		proxied        INTEGER NOT NULL DEFAULT 0,
		priority       INTEGER NOT NULL DEFAULT 0,
		comment        TEXT    NOT NULL DEFAULT '',
		cf_record_id   TEXT    NOT NULL DEFAULT '',
		applied_spec   TEXT    NOT NULL DEFAULT '',
		applied_at     INTEGER NOT NULL DEFAULT 0,
		pending_delete INTEGER NOT NULL DEFAULT 0,
		created_at     INTEGER NOT NULL,
		updated_at     INTEGER NOT NULL,
		UNIQUE(target_id, tf_key)
	);
	CREATE INDEX idx_dns_records_target ON dns_records (target_id, zone_id);`,

	// 39 (OD-49 Stage 12): Guided AWS EC2 instances managed via Terraform
	// in isolated <data>/terraform/aws/<target_id>/ workspaces.
	`CREATE TABLE aws_ec2 (
		id             INTEGER PRIMARY KEY,
		target_id      INTEGER NOT NULL,
		name           TEXT    NOT NULL,
		instance_type  TEXT    NOT NULL,
		ami            TEXT    NOT NULL,
		ssh_user       TEXT    NOT NULL DEFAULT 'ubuntu',
		vpc_id         TEXT    NOT NULL DEFAULT '',
		subnet_id      TEXT    NOT NULL,
		extra_json     TEXT    NOT NULL DEFAULT '{}',
		instance_id    TEXT    NOT NULL DEFAULT '',
		volume_id      TEXT    NOT NULL DEFAULT '',
		ip_resolved    TEXT    NOT NULL DEFAULT '',
		host_id        INTEGER,
		applied_spec   TEXT    NOT NULL DEFAULT '',
		applied_at     INTEGER NOT NULL DEFAULT 0,
		pending_delete INTEGER NOT NULL DEFAULT 0,
		created_at     INTEGER NOT NULL,
		updated_at     INTEGER NOT NULL,
		UNIQUE(target_id, name)
	);
	CREATE INDEX idx_aws_ec2_target ON aws_ec2 (target_id);`,

	// 40 (OD-51 Stage 13): environment tagging (dev/staging/prod), host/group
	// notes and bastion jump fields, and per-group RBAC scoping (user_group_roles).
	`ALTER TABLE hosts ADD COLUMN environment TEXT NOT NULL DEFAULT 'prod' CHECK (environment IN ('dev','staging','prod'));
	ALTER TABLE hosts ADD COLUMN notes TEXT NOT NULL DEFAULT '';
	ALTER TABLE hosts ADD COLUMN jump_host TEXT NOT NULL DEFAULT '';
	ALTER TABLE hosts ADD COLUMN jump_user TEXT NOT NULL DEFAULT '';
	ALTER TABLE hosts ADD COLUMN jump_port INTEGER NOT NULL DEFAULT 22;
	ALTER TABLE groups ADD COLUMN environment TEXT NOT NULL DEFAULT 'prod' CHECK (environment IN ('dev','staging','prod'));
	ALTER TABLE groups ADD COLUMN notes TEXT NOT NULL DEFAULT '';
	ALTER TABLE tf_stacks ADD COLUMN environment TEXT NOT NULL DEFAULT 'prod' CHECK (environment IN ('dev','staging','prod'));
	CREATE TABLE user_group_roles (
		user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
		role     TEXT NOT NULL CHECK (role IN ('viewer','operator')),
		PRIMARY KEY (user_id, group_id)
	);
	CREATE INDEX idx_user_group_roles_user ON user_group_roles (user_id);`,

	// 41 (OD-52 Stage 14): outbound Telegram linking codes/chats and drift snoozes.
	`CREATE TABLE telegram_links (
		user_id   INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
		chat_id   INTEGER NOT NULL UNIQUE,
		linked_at INTEGER NOT NULL
	);
	CREATE TABLE telegram_codes (
		code_hash  TEXT PRIMARY KEY,
		user_id    INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE drift_snoozes (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		kind       TEXT NOT NULL CHECK (kind IN ('terraform','ansible')),
		target_key TEXT NOT NULL,
		target_id  INTEGER NOT NULL DEFAULT 0,
		reason     TEXT NOT NULL,
		snoozed_by TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		UNIQUE (kind, target_key)
	);
	CREATE INDEX idx_drift_snoozes_expiry ON drift_snoozes (expires_at);`,

	// 42 (OD-53 Stage 15): Cloudflare R2 state backend config & Hybrid GitOps config/sources.
	`CREATE TABLE state_backend_config (
		id           INTEGER PRIMARY KEY CHECK (id = 1),
		enabled      INTEGER NOT NULL DEFAULT 0,
		provider     TEXT NOT NULL DEFAULT 'r2',
		endpoint     TEXT NOT NULL DEFAULT '',
		bucket       TEXT NOT NULL DEFAULT '',
		region       TEXT NOT NULL DEFAULT 'auto',
		prefix       TEXT NOT NULL DEFAULT 'infra-node',
		use_lockfile INTEGER NOT NULL DEFAULT 1,
		migrated_at  INTEGER NOT NULL DEFAULT 0,
		updated_at   INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE git_sync_config (
		id           INTEGER PRIMARY KEY CHECK (id = 1),
		enabled      INTEGER NOT NULL DEFAULT 0,
		repo_url     TEXT NOT NULL DEFAULT '',
		branch       TEXT NOT NULL DEFAULT 'main',
		known_hosts  TEXT NOT NULL DEFAULT '',
		auto_push    INTEGER NOT NULL DEFAULT 1,
		last_commit  TEXT NOT NULL DEFAULT '',
		last_sync_at INTEGER NOT NULL DEFAULT 0,
		last_error   TEXT NOT NULL DEFAULT '',
		updated_at   INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE git_sources (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		name          TEXT NOT NULL UNIQUE,
		kind          TEXT NOT NULL CHECK (kind IN ('playbook','stack')),
		target_name   TEXT NOT NULL,
		provider_kind TEXT NOT NULL DEFAULT 'proxmox',
		target_id     INTEGER NOT NULL DEFAULT 0,
		environment   TEXT NOT NULL DEFAULT 'prod' CHECK (environment IN ('dev','staging','prod')),
		repo_url      TEXT NOT NULL,
		ref           TEXT NOT NULL,
		file_path     TEXT NOT NULL,
		known_hosts   TEXT NOT NULL DEFAULT '',
		last_commit   TEXT NOT NULL DEFAULT '',
		last_sync_at  INTEGER NOT NULL DEFAULT 0,
		last_error    TEXT NOT NULL DEFAULT '',
		created_at    INTEGER NOT NULL,
		updated_at    INTEGER NOT NULL
	);
	CREATE INDEX idx_git_sources_kind ON git_sources (kind);`,

	// 43 (OD-55 Stages 17-18): Persisted runs & permalinks (runs) and scoped CI/CD API tokens (api_tokens).
	`CREATE TABLE runs (
		id                TEXT PRIMARY KEY,
		kind              TEXT NOT NULL,
		action            TEXT NOT NULL,
		target            TEXT NOT NULL,
		target_meta_json  TEXT NOT NULL DEFAULT '{}',
		user_id           INTEGER NOT NULL DEFAULT 0,
		username          TEXT NOT NULL DEFAULT '',
		status            TEXT NOT NULL CHECK (status IN ('running','ok','failed','canceled')),
		dry_run           INTEGER NOT NULL DEFAULT 0,
		tags              TEXT NOT NULL DEFAULT '',
		limit_expr        TEXT NOT NULL DEFAULT '',
		failed_hosts_json TEXT NOT NULL DEFAULT '[]',
		summary           TEXT NOT NULL DEFAULT '',
		log_text          TEXT NOT NULL DEFAULT '',
		started_at        INTEGER NOT NULL,
		finished_at       INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX idx_runs_started ON runs (started_at DESC);
	CREATE INDEX idx_runs_status ON runs (status, started_at DESC);
	CREATE TABLE api_tokens (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		name         TEXT NOT NULL UNIQUE,
		token_hash   TEXT NOT NULL UNIQUE,
		prefix       TEXT NOT NULL,
		scopes       TEXT NOT NULL,
		created_by   TEXT NOT NULL,
		expires_at   INTEGER NOT NULL,
		last_used_at INTEGER NOT NULL DEFAULT 0,
		revoked_at   INTEGER NOT NULL DEFAULT 0,
		created_at   INTEGER NOT NULL
	);
	CREATE INDEX idx_api_tokens_hash ON api_tokens (token_hash);`,
}

// migrate brings the database up to date. It runs every time the dashboard
// opens the database, and does nothing when there is nothing new.
func migrate(db *sql.DB) error {
	var applied int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&applied); err != nil {
		return fmt.Errorf("read the schema version: %w", err)
	}
	if applied > len(migrations) {
		// Going back would run old code against tables it does not know.
		return fmt.Errorf("the database is at schema version %d, but this infra-node only knows %d: it was made by a newer version", applied, len(migrations))
	}

	for i := applied; i < len(migrations); i++ {
		// One transaction per migration: the change and the new version number
		// land together, or neither does.
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		// PRAGMA takes no ? parameters. The number comes from our own loop, not
		// from input.
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %d: %w", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", i+1, err)
		}
	}
	return nil
}
