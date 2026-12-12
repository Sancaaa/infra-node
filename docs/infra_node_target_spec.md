# `infra-node` Target Architecture & Operational Specification (Post-Stage 18)

> **Purpose:** Blueprint specification for AI-assisted implementation (Antigravity) and long-term maintenance of `infra-node` as a Senior DevOps daily-driver control plane running on a **single Linux VPS**.
> **Baseline:** Builds on existing Stages 1–12 (`OD-06` through `OD-49`, see `docs/roadmap.md`) and specifies target state through **Stages 13–18 (`OD-51` through `OD-55`, SQLite migrations `#40–#43`)**.
>
> *(The draft said "`OD-1` through `OD-49`, migration `#39`". In this repository the last migration in the roadmap is `#39` (Stage 12, OD-49), and the decisions are OD-06 onwards; corrected here to match `docs/roadmap.md`.)*

## 1. Architectural Principles & Hard Constraints

| Dimension | Target Specification |
| :--- | :--- |
| **Control-Plane Footprint** | Single Linux VPS (`systemd`, non-root user `infra-node`, `127.0.0.1:8095` behind Caddy HTTPS). Zero second control-plane machine required. |
| **Binary & Dependencies** | Single static Go binary (`CGO_ENABLED=0`), strictly **6 Go module families** (`x/crypto`, `modernc.org/sqlite`, `yaml.v3`, `hcl/v2`, modular `aws-sdk-go-v2` [`config`, `credentials`, `service/sts`, `service/ec2`, `service/s3`], and `filippo.io/age`). Zero Node/npm runtime; zero `go-git` or `cloudflare-go`. |
| **Frontend** | Zero-build Vanilla JS/CSS embedded via `//go:embed` (`web/static/`). Strict CSP (`default-src 'self'`), zero `innerHTML`, pure DOM construction, POST SSE for live log streaming. |
| **Source of Truth** | Hybrid: SQLite (WAL mode) is canonical for Hosts, Groups, Vars, Vault, Targets, RBAC, and Runs; Private GitHub Repo is the outbound audit mirror and inbound code source for Custom Playbooks & Custom TF Stacks. |
| **Concurrency** | Per-target (`host_id` set) locking + global worker semaphore (default cap `3`) replacing global `ansibleMu`. |
| **Security Posture** | Default-deny auth, bcrypt + mandatory RFC 6238 TOTP, group/environment-scoped RBAC, typed confirmation on `prod` / destructive TF plans, write-only `0600` secrets, universal SSE/log secret scrubber, AST guardrails for both YAML and HCL. |

## 2. Terraform Target Specification

### 2.1 Multi-Provider Coverage & Workspace Isolation

Every provider target and custom stack operates in an isolated workspace directory under `<data>/terraform/` with shared `TF_PLUGIN_CACHE_DIR`:

| Provider / Mode | Workspace Path | Engine / Auth | Guardrails |
| :--- | :--- | :--- | :--- |
| **Proxmox VE (Guided)** | `terraform/proxmox/<target_id>/` | `bpg/proxmox`, `for_each = var.machines`, HTTPS-only API | Pre-change snapshot (`im-pre-*`), single-use plan (15m TTL), Adopt, typed confirmation on `destroy`/`replace` or `prod`. |
| **Cloudflare DNS (Guided)** | `terraform/cloudflare/<target_id>/` | `cloudflare/cloudflare` v5.x, `CLOUDFLARE_API_TOKEN` env (`0600` secret) | Conflict check, apex/SSH proxy warning, Host/Machine IP picker, Drift (`-refresh-only`), Adopt. |
| **AWS EC2 (Guided)** | `terraform/aws/<target_id>/` | `hashicorp/aws` v5.x + `aws-sdk-go-v2` discovery, env-injected creds | `allowed_instance_types`, `max_ebs_gb`, `0.0.0.0/0` sensitive-port block, billing warning, auto-enroll to Hosts. |
| **Custom TF Stacks** | `terraform/stacks/<stack_id>/` | Inline HCL or **Inbound Git Sync** (pinned branch/tag/SHA) | `hcl/v2` AST (`hclsyntax.VisitAll`): blocks `provisioner`, `provider`, `terraform`, `module`, host FS functions, `local_*`/`external_*`; enforces provider resource prefix (`proxmox_*`, `cloudflare_*`, `aws_*`). |

### 2.2 Cloudflare R2 Remote State Backend (`backend "s3"`)

- **Why:** Eliminates local-disk `terraform.tfstate` SPOF on the single VPS while keeping state locking active.
- **Generated `backend.tf` per workspace:**
  - Uses Terraform `>= 1.10` native S3 lockfile (`use_lockfile = true`, zero DynamoDB required).
  - Distinct state key per workspace: `<prefix>/<provider_kind>/<target_or_stack_id>/terraform.tfstate`.
  - Custom R2 endpoint (`https://<account_id>.r2.cloudflarestorage.com`), `region = "auto"`, `skip_credentials_validation = true`, `skip_region_validation = true`, `skip_requesting_account_id = true`, `skip_metadata_api_check = true`, `use_path_style = true`.
- **Native R2 Connectivity & Backup Client (`aws-sdk-go-v2/service/s3` + `filippo.io/age`):**
  - `Test R2 Connection` validates bucket reachability and credentials directly via `service/s3` (`HeadBucket`) without spawning `rclone` or `awscli`.
  - `infra-node backup` snapshots SQLite via `VACUUM INTO`, bundles `keys/` + `secrets/`, encrypts natively with `filippo.io/age`, and uploads directly to Cloudflare R2 via `service/s3` (`PutObject`).
- **Credential Isolation:** R2 credentials live in `<data>/secrets/r2-backend.json` (`0600`) and are passed to Terraform via an ephemeral `0600` `-backend-config` file generated per run and removed on exit—preventing any collision with `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` used by AWS EC2 targets.
- **Migration Safety:** Guided UI action snapshots the existing local state into the 30-deep local backup ring before executing `terraform init -migrate-state -force-copy`.

### 2.3 Plan Visualization & Drift Lifecycle

- **Plan Highlighting:** `internal/tf/plan.go` classifies every resource action into four explicit buckets rendered in the UI: `Add` (green), `Change` (amber), **`Replace` (high-visibility red badge)**, and `Destroy` (red).
- **Execution Gate:** Any plan with `Replace > 0` or `Destroy > 0` or belonging to `environment = 'prod'` requires **typed confirmation** (exact target/stack name) verified server-side.
- **Drift Loop:** 15-minute `-refresh-only` scheduler detects drift → triggers Telegram alert (if not snoozed) → operator chooses **Reconcile (Plan & Apply)**, **Adopt**, or **Snooze (with reason & expiry)**.

## 3. Ansible Target Specification

### 3.1 Inventory, Variables & Workspace Generation (`internal/ansible/generate.go`)

- Atomically renders `ansible.cfg`, `inventory.ini`, `site.yml`, `patch.yml`, `access.yml`, `group_vars/`, `host_vars/`, embedded `roles/`, and `custom/<name>.yml` before execution.
- 3-tier variable inheritance (`Global → Group → Host`) with YAML 1.1 *Norway Problem* quoting and reserved prefix blocks (`ansible_*`, `im_*`, `secret_*`).
- Emits `ansible_ssh_common_args='-o ProxyJump=<jump_user>@<jump_host>:<jump_port>'` automatically for hosts configured with a bastion.

### 3.2 Task Builder v2 (`BuilderVersion = 2`)

Designed so junior/operator users stay inside safe guardrails while senior engineers can scaffold production-grade playbooks quickly:

- **Play-Level Controls:** `name`, `hosts`, `description`, `become` (default `true`), `serial` (e.g., `1`, `25%`), `max_fail_percentage`, and `gather_facts` (bool).
- **Per-Task Collapsible *Advanced* Controls (all 11 tasks):** `tags` (list), `when` (conditional expression), `become_user` (optional), `ignore_errors` (bool).
- **11 Curated Tasks (`TaskCatalog`):**
  1. `apt_packages` (`ansible.builtin.apt`) — cache valid time + package list.
  2. `copy_file` (`ansible.builtin.copy`) — **`validate` command** (e.g., `nginx -t -c %s`), **`backup: true`**, secret interpolation (`auto no_log: true`), and handler mode (**`reloaded`** vs `restarted` + `daemon_reload`).
  3. `systemd_service` (`ansible.builtin.systemd`) — state, enabled, `daemon_reload`.
  4. `ufw_rule` (`community.general.ufw`) — port/range/CIDR + `public_sensitive_port` warning.
  5. `docker_compose` — directory, `compose.yml`, `.env` (`0600`), optional `pull`, `up/restart/down` with accurate `.stderr` `changed_when`.
  6. `cron_job` (`ansible.builtin.cron`) — schedule and user.
  7. `controlled_shell` (`ansible.builtin.shell`) — mandatory `creates` or `changed_when` + non-blocking warning.
  8. `http_healthcheck` (`ansible.builtin.uri`) — URL, expected `status_code`, `retries`, `delay`, `until` (post-deploy readiness check).
  9. `file_path` (`ansible.builtin.file`) — directory, symlink, absent, owner/group/mode.
  10. `line_in_file` (`ansible.builtin.lineinfile`) — `path`, `regexp`, `line`, `backup: true`.
  11. `download_file` (`ansible.builtin.get_url`) — `url`, `dest`, optional `checksum`, `mode`.

### 3.3 First-Class Raw YAML Editor & Guardrails (`playbook_check.go`)

- **Live Feedback:** Debounced AST guardrail + YAML syntax check directly inside the Raw YAML editor, plus **"Insert Task Snippet"** powered by `TaskCatalog`.
- **Control-Plane Protection (Always Blocked):** `local_action`, `connection: local` or dynamic Jinja connection, `delegate_to: localhost`/`127.x`/`0.0.0.0`/`::1`, `lookup`/`query`/`q`, `add_host`, and SSH/transport variable overrides.
- **Git-Synced Repo Allowance:** Playbooks synced from Inbound GitOps may use relative `include_vars` and `ansible.builtin.template` (`.j2`), strictly validated to resolve inside the synced repository directory (zero absolute paths, zero `..`, zero symlink escapes).

### 3.4 Execution, Dry-Run & Recovery

- **1-Click Dry Run (`--check --diff`):** Streams Ansible's native unified diff output and renders colored `+`/`-` config diffs in Vanilla JS without mutating target hosts.
- **Targeted Execution:** Dynamic `--limit` by environment/group/host + `--tags` filtering.
- **Retry Failed Hosts:** Persisted `runs.failed_hosts_json` enables 1-click re-execution limited strictly to hosts that failed in a rolling run or patch wave.

## 4. Third-Party Integrations Specification

| Integration | Direction & Protocol | Auth / Secret Storage | Role in `infra-node` |
| :--- | :--- | :--- | :--- |
| **Proxmox VE** | Outbound HTTPS (`stdlib net/http` + `bpg/proxmox`) | API Token in `secrets/proxmox-*.tfvars.json` (`0600`) | LXC/QEMU VM lifecycle, snapshots, Adopt, auto-enroll. |
| **Cloudflare DNS** | Outbound HTTPS (`stdlib net/http` + `cloudflare/cloudflare`) | API Token in `secrets/cloudflare-<id>.secret` (`0600`) | Zone/Record discovery, Guided DNS, Custom DNS Stacks. |
| **Cloudflare R2** | Outbound HTTPS S3 API (Terraform `backend "s3"` + `aws-sdk-go-v2/service/s3` + optional Litestream) | R2 Access/Secret Key in `secrets/r2-backend.json` (`0600`) | Remote Terraform state + lockfiles + native `filippo.io/age`-encrypted SQLite/secrets DR backup. |
| **AWS EC2** | Outbound HTTPS (`aws-sdk-go-v2` + `hashicorp/aws`) | IAM Key/Secret in `secrets/aws-<id>.json` (`0600`, env-injected) | VPC/Subnet/SG/AMI discovery, Guided EC2, EBS snapshots, Custom AWS Stacks. |
| **Private GitHub Repo + Actions** | Outbound SSH (`git push` / `git pull`) + Inbound HTTPS (`Bearer` API Token) | SSH Deploy Key in `secrets/git_deploy_key` (`0600`); SHA-256-hashed `api_tokens` | **Outbound:** Auto-commit audit mirror of redacted IaC triggering CI lint/scan (`ansible-lint`, `tflint`, `trivy`). **Inbound:** Pull pinned Custom Stacks/Playbooks; CI triggers sync/run via scoped API token. |
| **Telegram Bot API** | Outbound HTTPS only (`stdlib net/http`, `getUpdates` 30s long polling) | Dedicated Bot Token in `secrets/telegram-token` (`0600`, separate from `headnode`) | Real-time IaC alerts (drift, failed runs/patches, SSH down/recover) filtered by user RBAC; `/start <code>` private linking. |
| **`headnode` (Companion)** | Browser deep-links (`Open in headnode ↗`, `#/hosts?q=`) | Independent auth & shared Caddy reverse proxy on same VPS | Runtime host telemetry, runtime alerts, and Web Terminal remain in `headnode`; `infra-node` stays focused on IaC control-plane. |

## 5. Operations, Reachability & Network Topology (Single VPS)

### 5.1 Control-Plane Exposure & Inbound Reachability

- `infra-node` binds **only** to `127.0.0.1:8095` under a hardened `systemd` unit (`User=infra-node`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`, `StateDirectoryMode=0700`).
- **Caddy** terminates TLS (HTTPS + HSTS) on the VPS and proxies to `127.0.0.1:8095` (sharing one Caddy instance if `headnode` runs on the same VPS).
- **Zero inbound webhook ports** are needed for Telegram (outbound long-polling) or GitHub Pull (outbound `git pull`).
- **CI/CD Inbound Reachability:** GitHub Actions calls scoped endpoints (`POST /api/git/sync`, `POST /api/playbooks/<name>/run`, `GET /api/inventory`) over Caddy HTTPS using `Authorization: Bearer <scoped_token>`. Optionally restrict Caddy `/api/` CI routes by IP/Cloudflare Access/Tailscale Funnel if tighter perimeter control is desired.

### 5.2 Outbound Reachability to Managed Hosts

1. **Direct SSH / Overlay Mesh (Tailscale / WireGuard):** Standard reachability for VPS, homelab, and Tailscale-connected nodes via `golang.org/x/crypto/ssh` with TOFU `known_hosts` verification and `id_ed25519` key auth.
2. **Private-Subnet Hosts via Bastion (`ProxyJump`):** Hosts in private Proxmox VLANs or AWS private subnets configure `jump_host`, `jump_user`, and `jump_port`. Both `internal/remote` (health probes, enrollment, quick actions) and `ansible-playbook` (`ProxyJump`) traverse the bastion automatically without exposing public port 22 on target nodes.
3. **Operator Terminal Handoff:** Host Details provides **Copy SSH Command** (pre-filled with `-p`, `-J`, and username) alongside **Open in headnode ↗**.

### 5.3 Single-VPS Disaster Recovery (RPO / RTO Target)

- **What is protected:**
  - **Terraform State:** Lives remotely in Cloudflare R2 (zero loss if VPS dies).
  - **SQLite Database + Secrets/Keys:** Snapshotted via `infra-node backup`, encrypted natively with `filippo.io/age`, and uploaded directly to Cloudflare R2 via `service/s3` (plus optional Litestream continuous WAL replication to R2). The `age` private key / passphrase is stored offline in the operator's password manager.
  - **IaC Code History:** Mirrored in Private GitHub Repo on every change.
- **Recovery Procedure (Target RTO < 15 minutes):**
  1. Provision a fresh Debian/Ubuntu VPS and run `start.sh` + `start.sh tools` + `start.sh caddy <domain>`.
  2. Download the latest encrypted backup from R2 (via `infra-node restore` or `service/s3`) and decrypt with the offline `age` identity into `/var/lib/infra-node` (`0700`/`0600`).
  3. Start `infra-node.service`; run `terraform init` against R2 remote state and verify SSH health probes.

## 6. SQLite Schema Additions Summary (Migrations `#40–#43`)

| Migration | Stage / OD | Tables / Columns Added |
| :--- | :--- | :--- |
| **`#40`** | Stage 13 / OD-51 | `hosts`/`groups`/`tf_stacks`: `environment`; `hosts`/`groups`: `notes`; `hosts`: `jump_host`, `jump_user`, `jump_port`; new table `user_group_roles`. |
| **`#41`** | Stage 14 / OD-52 | New tables `telegram_links`, `telegram_codes`, `drift_snoozes`. |
| **`#42`** | Stage 15 / OD-53 | New tables `state_backend_config`, `git_sync_config`, `git_sources`. |
| **`#43`** | Stages 17–18 / OD-55 | New tables `runs` (persisted logs, `failed_hosts_json`, permalinks), `api_tokens` (SHA-256 hashed scoped CI/CD tokens). |

## 7. Implementation Guardrails for Agent (Antigravity)

1. **One stage = small verifiable PRs**, each passing `CGO_ENABLED=0 go build ./...`, `go test -race ./...`, `go vet ./...`, and clean forward migration from `#39`.
2. **Never break CSP or zero-build:** zero `innerHTML`, zero inline `<script>`, zero `npm`/bundler additions in `web/static/`.
3. **Secret hygiene invariant:** every new credential (`telegram-token`, `r2-backend.json`, `git_deploy_key`, `api_tokens`) must be stored write-only (`0600` file or SHA-256 hash), never returned in `GET` responses, and registered in `streamSecrets()`.
4. **Preserve backward compatibility:** existing `proxmox_targets`, `provider_targets`, `builder_json` (v1), and `history` records must continue working with zero manual DB edits.
