# infra-node

Self-hosted infrastructure management dashboard in Go backed by **Terraform**, **Ansible**, and **Proxmox VE**. Instead of editing inventories or HCL folders by hand, you manage hosts, groups, template configs, vault entries, and Proxmox LXC containers & QEMU VMs through the UI—the server keeps canonical state in SQLite and generates `ansible/` and `terraform/` files atomically before every run.

```
Browser ──HTTPS + POST SSE──► Caddy ──HTTP──► infra-node (SQLite) ──► terraform / ansible / Go SSH ──► Proxmox VE & Debian/Ubuntu Hosts
```

Ships as a single static `CGO_ENABLED=0` Go binary with an embedded zero-build web UI, running as a hardened non-root systemd service behind Caddy.

## Features

| Area | Capabilities |
|---|---|
| **Overview & scheduler** | Fleet health, config/Proxmox drift summaries with inline diffs and one-click fixes, pending updates and reboots, recent runs, and scheduled background jobs (1 min SSH health, 15 min Terraform drift, nightly Ansible compliance). |
| **Hosts & quick actions** | One-time password SSH enrollment (installs `id_ed25519` + optional `visudo`-checked sudoers, plus an optional `visudo` snippet in manual-key mode for non-root users), TOFU host-key management, live host details (facts, health, listening ports, plus **Open in headnode**, **Ping with Ansible**, and **Ansible facts**), compact collapsible row actions (`Host & Service`, `Ansible`, `Manage`), systemd unit restart & `journalctl` logs, async reboot tracking, and audited admin command execution. |
| **Groups, variables & inheritance** | Simplified **Groups** table (click group name for **Template Config**, inline quick actions, and a collapsible `Hosts (N)` jump menu), group membership, and unified **`Global → Group → Host`** variables (`vault_vars`) where **Group** overrides **Global** and **Host** overrides **Group** and **Global** (blocking reserved `ansible_*`, `im_*`, and `secret_*` names), with an **Inherited** view, one-click **Override**, and optional one-way `ansible-vault` encryption at any scope. |
| **Template Config & configuration** | Thirteen embedded roles across Debian/Ubuntu (`base`, `users`, `ssh_hardening`, `firewall`, `nginx`, `docker`, `node_exporter`) and Proxmox VE hosts (`pve_repo`, `pve_templates`, `pve_storage`, `pve_network`, `pve_backup`, `pve_access`), host-type guardrails (`pve_*` hidden on non-PVE hosts and restricted to detected PVE nodes; hypervisor `firewall`/`docker` warning acknowledgement), dry-run **Preview** (`--check --diff`), streaming **Apply**, and **Check again** idempotency verification. |
| **Patching & rolling runs** | Rolling runs (`serial`, `max_fail_percentage: 0`), rolling `apt` package updates with SSH `apt-get -s upgrade` **Preview first…** (showing exact pending package upgrades), and sequential **Reboot one by one** that halts on the first failed host. |
| **Proxmox & Terraform** | Proxmox VE API discovery (nodes, `rootdir`/`images` storages, bridges, LXC templates, QEMU VM templates, cloud images), multi-blueprint LXC container & QEMU Cloud-Init VM (`clone` / `cloud_image`, VLAN, DNS, `ssh_user`, stack presets) create/resize/start/stop/remove/rebuild (`-replace`) via pinned `bpg/proxmox`, single-use 15-minute reviewed plans with Guardrails & `acknowledged_warnings`, Proxmox guest snapshots (`Snapshots…` list/create/rollback/delete + fail-safe `im-pre-*` pre-change snapshot gate & pruning), automatic post-create host enrollment (using QEMU Guest Agent IP fallback and the machine's `ssh_user`), out-of-band drift detection (`-refresh-only`) with scoped accept/revert, zero-change **Adopt** via `import`, 30-deep state backups with restore preview, read-only **Topology** view (`Node → Machines → Groups → Roles`), and standalone `.zip` `.tf` project export without secrets. |
| **Access, Vault & playbooks** | Managed SSH public key grants with exact **Revoke everywhere**, unified Global **Vault** (`#/vault`) holding both plain global variables (`group_vars/all.yml`) and one-way `ansible-vault` encrypted secrets (also exposed as `secret_<name>` aliases for roles and playbooks), a **Guided Task Builder** (7 curated idempotent task blocks with live YAML preview, automatic `no_log: true` on secrets, handler generation, and Guardrails enforcement), raw YAML playbooks with `--syntax-check`, explicit `acknowledged_warnings` confirmation on risky runs, inline Run/Edit actions, and portable `.zip` Ansible bundle export (redacting scoped encrypted variables into `*.yml.example` placeholders). |
| **Code page & show-command mode** | Dedicated admin-only **Code** page (`#/code`) with collapsible Ansible & Terraform sections (`Expand all` / `Collapse all`), copyable generated files, and full `.zip` bundle exports (alongside per-playbook and per-machine `.zip` exports), plus a **Show commands** toggle in **Settings** displaying the exact CLI commands behind actions. |
| **Users, roles & audit log** | Three-tier RBAC (`viewer < operator < admin`), separated `Admin` sidebar section (`Users`, `Groups`, `Access`, `Vault`, `Playbooks`, `Code`, `Audit log`, `Settings`), mandatory RFC 6238 TOTP two-factor authentication for all accounts (first-login enrollment, self-service & admin/CLI OTP reset), self-service password/session management, and admin-only SQLite **Audit log** (`#/audit`). |

## Roles

| Role | Permissions |
|---|---|
| **viewer** | Read-only access to Overview (summary without audit activity), Hosts, Machines, and host Details. |
| **operator** | All `viewer` permissions plus host quick actions (check, restart service, logs, reboot), Ansible ping/facts, Preview/Apply/Check again, rolling package updates & reboots, drift/compliance checks, and Proxmox Start/Stop + manual snapshots. |
| **admin** | All `operator` permissions plus host enrollment/edit/remove/arbitrary command, Groups & Template Config management, Access, Vault & scoped encrypted variables, Playbooks (Task Builder, raw YAML, and `.zip` export), the **Code** page (`/api/code`), Audit log, Proxmox settings, machine create/resize/rebuild/adopt/remove/backup restore, and Users. |

Permissions are enforced centrally in `internal/web/permissions.go` (`can(user, action)`) and verified across the route table by automated tests. Self-demotion, self-disable, and removing the last active admin are blocked atomically in SQL.

## Security Model

- **Default-deny auth, mandatory TOTP & sessions**: Every `/api/*` route except `POST /api/login` requires a valid session. Passwords use `bcrypt` (10–72 bytes), and every user must enroll RFC 6238 TOTP (6-digit HMAC-SHA1, 30s period, ±1 step window, atomic replay rejection) on first login before receiving a session cookie; OTP status is never revealed before password verification. Session cookies are `HttpOnly`, `Secure`, and `SameSite=Strict` storing 256-bit random tokens hashed with SHA-256 (7-day fixed lifetime). Login and OTP failures are rate-limited with bounded memory tracking, and `/api/login` sends `Cache-Control: no-store`.
- **CSRF & CSP**: All mutations use `POST` and require same-origin `Sec-Fetch-Site` and matching `Origin` (host and scheme). Embedded assets use strict DOM construction (no `innerHTML`) and a strict `Content-Security-Policy`.
- **Write-only secrets & scrubbing**:
  - Host enrollment passwords are used once to install the SSH key and discarded immediately.
  - Vault secrets are piped to `ansible-vault` over stdin and stored only as ciphertext; vault password lives in `<data>/secrets/vault_password` (`0600`).
  - Proxmox API token secrets live only in `<data>/secrets/proxmox.tfvars.json` (`0600`), endpoints require `https://`, and changing the endpoint requires re-entering the token secret.
  - Streaming SSE output and logs pass through a line-buffered secret scrubber.
- **SSH & command safety**: Control-plane `id_ed25519` (`0600`) and shared OpenSSH `known_hosts` (`0600`) enforce strict host-key checking for both Go SSH and Ansible. Local CLIs (`terraform`, `ansible*`) always receive discrete argv slices (never `sh -c`), remote SSH arguments are validated and shell-quoted, and custom playbooks reject control-plane execution (`local_action`, `delegate_to: localhost`, `connection: local`, `lookup`/`query` file/env/pipe calls, `vars_files`, `add_host`).
- **Hardened service**: Runs as dedicated non-root user `infra-node` (`StateDirectoryMode=0700`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`).

## Quick Start

### Local development

Requirements: Go 1.27+ (`CGO_ENABLED=0` supported). For running Ansible/Terraform locally, install `ansible`, `terraform`, and `openssh-client` on Linux (the dashboard UI and API run on any OS).

```sh
go vet ./...
go test ./...
go run ./cmd/infra-node user create --admin -data ./data admin
go run ./cmd/infra-node serve -data ./data -listen 127.0.0.1:8095
```

Open `http://127.0.0.1:8095` and sign in (browsers accept `Secure` cookies on `127.0.0.1` and `localhost`).

### CLI commands

```sh
infra-node serve [-data DIR] [-listen ADDR]         # defaults: /var/lib/infra-node, 127.0.0.1:8095
infra-node service install [-listen ADDR]           # install and start systemd unit (Linux, root)
infra-node service uninstall                        # stop and remove systemd unit
infra-node user create --admin [-data DIR] <name>   # create initial admin (run as service user on VPS)
infra-node user totp-reset [-data DIR] <name>       # reset a user's TOTP authenticator and revoke sessions
infra-node version
```

### VPS deployment

Deploy behind Caddy for automatic HTTPS using `start.sh` (`sudo sh start.sh`, `sudo sh start.sh admin`, `sudo sh start.sh caddy infra.example.com`). See [docs/deploy.md](docs/deploy.md) for prerequisites, firewall rules, and upgrades.

### CI/CD auto-deploy (`deploy-wrapper`)

GitHub Actions (`.github/workflows/release.yml` → `deploy.yml`) builds a static binary on `v*.*.*` tags, uploads it to a temporary staging folder via SSH as a restricted `deployer` user, and invokes `/usr/local/sbin/deploy-service` for SHA-256 verification, atomic swap, systemd restart, healthcheck, and automatic rollback.

1. Install the root-owned deploy wrapper from [scripts/deploy-service.sh](scripts/deploy-service.sh):
   ```sh
   sudo sh start.sh deploy-wrapper
   ```
2. Create the restricted `deployer` user with SSH key auth and allow only the wrapper in `/etc/sudoers.d/deployer`:
   ```sh
   sudo useradd --create-home --shell /bin/bash deployer
   sudo passwd -l deployer
   # Add your CI public key to /home/deployer/.ssh/authorized_keys (0600)
   echo 'deployer ALL=(root) NOPASSWD: /usr/local/sbin/deploy-service *' | sudo tee /etc/sudoers.d/deployer
   sudo chmod 0440 /etc/sudoers.d/deployer && sudo visudo -cf /etc/sudoers.d/deployer
   ```
3. Configure GitHub Secrets (`VPS_HOST`, `VPS_PORT`, `VPS_USER=deployer`, `HEALTH_PORT=8095`, `VPS_SSH_KEY`, `VPS_KNOWN_HOSTS`). Keep wrapper installation restricted to a human sudo admin—never allow `deployer` to overwrite `/usr/local/sbin/deploy-service`.

## Project Layout & Stack

```
cmd/infra-node/      CLI entrypoint, systemd installer, listen validation, tty password reader
internal/store/      SQLite DB (19 tables, 33 migrations) for users, sessions, hosts, template configs, vault_vars, playbooks, machines, history
internal/web/        HTTP handlers, RBAC permissions, auth, rate limiter, POST SSE streaming, background monitor
internal/remote/     Go SSH client, TOFU known_hosts, enrollment, health probes, apt upgrade preview, quick actions, SSH test server
internal/ansible/    Atomic inventory/playbook/vars generator, 13 embedded roles (guest + pve_*), Task Builder, .zip exporter, vault, guardrails
internal/tf/         Proxmox VE HTTPS client, multi-blueprint HCL/tfvars generator, plan/state JSON parser, .zip exporter, runner
internal/run/        Subprocess runner with ANSI stripping and bounded stream timeouts
web/static/          Embedded vanilla JS/CSS SPA (`app.js`, `builder.js`, `blueprints.js`, `snapshots.js`, no build step)
docs/                Deployment guide (docs/deploy.md), roadmap (docs/roadmap.md), and QA checklist (docs/testing-checklist.md)
```

**Tech stack**: Go standard library first, `golang.org/x/crypto` (SSH + bcrypt), `modernc.org/sqlite` (pure-Go SQLite, WAL mode), and zero-build vanilla JS/CSS embedded via `//go:embed`.
