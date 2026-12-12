# infra-node — Roadmap (v2: hosts first)

This replaces the first two versions (plan `plans/03-infra-manager.md`, OD-04). Those were a Terraform/Ansible **command runner**: you gave it folders, wrote the `.tf` files, inventory and playbooks yourself, and it ran them. The owner's verdict: "a tutorial page, but fancy". The decision behind this roadmap is **OD-06** in `otherDashboard/decisions.md` (later renamed from `infra-manager` to `infra-node` per **OD-24** and `cmd/infra-node` in **OD-45**).

Each milestone is a **vertical slice**: it ends with a demo that runs end to end. Work through them in order. Don't start the next milestone until the owner has checked every done criterion of the current one.

**Status: IM0 to IM9, Guided IaC Generator & Guardrails (OD-43 Stages 0–3), Proxmox Resilience & Host Configuration (Stages 4–5), Ansible UX, Scoped Vault & Code Page (OD-45), Multi-Target Proxmox, Guided Blueprints & Mini Foundry (OD-46 Stages 6–8), Provider-Agnostic Provisioning Sub-Tabs & Custom Terraform Stacks (OD-47 Stage 9), and Multi-Provider Expansion (`hcl/v2`, Cloudflare DNS & AWS EC2 — OD-49 Stages 10–12) are implemented (awaiting owner verification of Stages 6–12). Stages 13–18 (OD-51 to OD-55: operational maturity, R2 resilience, hybrid GitOps and daily-driver QoL) are planned, not started; the target architecture for them is `docs/infra_node_target_spec.md`.**

---

## The idea

You manage **hosts**, not folders and files. Adding a host is a form: address, user, password. Configuring it is ticking what it should have (**Template Config**). Creating a container or VM on Proxmox is a form too. Terraform and Ansible do the work underneath. The dashboard writes their files from its own data, runs them, and shows the result in plain words. You never pick a folder or pass a path.

For learning, nothing is hidden. Admins can open **Code** (`#/code`) to inspect all generated Ansible and Terraform files and download full `.zip` bundles without secrets, and can also export single playbooks or machines from **Playbooks** and **Machines**. The **Show commands** switch (off by default) shows the command behind an action, in its confirm dialog and on the first line of its log.

## Where it runs

On a **VPS** (Linux), as a systemd service (`infra-node`), behind Caddy for HTTPS. `terraform` and `ansible` are installed on the same VPS. The VPS can reach the Proxmox API and the hosts over SSH.

Because it holds an SSH key that opens every managed host, and the Proxmox API token, **login comes before anything else** (IM1). It listens on `127.0.0.1` and Caddy is the only door.

## How it works inside

```
                 browser
                    │  HTTPS (Caddy) + login
┌───────────────────▼──────────────────────────────────┐
│ infra-node  (one Go binary, systemd)                 │
│                                                      │
│  Data: the truth            /var/lib/infra-node 0700 │
│    database      users, sessions, hosts, groups,     │
│                  template configs, vault_vars,       │
│                  playbooks, machines, history        │
│    keys/         the dashboard's SSH key, known_hosts│
│    secrets/      vault password, Proxmox token  0600 │
│                                                      │
│  Generated workspaces (rebuilt from the data)        │
│    ansible/      inventory, ansible.cfg, group_vars, │
│                  host_vars, roles, site.yml          │
│    terraform/    main.tf, machines.auto.tfvars.json  │
│                                                      │
│  Engines                                             │
│    Go SSH     → hosts: add, status, apt preview, ops │
│    ansible    → hosts: configure (template configs)  │
│    terraform  → Proxmox: create / change / destroy   │
└──────────────────────────────────────────────────────┘
```

Every change follows the same loop:

1. A click changes the data.
2. The files are generated again.
3. The tool runs in preview mode (`--check --diff`, `terraform plan`).
4. You read the result in plain words and confirm.
5. It applies the change.
6. The change goes to History.

**Terraform without an HCL parser.** The dashboard writes `main.tf` once, with `for_each = var.machines`. After that it only edits `machines.auto.tfvars.json`, which Terraform reads on its own, using Go's `encoding/json`. Ansible is generated from the database, so no INI or YAML ever has to be read back.

## Roles

| Role | Can |
|---|---|
| **viewer** | See Overview (summary without audit activity), Hosts, status, details, and Machines. Change nothing. |
| **operator** | Everything a viewer can, plus the fixed quick actions (restart a service, read logs, update packages, reboot), Ansible ping/facts, Preview and Apply of profiles, drift/compliance checks, and Start/Stop of machines. |
| **admin** | Everything, plus: add and remove hosts, run any command, manage Groups/Template Configs/variables, Access, Vault, Playbooks (Task Builder, raw YAML, and portable `.zip` export), the **Code** page (`/api/code`), Audit log, create/resize/rebuild/adopt/remove machines, manage Proxmox settings and users. |

One `can(user, action)` function on the server decides. The browser only hides buttons.

## Rules for every agent (on top of `plans/README.md`)

- Work only in `otherDashboard/infra-node/`, and on the active milestone only. Decisions go to `otherDashboard/decisions.md` (the next free `OD-xx`, or an update of OD-06). Never edit headnode files.
- Read headnode's `CLAUDE.md`, `docs/principles.md` and `docs/design.md` as the style guide only.
- Do not run `go`, `git` or other terminal commands. End each milestone with the exact commands for the owner, and what they should print.
- **Exception to `plans/README.md`:** this app is **not** a no-login lab tool. Every `/api/*` route except login checks the session and the role. Every change checks `Origin` and `Sec-Fetch-Site` (`security.go`).
- **Remote commands go through a shell.** SSH `exec` hands one string to the remote shell, so "arguments separate" cannot be enforced there. Every value that goes into a remote command is first checked against a strict pattern (service names, package names, paths), then quoted with one tested `shellQuote` function. Only **Run a command** (admin) sends free text, and it is audited word for word.
- Locally, never `sh -c` with input. `terraform` and `ansible` get separate arguments.
- A secret (a password typed in Add host, the Proxmox token, vault values) is never written to the database, a log, History or an API answer. Tests check this.
- Commands are off by default (OD-04's redesign stays): no "Ran" blocks under every table.

## Dependencies (approved by the owner, 2026-11-22 / 2026-12-05 / 2026-12-10 / 2026-12-13)

1. **`golang.org/x/crypto`** for SSH (`ssh`) and password hashing (`bcrypt`). k3s manager (OD-01) and headnode already use it.
2. **`modernc.org/sqlite`** for storage. It is pure Go, so no cgo is needed, and headnode uses the same one. Users, sessions, hosts, groups, History and writes from several requests at once are what a database is for. JSON files with one mutex were the rejected alternative.
3. **`gopkg.in/yaml.v3`** (approved 2026-12-05, OD-44) for AST-based Ansible playbook guardrails (`yaml.Node`), shell/raw module detection, and deterministic YAML rendering (`Task Builder`, `vars`, `!vault`) without regex/string fragility.
4. **`github.com/hashicorp/hcl/v2`** (approved 2026-12-10, OD-49) for AST-based Terraform HCL guardrails (`hclsyntax`) and formatting (`hclwrite`) on Custom Terraform Stacks — closing string/heredoc template-interpolation bypasses (`${file(...)}`) and enforcing provider-scoped resource rules across Proxmox, Cloudflare, and AWS.
5. **`github.com/aws/aws-sdk-go-v2`** — modular sub-packages only (`config`, `credentials`, `service/sts`, `service/ec2`, approved 2026-12-10, OD-49; plus `service/s3`, approved 2026-12-13, OD-53) for AWS SigV4 authentication, EC2 XML API discovery/lifecycle, pagination and retries, and native Cloudflare R2 bucket checks (`HeadBucket`) and backup uploads/downloads (`PutObject`/`GetObject`/`ListObjectsV2`) without `rclone` or `awscli`. *(Cloudflare DNS remains on stdlib `net/http` JSON without `cloudflare-go`.)*
6. **`filippo.io/age`** (approved 2026-12-13, OD-53) — pure-Go authenticated encryption for `infra-node backup` archives (SQLite snapshot + `keys/` + `secrets/`) before they go to Cloudflare R2.

Nothing else without a new approval.

**External binaries on the VPS** (checked by `start.sh tools`): `terraform` (**`>= 1.10`** for the native S3/R2 lockfile, OD-53), `ansible` / `ansible-playbook` / `ansible-vault`, `openssh-client`, `git`, and `caddy`. Optional: `litestream`, for continuous SQLite WAL replication to R2.

---

## IM0 — Foundation reset
- [x] The two dependencies approved (`x/crypto`, `modernc.org/sqlite`) and recorded in OD-06
- [x] `go.mod` with those two, the database opened at `<data>/infra-manager.db`, and the tables created by simple numbered migrations (`internal/store`; one table, `settings`, see OD-07)
- [x] Keep only what still fits:
  - `internal/run`: ANSI strip, and the command in typed form for Show commands
  - `internal/web/sse.go` and `security.go`
  - `tf/plan.go`: reading `show -json`
  - `tf/explain.go` and `ansible/explain.go`
  - `ansible/parse.go`: the recap
- [x] Delete the rest: the folder flags, the Lab, Make inventory from outputs, the `.tf` lint, the old pages and `NextStep`
- [x] `infra-manager serve -data /var/lib/infra-manager -listen 127.0.0.1:8095`. The data directory is created `0700`, and an existing one with looser permissions gets a warning
- [x] `infra-manager service install|uninstall`: a systemd unit running as its own user `infra-manager`, not root
- [x] An empty page in headnode's style: sidebar, logo, "No hosts yet"
- [x] `docs/deploy.md`: VPS, Caddy with HTTPS, installing `ansible` and `terraform`

**Done when:** on a fresh VPS, `infra-manager service install` starts the service, `https://infra.<your domain>` shows the empty page through Caddy, `/var/lib/infra-manager` is `drwx------`, and `go test ./...` passes.

## IM1 — Login, users, roles, History
- [x] `infra-manager user create --admin <name>`: the first user, created from the CLI, with the password asked on the terminal
- [x] Login and logout. Cookie session: `HttpOnly`, `Secure`, `SameSite=Strict`. Passwords hashed with bcrypt. A login rate limit
- [x] Every `/api/*` checks the session. Every change checks the role with `can()` and the Origin
- [x] **Users** page (admin):
  - create a user with a role
  - change a user's role
  - reset a password (ends that user's sessions)
  - disable or enable a user
- [x] Guards: nobody can disable or demote themselves, and the last enabled admin cannot be disabled or demoted
- [x] **Profile**: change your own password (ends your other sessions), see your sessions, sign out everywhere else
- [x] **History** page: who, what, which host or machine, the result, and when. Every change from here on lands there, refused ones included

**Done when:**
- Without login, every `/api/*` answers 401.
- A viewer gets 403 on every change.
- Disabling a user logs them out at once.
- The last admin cannot remove their own admin role.
- Each of these appears in History.

## IM2 — Add a host
- [x] On first start the dashboard generates its own SSH key (ed25519), `keys/id_ed25519`, mode `0600`. Settings shows the public key with a Copy button
- [x] **Add host** dialog: name, address, port (22), user, and one of:
  - **Password (used once):** the dashboard logs in with it, adds its public key to `~/.ssh/authorized_keys` (once, never twice), checks that key login works, then forgets the password.
  - **I added the key myself:** the dialog shows the one-line command to paste on the host, then tests the key login.
- [x] **sudo:** checked with `sudo -n true`. If it needs a password and Add host had one, an option "Let the dashboard use sudo without a password" writes `/etc/sudoers.d/infra-manager-<user>`, checked by `visudo -cf` before it is moved in place. Without sudo, the host is added and marked "no sudo": configuring it will not work, and the UI says so
- [x] **Host keys:** trust on first use. The host key is saved in `keys/known_hosts`. A changed key refuses every connection with a clear warning, and only an admin can choose **Trust the new key** (audited)
- [x] First facts over SSH: OS, kernel, CPU count, RAM, disks, IP addresses, uptime
- [x] **Hosts** page: a table with name, address, status, OS, CPU / RAM / disk and groups. Row ⋯: Details, Edit, Remove (the groups column comes in IM4, when groups exist; the row menu also has Check now and Trust the new key)
- [x] **Remove** asks whether to also take the dashboard's key out of the host's `authorized_keys`
- [x] Tests: the password does not appear in the database, the data directory, the logs or History; `authorized_keys` keeps one copy after adding twice; a changed host key is refused

**Done when:**
- On a fresh Debian VM, Add host with user and password shows the host *online* with its OS and sizes within seconds.
- `grep -r <that password> /var/lib/infra-manager` finds nothing.
- Adding it again does not duplicate the key.
- Reinstalling the VM (new host key) makes the dashboard refuse it with the warning until an admin trusts the new key.

## IM3 — Status and quick actions
- [x] A health check every 60 s over Go SSH, a few hosts at a time: online or offline, load, RAM, disk, uptime, last seen
- [x] **Host details**:
  - system information
  - disks and their usage
  - IP addresses
  - listening ports (`ss -tlnp`)
  - failed services (`systemctl --failed`)
  - number of pending updates
  - whether a reboot is required
- [x] Quick actions, from the row ⋯ menu and the details page:
  - **Restart a service** (operator; picked from the host's own list)
  - **Service logs** (operator; `journalctl -u <unit> -n 200`)
  - **Reboot** (operator; confirm, then wait until the host is back)
  - **Run a command** (admin; output, exit code, a timeout)
- [x] **Overview** page, first version: hosts online / total, hosts with failed services, hosts with pending updates, hosts that need a reboot
- [x] Every action in History, the command text of Run a command included

**Done when:**
- Shutting a VM down turns it *offline* within two minutes.
- Restarting nginx from the row works, and its logs show.
- Reboot waits and shows the host *online* again.
- A viewer sees no action buttons and gets 403 from the API.

## IM4 — Groups and the Ansible engine
- [x] **Groups**: create, rename and delete a group, add or remove hosts (several at once), and group variables as a key/value form; host variables too
- [x] Generated `ansible/`:
  - `inventory.ini` built from the database
  - `ansible.cfg` with `private_key_file` set to the dashboard's key, the dashboard's own `known_hosts`, `host_key_checking = True` and `remote_user` per host
  - `group_vars/` and `host_vars/`

  Files are written atomically (temp file, then rename).
- [x] **Ping with Ansible** for a host or group (proves the Ansible path, not only Go SSH), and **Facts** (searchable)
- [x] **View code**: the generated files, read-only. The Show commands switch, off by default
- [x] Without `ansible` on the VPS: one sentence with the install command, and the rest of the app keeps working

**Done when:**
- Two hosts in group `web` answer the Ansible ping, green.
- View code shows the inventory with both hosts.
- Changing a group variable in the form changes `group_vars/web.yml`.

## IM5 — Profiles: configure hosts
- [x] A library of built-in roles, embedded in the binary. Each role has a small parameter schema (shown as a form), uses modules rather than `shell`, and restarts services only through handlers, so a second run reports `changed=0`:
  - **base**: updates, a package list, timezone, NTP
  - **users**: a deploy user with SSH keys and sudo
  - **ssh hardening**: no root login, no password login. It is applied only after the dashboard's key login has been checked on that host, so it can never lock the dashboard out
  - **firewall**: ufw, with port 22 always kept open
  - **nginx**: a site with a domain, and a static root or a reverse proxy to an upstream
  - **docker**: the engine and the compose plugin
  - **node_exporter**
- [x] A **profile** = roles plus their parameters, given to a group or to one host. A host's profile is its groups' profiles plus its own
- [x] **Preview**: `--check --diff`, per host, with file diffs, in plain words ("nginx will be installed; /etc/nginx/sites-enabled/app will be created")
- [x] **Apply**: a live log, then the recap as a table. For one host, a group, or one role (`--tags`)
- [x] Configuration state per host: *applied*, *failed*, *never applied*, *changes waiting*. Shown on Hosts and Overview
- [x] **Check again** after an Apply: a second run with a verdict, *Idempotent ✓* or the tasks that changed again

**Done when:**
- Group `web` gets base, nginx and firewall.
- Preview lists what will change.
- Apply succeeds, and `curl http://web-1` answers.
- Check again says *Idempotent ✓*.
- ssh hardening on a host still leaves the dashboard able to log in.

## IM6 — Operations at scale
- [x] **Rolling apply**: N hosts at a time (`serial`), stop when one fails (`max_fail_percentage`)
- [x] **Patching**: "Update packages" for a group, rolling. Afterwards, a list of the hosts that need a reboot and **Reboot one by one** (each waits for the previous one to come back)
- [x] **Access**: people's SSH public keys, each with a name. Give a person access to groups or hosts, or **Revoke everywhere**. Done with Ansible `authorized_key`, so revoking really removes the key
- [x] **Secrets**: values encrypted with `ansible-vault`. The vault password is generated by the dashboard into `secrets/` (`0600`). Secret values are write-only in the UI and can be used as role parameters (a database password, for example)
- [x] **Custom playbooks**: upload or edit a playbook in a plain editor, `--syntax-check` on save, Preview / Apply against a group

**Done when:**
- Updating group `web` one at a time stops at a host that fails, and leaves the rest untouched.
- Giving a teammate access lets their key log into every `web` host, and Revoke removes it from all of them.
- A secret's value never appears in an API answer, a log or History (tested).

## IM7 — Proxmox: create machines (Terraform)
- [x] **Settings → Proxmox**:
  - endpoint and API token id; the token secret is write-only and stored in `secrets/`
  - **Test connection**: stdlib HTTP to the Proxmox API, which also fills the lists of nodes, storages, bridges and templates
- [x] Generated `terraform/`:
  - `versions.tf` (`bpg/proxmox`, a pinned version)
  - the provider settings, read from variables
  - `main.tf` with `proxmox_virtual_environment_container` and `for_each = var.machines`
  - `machines.auto.tfvars.json`
  - the secrets in a `0600` tfvars file

  The dashboard's SSH public key is put into every container at creation.
- [x] **Create machine**: name, size (Small / Medium / Large presets, or custom), disk, IP (static or DHCP), template, groups. Then **Review changes** ("1 container will be created") and **Apply** of that saved plan (OD-04's rule stays: only the plan on screen is applied, once, within 15 minutes)
- [x] After creation, the container **becomes a host by itself**: added with its IP and groups. With "Configure it after creation" ticked, its groups' profile is applied
- [x] **Machines** page: desired against real (*will be created*, *running*, *stopped*, *will change*, *will be removed*). Row ⋯:
  - **Start / Stop**
  - **Resize**: the review says plainly whether it is changed in place or **destroyed and created again**
  - **Remove**: destroys only that container, and its host is removed too
- [x] A Terraform-generated host cannot have its address edited on the Hosts page (the machine owns it)

**Done when:**
- From nothing, Create machine twice (web-1 and web-2, group `web`) gives two containers that appear as hosts, *online*, configured, with nginx answering.
- Giving web-1 more RAM is reviewed as "changed in place".
- Remove web-2 destroys only web-2, and its host leaves the list.

## IM8 — Drift, rebuild, adopt, state safety
- [x] **Drift check** (`plan -refresh-only`) on a button and on a schedule: "web-1 was changed outside the dashboard (memory 1024 → 2048)", with **Put it back** (a normal plan and apply) or **Accept** (writes the new value into the machine's data)
- [x] **Rebuild** (`-replace`): a fresh container with the same name and IP. The host's new SSH host key is trusted automatically, because the dashboard made the machine itself (audited), and the profile is applied again
- [x] **Adopt**: a container made by hand in Proxmox (for example the praktikum one). The dashboard writes an `import` block and the machine's data. The review must show **no changes** before Adopt is allowed; otherwise it lists what does not match
- [x] **State backups** before every apply, kept 30 deep. **Restore** (admin) shows the plan that the restored state would lead to first
- [x] One Terraform job at a time (the mutex from OD-04 stays)

**Done when:**
- Changing a container's memory in the Proxmox GUI shows up as drift on the next check, and Put it back restores it.
- Adopting the praktikum container shows "no changes", and the container then appears as a machine and a host.
- Restoring a backup works.

## IM9 — Compliance and the full Overview
- [x] **Compliance check**: every night (the time is set in Settings), check mode of every host's profile. A host whose files were changed by hand becomes *drifted from its profile*, with the diff and a **Fix** button
- [x] A scheduler for the health check, drift check and compliance check, with the next and last run shown
- [x] **Overview**, full version:
  - hosts online
  - hosts failing their configuration
  - hosts drifted from their profile
  - machines drifted in Proxmox
  - pending updates and reboots
  - the last runs
  - **one "Next step" card** (as in OD-04's redesign)

**Done when:**
- Editing `/etc/nginx/sites-enabled/app` by hand on web-1 marks it *drifted* after the next check, with the diff.
- Fix makes it compliant again.
- The Overview shows both kinds of drift without scrolling.

---

## Guided IaC Generator & Guardrails (OD-43)

Extends `infra-node` into a guided IaC authoring and operations platform built on **Blueprints + Task Builder + Guardrails** (zero new Go/JS dependencies, strict CSP, server-side rendering and validation):

### Stage 0 — Admin navigation & `/api/code` hardening
- [x] Lock `GET /api/code` to admin-only (`ActionSettings`) because generated files include `custom/*.yml`, vault secret names/`!vault` blocks, and `im_access` SSH keys.
- [x] Reorganize sidebar to match `headnode`: main pages (`Overview`, `Hosts`, `Machines`), `Other dashboards`, and an `Admin` section (`.nav-label`, admin-only: `Users`, `Groups`, `Access`, `Secrets`, `Playbooks`, `Audit log`, `Settings`) with distinct icons for `Playbooks` and `Audit log`.
- [x] Remove `#/code` from the sidebar and replace it with contextual admin-only **Preview / Export…** dialogs on `Machines` (Terraform), `Playbooks` (Ansible), and `Groups` (Ansible) *(later consolidated back into the dedicated admin **Code** page `#/code` in OD-45)*.

### Stage 1 — Ansible Guided Task Builder & Portable Export (`.zip`)
- [x] Add `builder_json` column to `playbooks` (migration #31) so guided playbooks are round-trip editable via forms while existing raw YAML playbooks (`builder_json == ''`) keep using the YAML editor, with one-way *Switch to raw YAML…*.
- [x] Implement curated 7-block idempotent Task Catalog (`apt_packages`, `copy_file`, `systemd_service`, `ufw_rule`, `docker_compose`, `cron_job`, `controlled_shell`), server-side validation & deterministic YAML rendering (`POST /api/playbooks/render`), automatic `handlers:` generation (`notify_service`), automatic `no_log: true` whenever `secret:<name>` / `{{ secret_<name> }}` is used, and final checking through `CheckPlaybookContent` + `ansible-playbook --syntax-check`.
- [x] Implement portable Ansible `.zip` bundle export (`GET /api/playbooks/{name}/export`, `GET /api/ansible/export`) containing `README.md`, portable `ansible.cfg`, `inventory.ini`, `playbooks/*.yml`, `group_vars/all.yml.example` placeholders, and optional `site.yml` + `roles/` — never including vault ciphertexts, vault passwords, private keys, or server paths.
- [x] Ship UI in a separate deferred module (`web/static/builder.js`) with ordered task cards (`↑`/`↓`/remove), inline secret picker, live Guardrails & YAML preview, and `.zip` download actions.

### Stage 2 — Terraform Multi-Blueprint (`proxmox_vm`) & Standalone `.tf` Export (`.zip`)
- [x] Keep the single Terraform workspace (`<data>/terraform/`) with zero state migration: keep `var.machines` (`proxmox_virtual_environment_container.machine`) and add `var.vms` (`proxmox_virtual_environment_vm.vm`) plus `kind` and `extra_json` columns in `machines` (migration #32).
- [x] Extend Proxmox discovery and runtime client for VM disk storages (`images`), QEMU VM templates, cloud images (`import`/`iso`), VM start/stop/status (`ListVMs`, `StartVM`, `StopVM`), and QEMU Guest Agent IP lookup (`VMInterfaces`).
- [x] Support blueprint `proxmox_vm` with **both image sources** (Clone from Proxmox VM Template with cloud-init, and Cloud Image `.qcow2`/`.img`/`.raw`), optional VLAN/DNS, `ssh_user` for post-create host enrollment + Ansible auto-configure, plus stack presets (*Web App Node*, *Database / State Node*) in `web/static/blueprints.js`.
- [x] Add standalone Terraform `.zip` project export (`GET /api/terraform/export`, `GET /api/machines/{id}/export` containing `README.md`, `versions.tf`, `provider.tf`, `variables.tf`, `main.tf`, `outputs.tf`, `terraform.tfvars.example`) without any Proxmox token secret, state, private key, or server path.

### Stage 3 — Guardrails Engine UI, Policy Knobs & Optional Read-Only Topology
- [x] Add hybrid Guardrails evaluation: hardcoded core security blocks in Go plus admin-configurable policy knobs in `settings` (`GET/POST /api/settings/guardrails` for max CPU/RAM/disk per machine and public sensitive port policy `warn`/`block`).
- [x] Show structured Pass / Warning / Blocked guardrails status before Terraform `Plan`/`Apply` and Playbook runs, requiring explicit confirmation (`acknowledged_warnings`) recorded in the Audit log for `replace`/`destroy`, public sensitive ports, and `controlled_shell`.
- [x] Add read-only topology preview (`GET /api/topology` & **Topology** dialog on `Machines`: Proxmox Node → Machines → Groups → Roles).

---

## Proxmox Resilience & Host Configuration (Done)

Builds on IM7–IM9 and OD-43 Stages 0–3 with the same constraints: zero new Go or frontend dependencies, strict CSP, server-side validation, preview-before-apply, full Audit log coverage, and no secrets in DB, logs, or exports.

### Stage 4 — Proxmox Snapshots before Risky Changes
- [x] **Proxmox VE Snapshot API (`internal/tf/proxmox.go`):**
  - Extend `ProxmoxClient` to support snapshots for both `lxc` and `qemu` guests via `/nodes/{node}/{lxc|qemu}/{vmid}/snapshot`: `ListSnapshots` (filtering out Proxmox's `"current"` pseudo-entry), `CreateSnapshot` (with `vmstate` RAM option for QEMU VMs only), `RollbackSnapshot`, and `DeleteSnapshot`, all waiting on Proxmox task UPIDs (`waitTask`).
  - Strict snapshot name validation (`^[a-zA-Z][a-zA-Z0-9_-]{0,39}$`) and clear plain-English error classification when a storage backend does not support snapshots (e.g. non-thin LVM or raw `dir` storage).
- [x] **Snapshot Management API & RBAC (`internal/web/snapshots.go`, `server.go`):**
  - `GET /api/machines/{id}/snapshots` (`ActionView`): list snapshots with name, timestamp, description, RAM state, and auto/manual badge.
  - `POST /api/machines/{id}/snapshots` (`ActionOperate`): create a manual checkpoint snapshot (audited as `snapshot.create`).
  - `POST /api/machines/{id}/snapshots/{snap}/rollback` (`ActionManageMachines`, admin-only): roll back guest to snapshot (audited as `snapshot.rollback`).
  - `POST /api/machines/{id}/snapshots/{snap}/delete` (`ActionManageMachines`, admin-only): delete snapshot (audited as `snapshot.delete`).
- [x] **Automatic Pre-Change Snapshot Gate (`internal/web`, `settings`):**
  - Admin policy in **Settings** (stored in `settings`, no new DB table):
    - `snapshot.auto_before_risky`: `off` | `opt_in` (default: checkbox shown when the target is a Proxmox-backed machine) | `required` (enforced before risky runs).
    - `snapshot.max_auto`: auto-snapshot retention per machine (default `5`, range `1–20`), automatically pruning only the oldest `im-pre-*` snapshots and never touching manual admin snapshots.
  - Trigger points for hosts/machines linked to Proxmox (`machines.host_id`):
    - **Ansible Profile `Apply`** (`POST /api/configure`), **Custom Playbook `Run`** (`POST /api/playbooks/{name}/run`), and **Rolling `Update packages`** (`POST /api/patch`): takes `im-pre-<action>-<YYYYMMDD-HHMMSS>` before touching each Proxmox-backed host.
    - **Terraform in-place `Apply` (`update` / Resize)** (`POST /api/terraform/apply`): takes pre-apply snapshot before applying in-place changes.
    - **Terraform `replace` / `destroy`:** explicitly warns in Review dialog that Proxmox snapshots live inside the guest volume and do **not** survive destroy/replace (recommends a `vzdump` backup from Stage 5 instead).
  - **Fail-safe rule:** if pre-change snapshot is requested/required and fails (unsupported storage, Proxmox unreachable, or task error), abort the risky operation before mutating the host or machine.
- [x] **UI (`web/static/snapshots.js` + `Machines` / `Apply` / `Settings`):**
  - Separate deferred JS module (`web/static/snapshots.js`, verified in `web/embed_test.go`, keeping `kitcheck` clean): **Snapshots…** modal in the `Machines` row `⋯` menu (list, Take snapshot, Rollback with destructive confirm, Delete).
  - Add **Take Proxmox snapshot first** checkbox + storage warning callout inside Apply/Patch/Playbook/Review-Resize confirm dialogs when targeting Proxmox-backed machines.

**Done when:**
- Taking a manual snapshot on an LXC container and a QEMU VM lists both in **Machines → ⋯ → Snapshots…**, and **Rollback** restores a changed file cleanly.
- Running **Apply** or **Update packages** on a Proxmox-backed host with *Take Proxmox snapshot first* enabled creates `im-pre-*` before Ansible runs, prunes older `im-pre-*` snapshots past `snapshot.max_auto`, and aborts safely without touching the host if the snapshot fails.
- Viewer gets 403 on mutations; Operator can take a snapshot but gets 403 on Rollback and Delete; every action lands in **Audit log**.

### Stage 5 — Proxmox VE Itself as a Configuration Target
- [x] **Proxmox VE Host Detection & Safety Guardrails (`internal/remote`, `internal/ansible`, `internal/web`):**
  - Detect Proxmox VE during SSH fact collection (`pveversion`) and store `pve_version` inside host `facts` JSON so enrolled Proxmox nodes are recognized automatically (shown with a `Proxmox VE <ver>` badge on **Hosts**).
  - **Host-type guardrails:**
    - `pve_*` roles can only be assigned/applied to hosts detected as Proxmox VE nodes (blocked on regular guest VMs/LXCs).
    - Warn/block applying guest roles that conflict with a Proxmox hypervisor (e.g. `firewall` / `ufw` conflicts with `pve-firewall`, and `docker` directly on a PVE host) unless explicitly acknowledged.
    - Preserve existing `ssh_hardening` protection so `root` SSH login is never disabled on a Proxmox node accessed as `root`.
- [x] **Embedded Idempotent Proxmox VE Roles (`internal/ansible/roles/pve_*` & `library.go`):**
  All roles embedded in the binary (zero external collections/Galaxy required), `--check --diff` safe, and `changed=0` on second run:
  - **`pve_repo`**: manage Proxmox VE apt repositories (`no-subscription` vs `enterprise` `.sources` in `/etc/apt/sources.list.d/`) cleanly without breaking Debian base sources.
  - **`pve_templates`**: run cached `pveam update`, download selected LXC templates (`pveam download <storage> <template>`) idempotently, and optionally fetch pinned cloud images (`.qcow2`/`.img`) with SHA-256 checksum verification into a Proxmox `import`/`iso` storage for Stage 2 `proxmox_vm`.
  - **`pve_storage`**: declaratively add/update Proxmox storages (`dir`, `nfs`, `cifs` with credentials via `secret:<name>` + `no_log: true`) via `pvesm` with explicit content types (`rootdir`, `images`, `vztmpl`, `iso`, `backup`, `snippets`); additive by default (never auto-deletes existing storages to prevent data loss).
  - **`pve_network`**: manage secondary Linux bridges (`vmbr1`, `vmbr2`, optional CIDR, ports, `bridge-vlan-aware`) in `/etc/network/interfaces.d/im-bridges.cfg` validated via `ifquery --check` before `ifreload -a`. **Hard guardrail:** refuses modifying `vmbr0` or the interface carrying the active SSH management route.
  - **`pve_backup`**: declaratively manage scheduled `vzdump` cluster backup jobs (schedule, target storage, `zstd` compression, `snapshot`/`suspend` mode, retention `keep-last`/`keep-daily`/`keep-weekly`, scope `all` or VMID list) via `pvesh` with deterministic managed job IDs.
  - **`pve_access`**: idempotently ensure least-privilege Proxmox roles (e.g. `InfraNodeProvisioner` covering LXC/VM/Snapshot/Backup privileges), API users (`user@pve`), and ACL paths via `pveum`. Token secrets are never stored in Ansible variables or emitted in logs (`no_log: true`).
- [x] **UX & End-to-End Proxmox Integration (`Hosts`, `Settings`, `Topology`):**
  - **Settings → Proxmox**: add **"Enroll Proxmox node as Host…"** shortcut (prefills `Add host` dialog with the Proxmox host address) and prompt/button to **Refresh discovery** after applying `pve_templates`, `pve_storage`, or `pve_network` so newly provisioned resources appear immediately in **Create machine**.
  - **Hosts → Profile…**: group `Proxmox VE` roles into a dedicated section (shown for Proxmox VE hosts) with parameter schemas and Guardrails checks.
  - **Topology (`GET /api/topology`):** link enrolled Proxmox VE hosts (and their `pve_*` roles) to their corresponding Proxmox Node → Machines → Groups → Guest Roles view.

**Done when:**
- Enrolling a Proxmox VE node on **Hosts** automatically detects `pve_version` and displays the `Proxmox VE` badge.
- Assigning `pve_templates` + `pve_backup` to the Proxmox node, running **Preview** → **Apply** → **Check again** reports *Idempotent ✓*, downloads the chosen template/cloud image, schedules the `vzdump` job, and **Refresh discovery** immediately exposes the new template in **Machines → Create machine**.
- Attempting to assign `pve_*` roles to a non-Proxmox host or configure `vmbr0` via `pve_network` is rejected by server-side guardrails.

---

## Ansible UX, Scoped Vault & Code Page (OD-45)

Refines the Ansible and fleet UX, unifies variable/secret scoping across `Global → Group → Host`, restores a dedicated admin **Code** page, and finishes the `infra-manager` → `infra-node` backend rename:

- [x] **Backend & service rename (`infra-manager` → `infra-node`):** renamed `cmd/infra-manager` to `cmd/infra-node`, binary/unit/system user/data directory defaults (`/var/lib/infra-node`, `infra-node.db`, `infra-node.service`), sudoers filenames (`/etc/sudoers.d/infra-node-*`), `start.sh`, `kit.json`, and deployment docs.
- [x] **Host onboarding & UX simplification (`Hosts`, `Details`, `Patch`):**
  - **Add host → I added the key myself**: shows an optional `visudo -cf`-checked `NOPASSWD` sudoers snippet when the SSH user is not `root`.
  - **Hosts table**: host names open **Details** directly; row `⋯` uses a collapsible `groupedMenu` (`Host & Service`, `Ansible`, `Manage`); **Open in headnode ↗**, **Ping with Ansible**, and **Ansible facts…** live in the **Details** dialog toolbar.
  - **Package update preview (`POST /api/patch` `mode: "preview"`):** runs `LC_ALL=C apt-get -s upgrade` directly over Go SSH (`Remote.PendingUpgrades` / `ParseAptUpgrades`) so **Preview first…** displays exact pending package upgrades (`pkg: old → new`), folding >15 packages into a toggleable list.
- [x] **Template Config rename & cleaner Groups / Playbooks pages:**
  - Renamed host/group **Profile** to **Template Config** across the UI, API error/overview strings, compliance scheduler labels, audit labels, and export READMEs (avoiding confusion with user **Profile** `#/profile`), and hid the `Proxmox VE` role section on non-PVE hosts unless already enabled.
  - Fixed multiline Jinja YAML parsing in `internal/ansible/roles/pve_storage/tasks/main.yml` using a folded scalar (`>-`).
  - Simplified **Groups** (click group name for **Template Config…**, host count column, inline quick action icons, and a collapsible `Hosts (N)` jump menu into `#/hosts?q=`) and polished **Playbooks** (mode/time icons and inline `Run on…` / `Edit…` icons).
- [x] **Dedicated `Code` page (`#/code`):** moved generated Ansible & Terraform inspection and full `.zip` bundle exports out of per-page modals into an admin-only **Code** sidebar entry (`GET /api/code`, `ActionSettings`) with collapsible file sections and **Expand all / Collapse all** (while keeping per-playbook and per-machine `.zip` exports in their row menus).
- [x] **Unified Scoped Variables & One-Way Vault (`Global → Group → Host`, migration #33):**
  - Added `vault_vars` table (`scope IN ('global', 'group', 'host')`) migrating `secrets`, `group_vars`, and `host_vars`.
  - Replaced **Secrets** (`#/secrets`) with **Vault** (`#/vault`, `/api/vault`, keeping `#/secrets` & `/api/secrets` compatibility), managing both plain global variables (`group_vars/all.yml`) and one-way `ansible-vault` encrypted secrets (also generating `secret_<name>` aliases for role `secret:<name>` parameters and playbooks).
  - Updated Group and Host **Variables…** dialogs (`GET/POST /api/groups/{id}/vars`, `/api/hosts/{id}/vars`) to show **Inherited** parent entries (`Global` for Groups; `Global` + sorted `Group`s for Hosts), support one-click **Override**, and allow one-way `ansible-vault` encryption at every scope (`!vault |` in `group_vars/all.yml`, `group_vars/<group>.yml`, `host_vars/<host>.yml`).
  - Enforced **one-way encryption**: encrypted variables and overrides of encrypted parent keys cannot be downgraded to plain text (`400` server-side + locked UI toggle).
  - Updated portable Ansible `.zip` exports (`internal/ansible/export.go`) to include plain global vars in `group_vars/all.yml` and redact encrypted keys across all scopes into `group_vars/all.yml.example`, `group_vars/<group>.yml.example`, and `host_vars/<host>.yml.example`.

---

## Multi-Target Proxmox, Guided Blueprints & Expanded Terraform (OD-46)

Adapts the highest-value self-service patterns from Resourcely (Guided Blueprints with live `.tf` preview, Knowledge-Graph discovery, Global Defaults, real-time Guardrail rules, and Policy Campaigns) to `infra-node`'s architecture (single Go binary, SQLite source of truth, zero new dependencies, zero build step) while adding **multi-Proxmox targets** and richer `bpg/proxmox` Terraform capabilities.

### Stage 6 — Multi-Proxmox Targets, Extended Discovery & Global Defaults
- [x] **Proxmox Targets (`proxmox_targets` table + isolated secrets & workspaces):**
  - Replace the single Proxmox setting with named **Proxmox Targets** (`Settings → Proxmox Targets`: add/edit/test/remove, e.g. `homelab-pve`, `lab-kampus`), each keeping its own `secrets/proxmox-<id>.tfvars.json` (`0600`) and isolated Terraform workspace (`<data>/terraform/targets/<id>/`, with safe automatic migration of the existing default workspace + 30-deep state backups).
  - Bind each machine (`machines.target_id`) and drift/backup job to its target; lock per target (`tfMu` per target ID) so independent Proxmox targets do not block each other while preserving strict single-job serialization per workspace.
- [x] **Extended Proxmox Discovery (Knowledge Graph per target):**
  - Extend `ProxmoxClient` discovery beyond nodes, storages, bridges, and templates to also fetch **Resource Pools** (`pool_id`, e.g. `/pools`), **storage capabilities** (snapshot support, thin/rootdir/images/snippets/import), **bridge CIDR/VLAN hints**, and **next available VMID** suggestions.
- [x] **Per-Target Global Defaults ("Global Values"):**
  - Allow admins to configure optional target defaults in Settings (`default_pool_id`, `default_storage`, `default_vm_storage`, `default_bridge`, `default_dns`, `default_ssh_user`, `naming_prefix`, `default_tags`) that pre-populate machine forms and enforce consistent conventions across teams/labs.

**Done when:**
- Two separate standalone Proxmox servers can be configured simultaneously in **Settings → Proxmox Targets**, each discovers its own nodes, pools, storages, bridges, and templates, and machines can be created/resized/drifted on either target without overwriting settings or colliding in Terraform state.
- An existing single-target installation migrates cleanly with zero lost state or credentials.

### Stage 7 — Redesigned Blueprints UX, Live HCL Preview & Expanded Terraform Capabilities
- [x] **Guided Create / Edit Machine UX (`web/static/blueprints.js`):**
  - Replace the single long modal with a structured, less-cluttered flow:
    1. **Target & Blueprint** selection (Proxmox Target + `LXC Container`, `QEMU VM (Cloud-Init)`, or saved Custom Blueprint).
    2. **Essential** inputs (Name, Node, Pool, Template/Image, Size, Bridge + DHCP/Static IP, SSH Access, Ansible Groups + Auto-configure).
    3. Collapsible **Advanced** section (swap, LXC features, extra mounts/disks, extra NICs, VLAN, DNS, tags, cloud-init packages/user-data, `on_boot`).
  - Add a **Live Terraform Preview & Guardrails** pane (mirroring the Ansible Task Builder's live YAML preview) showing the exact rendered HCL/`tfvars` and real-time Pass/Warn/Block guardrail feedback as the user types, plus a one-click copy/learn view.
- [x] **Expanded `bpg/proxmox` Terraform Capabilities:**
  - **LXC enhancements:** optional `pool_id`, configurable `swap` MB, LXC `features` (`nesting`, `keyctl`, `fuse`), additional `mount_point` entries (volume/bind), `tags`, and optional initial `password` alongside the dashboard's `ssh_public_key` (matching real-world lab/praktikum `.tf` configs).
  - **QEMU VM enhancements:** optional `pool_id`, multiple disks, multiple network interfaces (with per-NIC bridge/VLAN), `tags`, cloud-init `packages` / custom `user_data` snippet support, serial console, and QEMU Guest Agent options.
  - **Lifecycle & Export parity:** extend `Resize`, `Drift check`, `Adopt`, `Topology`, and standalone `.zip` `.tf` export to handle every new field cleanly without breaking existing machines.

**Done when:**
- A machine matching a standard Proxmox lab `.tf` (including `pool_id`, DHCP, bridge, custom memory/swap/disk, and tags) can be created and inspected live in the **Create machine** form before clicking Review/Apply.
- Users can toggle between *Essential* and *Advanced* without clutter, and the live HCL preview updates immediately on every input change.

### Stage 8 — Custom Blueprints (Mini Foundry), Guardrail Rules & Policy Campaigns
- [x] **Custom Blueprints ("Mini Foundry", admin):**
  - Let admins define reusable constrained blueprints (stored in SQLite as structured JSON schemas mapped to validated `LXC`/`VM` parameters — no external template parser or heavy web IDE), choosing which fields are **Locked** (e.g. fixed `pool_id`, storage, template, `nesting=false`) vs **Editable** (with allowed ranges/options), complete with a **Preview Form & HCL** simulator before saving.
- [x] **Structured Guardrail Rules & Operator Draft Requests:**
  - Add an admin **Guardrail Rules** builder (`When [LXC/VM] → Field → Condition [required / starts_with / equals / <= / in] → Action [Warn / Block]`) evaluated both live in the form and on the server during `Plan`/`Apply`.
  - Allow `operator` (when group-scoped or enabled by admin) to submit **Draft Machine Requests** that pass form validation and await one-click **Approve & Apply** by an `admin` (audited).
- [x] **Policy Campaigns (Standards Remediation):**
  - Extend the Drift / Compliance engine to scan existing Proxmox machines against current Guardrail rules and target Global Defaults, listing non-compliant machines (e.g., missing `pool_id` or over updated quota) with a one-click **Generate remediation plan** action.

**Done when:**
- An admin can author a Custom Blueprint (e.g. *"Lab LXC"*) with locked `pool_id` and storage, preview the resulting form and HCL, and let users deploy from it with real-time guardrail enforcement.
- Changing a Guardrail rule or Global Default flags existing non-compliant machines in a Policy Campaign view and generates a clean Terraform plan to remediate them.

---

## Provider-Agnostic Provisioning Sub-Tabs & Custom Terraform Stacks (OD-47)

Keeps the sidebar scalable as `infra-node` grows beyond Proxmox (no 1-tab-per-provider sprawl) by organizing all Terraform provisioning around **three provider-agnostic abstractions**, and gives Terraform the same 100%-capability escape hatch that **Custom Playbooks** already provide for Ansible.

### Stage 9 — 3-Abstraction Provisioning Sub-Tabs & Custom Terraform Stacks (Raw HCL)
- [x] **3-Abstraction Provisioning UI (Zero New Sidebar Items):**
  Reorganize **Machines** (`#/machines`, expandable later to `#/resources`) with in-page sub-tabs so future providers (Proxmox VE, Cloudflare DNS, Cloud VPS, Object Storage) all live under one roof without adding vendor tabs to the sidebar:
  1. **`Targets / Providers`:** move Proxmox Targets, Discovery, and Global Defaults out of the crowded **Settings** page into a dedicated sub-tab (later extensible to non-Proxmox provider connections/credentials).
  2. **`Blueprints`:** unified template catalog holding built-in blueprints (`LXC`, `QEMU VM`), Custom Blueprints (Mini Foundry), and future provider blueprints.
  3. **`Machines` (Deployed Resources) + `Stacks` + `Topology`:** keep the guided compute table (with Target/Type filters, Start/Stop, Snapshots, Drift, and auto-enroll to **Hosts**) alongside a **`Stacks`** sub-tab for custom HCL and the read-only **Topology** view.
- [x] **Custom Terraform Stacks (`tf_stacks` table + isolated per-stack workspaces):**
  - Store stack metadata and HCL body (`name`, `target_id`, `hcl_content`, `last_applied_at`) in SQLite; run each stack in its own isolated directory (`<data>/terraform/stacks/<id>/`) with its own `terraform.tfstate` and 30-deep state backups so custom HCL can never corrupt managed `Machines` state.
  - Keep `versions.tf` and `provider.tf` generated and locked by `infra-node` from the chosen Target (injecting `secrets/proxmox-<target>.tfvars.json` `0600` and `var.ssh_public_key`), and use a shared local Terraform plugin cache (`<data>/terraform/.plugin-cache`) so `terraform init` + `terraform validate -json` on save stays fast.
- [x] **Static HCL Guardrails (`CheckTerraformContent`) & Generic Lifecycle:**
  - Validate custom HCL before saving/planning (lexical scanner in Go, zero new dependencies) to forbid control-plane execution and file/secret exfiltration: `provisioner` blocks (`local-exec`, `remote-exec`), `local`/`external` providers, host-reading functions (`file(`, `filebase64(`, `fileset(`, `templatefile(`), `terraform { backend ... }`, manual `provider` overrides, and direct references to `var.proxmox_token_secret`.
  - Support the full Terraform loop via `plan.go` generic JSON parsing: `Validate` on save, `Plan` (`show -json` + Guardrails) → `Apply` (single-use 15-minute plan, SSE log, secret scrubber) → `Drift check` (`-refresh-only`) → `Destroy`.
  - Guard deletion: refuse deleting a Stack while its `terraform.tfstate` still holds active resources (must `Destroy` first or explicitly *Unmanage*).
- [x] **Blueprint → Stack Escape Hatch & Optional `Hosts` Enrollment Bridge:**
  - Add **"Clone to Custom Stack…"** on Blueprint/Machine previews (mirroring Ansible Task Builder's *Switch to raw YAML*) to seed a Stack with the generated HCL for advanced `bpg/proxmox` features (SDN, Firewall, Pool, HA, ACME, PCI/USB passthrough).
  - Support an optional `output "enroll_hosts"` contract (`[{ name, address, ssh_user }]`) on Stacks so compute resources provisioned via raw HCL can be enrolled into **Hosts** (using the dashboard's SSH key + TOFU verification) with one click.

**Done when:**
- Proxmox Targets, Discovery, and Global Defaults live cleanly under **Machines → Targets** without inflating **Settings** or adding a vendor-specific `Proxmox` tab to the sidebar.
- An admin can write a Custom Terraform Stack (e.g. a Proxmox pool, firewall rule, or SDN/passthrough resource), get instant static guardrail rejection on `local-exec`/`file()`/`provider` overrides, and run `Plan → Apply → Drift check → Destroy` in an isolated workspace without touching any managed `Machines` state.
- Deleting a Stack with live resources in state is blocked until destroyed, and **Clone to Custom Stack…** exports valid HCL ready for customization.

---

## Multi-Provider Provisioning: AST HCL Guardrails, Cloudflare DNS & AWS (OD-49)

Extends `infra-node`'s OD-47 3-abstraction provisioning model (`Targets / Providers`, `Blueprints`, `Machines / Resources + Stacks + Topology`) beyond Proxmox VE to **Cloudflare DNS** and **AWS**, while upgrading Custom Stack HCL guardrails from regex scanning to official HashiCorp AST validation (`github.com/hashicorp/hcl/v2`) and using modular `aws-sdk-go-v2` only where SigV4/XML complexity justifies a dependency.

### Stage 10 — AST HCL Guardrails (`hashicorp/hcl/v2`) & Multi-Provider Target Foundation
- [x] **AST HCL Guardrails (`github.com/hashicorp/hcl/v2`, `internal/tf/stacks.go`):**
  - Replace `scanHCLLexemes()` and regex rules in `CheckTerraformContent` with `hclsyntax.ParseConfig` + `hclsyntax.VisitAll` AST traversal.
  - Block across all blocks, attributes, locals, and `${...}` template interpolations (strings & heredocs): `provisioner` (including `dynamic "provisioner"`), `provider`, `terraform` (`backend`, `required_providers`), `module` (prevents pulling external modules carrying `local-exec`), host-reading functions (`file`, `filebase64`, `fileset`, `templatefile`, `fileexists`, `dirname`, `abspath`, `pathexpand`), `local_*` / `external_*` resources/data sources, and direct secret variable references.
  - Enforce provider-scoped resource/data prefixes matching the stack's bound target (`proxmox_*`, `cloudflare_*`, `aws_*`).
  - Add `FormatHCL` helper via `hclwrite.Format()` for clean HCL previews/formatting.
- [x] **Provider-Agnostic Target Model & Env-Based Secret Injection (migration #37):**
  - Add `provider_targets` table (`id`, `kind IN ('cloudflare', 'aws')`, `name UNIQUE`, `config_json`, `discovery_json`, `defaults_json`, `is_default`, `created_at`) while keeping `proxmox_targets` untouched so existing Proxmox targets, machines, and state require zero migration.
  - Add `provider_kind` (`'proxmox' | 'cloudflare' | 'aws'`, default `'proxmox'`) to `tf_stacks` so each Custom Stack binds cleanly to a Proxmox, Cloudflare, or AWS target.
  - Extend `tf.Runner` (`internal/tf/runner.go`) with non-logged subprocess `Env []string` injection (`CLOUDFLARE_API_TOKEN`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION`) so non-Proxmox credentials never live in `.tfvars` or `var.*` and cannot be read or output by custom HCL. Ensure `streamSecrets()` scrubs all active provider secrets from SSE logs, errors, and History.
  - Update **Targets / Providers** sub-tab (`web/static/stacks.js`) to organize Proxmox VE, Cloudflare, and AWS targets under one screen with zero new sidebar items.

**Done when:**
- Automated tests prove `CheckTerraformContent` rejects `"${file("/etc/passwd")}"`, heredoc `${file(...)}`, `dynamic "provisioner"`, `module` blocks, and cross-provider resource prefixes while accepting valid Proxmox, Cloudflare, and AWS stack HCL.
- Existing Proxmox targets, machines, and stacks work identically with zero state or DB breakage, and `go test ./...` passes with `CGO_ENABLED=0`.

### Stage 11 — Cloudflare DNS Provisioning (Stdlib `net/http` + Terraform)
- [x] **Cloudflare Target & Discovery (`internal/tf/cloudflare.go`, zero new dependencies):**
  - Store write-only API token in `<data>/secrets/cloudflare-<id>.secret` (`0600`), scrubbed from all responses, logs, Audit entries, and `.zip` exports, and passed to Terraform exclusively via `CLOUDFLARE_API_TOKEN`.
  - Implement stdlib `net/http` client for `GET /client/v4/user/tokens/verify`, paginated `GET /client/v4/zones`, and `GET /client/v4/zones/{zone_id}/dns_records` (for discovery cache, conflict detection, and Adopt).
  - Support per-target defaults (`default_zone_id`, `default_ttl`, `default_proxied`) in **Targets / Providers**.
- [x] **Cloudflare Custom Terraform Stacks (pinned `cloudflare/cloudflare` v5.x):**
  - Generate locked `versions.tf` + `provider.tf` (`provider "cloudflare" {}` using env auth) in isolated `<data>/terraform/stacks/<id>/` workspaces with AST `cloudflare_*` prefix guardrails, starter HCL templates, `Validate → Plan → Apply → Drift → Destroy`, 30-deep state backups, and secret-free `.zip` export.
- [x] **Guided DNS Records (`dns_records` table, migration #38 + isolated `<data>/terraform/cloudflare/<target_id>/`):**
  - Generate managed `main.tf` (`for_each = var.dns_records` over `cloudflare_dns_record`) + `dns.auto.tfvars.json` + per-target mutex + 30-deep state backups.
  - Support record types `A`, `AAAA`, `CNAME`, `TXT`, `MX` (with priority), `ttl` (`1` Auto or `60–86400`), `proxied` (valid on `A`/`AAAA`/`CNAME` only), and `comment`.
  - Add **Host/Machine IP Picker** on `A`/`AAAA` records to prefill addresses from existing `infra-node` Hosts/Machines alongside manual entry.
  - Guardrails: per-type value validation, live-zone conflict check before create, warnings on apex (`@`) / `MX` replacement or destruction, and warning when enabling Cloudflare proxy on SSH/non-HTTP subdomains.
  - Full lifecycle: Create / Edit / Delete (single-use 15-minute saved Plan → Apply), Drift check (`-refresh-only`), Adopt existing Cloudflare record (`import`), and standalone `.zip` export.
  - Ship UI in a deferred JS module (`web/static/dns.js`, strict CSP, zero `innerHTML`) integrated under the existing Provisioning sub-tabs (`Targets / Providers`, `Blueprints`, and a **DNS** deployed-resources view — zero new sidebar items).

**Done when:**
- Admin configures a Cloudflare Target, runs **Test / Refresh discovery**, and sees accessible zones.
- Admin creates `test.<zone> → A <ip>` via the Guided DNS form (with live HCL preview and `Plan → Apply`), updates TTL/proxied in place, detects an out-of-band edit in Cloudflare via **Drift check**, and removes the record cleanly.
- A Cloudflare Custom Stack runs `Plan → Apply → Destroy` without touching guided DNS state, and the Cloudflare API token never appears in SQLite, API output, SSE streams, Audit log, or `.zip` exports.

### Stage 12 — AWS Provisioning (`aws-sdk-go-v2`: Discovery, Custom Stacks & Guided EC2)
- [x] **AWS Target & Discovery (`internal/tf/aws.go` using modular `aws-sdk-go-v2`):**
  - Add modular `aws-sdk-go-v2` packages (`config`, `credentials`, `service/sts`, `service/ec2`) to `go.mod`.
  - Store write-only AWS credentials (`access_key_id`, `secret_access_key`, optional `session_token`) in `<data>/secrets/aws-<id>.json` (`0600`), injected into Terraform exclusively via `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_DEFAULT_REGION` env vars and scrubbed from all logs/outputs.
  - **Test / Refresh discovery:** verify credentials with `sts:GetCallerIdentity` (caching Account ID & IAM ARN) and discover VPCs, Subnets, Security Groups, Key Pairs, and official Debian/Ubuntu/Amazon Linux 2023 AMIs in the target's region via `service/ec2`.
  - Support per-target defaults & cost controls (`default_vpc_id`, `default_subnet_id`, `default_sg_id`, `default_instance_type`, `allowed_instance_types`, `max_ebs_gb`, `naming_prefix`, `default_tags`).
- [x] **AWS Custom Terraform Stacks (pinned `hashicorp/aws` v5.x):**
  - Generate locked `versions.tf` + `provider.tf` (`provider "aws" { region = var.aws_region }`, env auth, `var.ssh_public_key` available) in isolated `<data>/terraform/stacks/<id>/` workspaces with AST `aws_*` prefix guardrails.
  - Reuse shared `TF_PLUGIN_CACHE_DIR` and bump `terraform init` timeout to 10 minutes (with clear UI status note for the ~600 MB `hashicorp/aws` binary on first download).
  - Include starter HCL templates (*EC2 + Security Group + `output "enroll_hosts"`*, *S3 Bucket*, *RDS PostgreSQL*) with full `Validate → Plan → Apply → Drift → Destroy → Enroll Hosts → Export .zip`.
- [x] **Guided EC2 Blueprint (`aws_ec2`, migration #39 + isolated `<data>/terraform/aws/<target_id>/`):**
  - Generate managed `main.tf` (`for_each = var.ec2_instances` over `aws_instance`, managed `aws_key_pair` for `infra-node`'s `id_ed25519.pub`, optional `aws_security_group` or existing SG IDs, optional Elastic IP) + `aws.auto.tfvars.json` + per-target mutex + 30-deep state backups.
  - Guided form + Live HCL Preview: Target/Region, VPC, Subnet, Instance Type (preset/allowlist), AMI (discovered official AMI or custom `ami-*`), Root EBS `gp3` size, Security Group ingress rules, Public IP toggle, Tags, and Ansible Groups + Auto-configure.
  - **Cost & Security Guardrails:** enforce `allowed_instance_types` and `max_ebs_gb` (Warn/Block + `acknowledged_warnings`), display explicit cloud billing warnings on paid resources (`aws_instance`, `aws_eip`, `aws_nat_gateway`), and apply `guardrail.public_port_policy` to Security Group rules opening sensitive ports (`22`, `3306`, `5432`, `6379`) to `0.0.0.0/0`.
  - **Runtime Lifecycle & Auto-Enroll (`service/ec2`):** Start / Stop / Reboot EC2 instances (`ActionOperate`, audited), EBS volume snapshots (`CreateSnapshot` / `DescribeSnapshots` / `DeleteSnapshot`), and automatic post-create enrollment into **Hosts** via `infra-node`'s SSH key + AMI SSH user (`ubuntu` / `admin` / `ec2-user`) with optional Ansible Template Config apply.

**Done when:**
- Admin configures an AWS Target, runs **Test / Refresh discovery**, and sees AWS Account ID, VPCs, Subnets, Security Groups, and official Debian/Ubuntu AMIs.
- Admin deploys a `t3.micro` Ubuntu EC2 instance via Guided Blueprint (`Plan → Apply`), sees it auto-enroll into **Hosts** as *online* with an Ansible Template Config applied, and verifies Start/Stop, Drift check, and Remove.
- Non-allowlisted instance types and `0.0.0.0/0` sensitive Security Group ports trigger Guardrails (`Warn`/`Block` + audited `acknowledged_warnings`).
- An AWS Custom Stack runs `Plan → Apply → Destroy` cleanly in isolation, and AWS Secret Access Keys never appear in SQLite, API responses, SSE logs, Audit log, or `.zip` exports.

---

## Operational maturity, R2 resilience, hybrid GitOps & senior daily-driver QoL (OD-51 to OD-55)

Keeps `infra-node` on the single-VPS, zero-build, `CGO_ENABLED=0` architecture (6 module families) while making it safe for `dev`/`staging`/`prod` in one dashboard, surviving the VPS dying, and pleasant to drive every day. The full target-state reference is `docs/infra_node_target_spec.md`.

### Stage 13 — Single-VPS Concurrency, Environment Scoped RBAC & Production Guardrails (OD-51)
- [ ] **Target-set lock manager & worker semaphore (`internal/web/`):**
  - Replace global `ansibleMu` with a per-target lock manager that acquires locks on the sorted set of `host_id`s involved in a run (preventing deadlocks and allowing runs on disjoint hosts to execute concurrently).
  - Enforce a bounded concurrency semaphore (default `3` concurrent runs, configurable via `INFRA_NODE_MAX_CONCURRENT_RUNS`) so a single VPS cannot be OOM-killed by overlapping Ansible/Terraform subprocesses.
  - Expose live running/queued jobs in `GET /api/runs/active` and a compact status pill in the top header.
- [ ] **Environment tags & group-scoped RBAC (Migration `#40`):**
  - Add `environment` (`'dev' | 'staging' | 'prod'`, default `'prod'`) to `hosts`, `groups`, and `tf_stacks`, plus `notes` on `hosts`/`groups` and optional `jump_host`, `jump_user`, `jump_port` on `hosts` (used in Stage 18).
  - Add `user_group_roles` (`user_id`, `group_id`, `role IN ('viewer', 'operator')`) and update `internal/web/permissions.go` so `operator` access can be scoped per group/environment while `admin` remains global.
- [ ] **Typed confirmation guardrails:**
  - Require typed confirmation (exact target, group, or stack name) in the UI and validated server-side via a confirmation field on the execute request whenever:
    - Target host/group/stack has `environment = 'prod'` for mutating runs, OR
    - A Terraform plan contains `destroy > 0` or `replace > 0`.

**Done when:**
- Two Ansible runs targeting disjoint host groups execute concurrently while a third run targeting an already-locked host waits cleanly without error.
- A group-scoped `operator` can operate on `staging` hosts in their assigned group and receives `403 Forbidden` on `prod` hosts outside their scope.
- Attempting a destructive Terraform `apply` or a `prod` apply without matching typed confirmation is rejected by both UI and API.

### Stage 14 — Outbound Telegram Alerting & Drift Snooze (OD-52, amends OD-23)
- [ ] **Headnode-parity Telegram subsystem (`internal/web/telegram.go`, `telegram_api.go`):**
  - Implement stdlib `net/http` outbound-only Telegram client with `getUpdates` long polling (30-second timeout), ignoring all messages except `/start <code>` in private chats.
  - Store dedicated bot token (separate from `headnode`) in `<data>/secrets/telegram-token` (`0600`), validate via `getMe`, scrub token URLs from all logs/errors, and include in `streamSecrets()`.
  - Add buffered dispatch queue (`chan telegramMessage`, cap `256`, plain text, `disable_web_page_preview: true`, max `4000` chars) with optional deep-links using the configured `public_url`.
  - Admin endpoints: `GET/PUT/DELETE /api/settings/telegram`, `POST /api/settings/telegram/test`.
  - User linking endpoints (Migration `#41`: `telegram_codes`, `telegram_links`): `GET /api/me/telegram`, `POST /api/me/telegram/link` (10-minute one-time hashed code → `https://t.me/<bot>?start=<code>`), `DELETE /api/me/telegram`.
- [ ] **IaC alert triggers & real-time RBAC filtering:**
  - Hook into `internal/web/monitor.go` and the runners to dispatch alerts on: Terraform drift detected/resolved, Ansible drift detected/resolved, scheduled/manual run or rolling patch failure, and SSH host down/recovered.
  - Filter recipients at send time against `users.disabled = 0` and Stage 13 scoped permissions (`canViewTarget`).
- [ ] **Drift Snooze (`drift_snoozes`, Migration `#41`):**
  - Add `POST/DELETE /api/drift/snooze` to suppress repeat Telegram alerts for a specific drift item for a chosen window (e.g., 24h / 7d) with a mandatory written reason shown in the Overview drift card.

**Done when:**
- An admin configures a dedicated bot token, links their Telegram account via `/start <code>`, and receives a test message without opening any inbound webhook port.
- Triggering a simulated Terraform drift or failed playbook sends a plain-text alert only to linked users authorized for that target, and snoozing the drift suppresses repeat alerts until expiry.

### Stage 15 — Cloudflare R2 Remote State, Native Encrypted Off-Site Backup & Hybrid GitOps (OD-53)
- [ ] **Cloudflare R2 Terraform remote state (`internal/tf/`, Migration `#42`):**
  - Add `state_backend_config` table and Settings UI panel for Cloudflare R2 (`endpoint`, `bucket`, `region = "auto"`, `prefix`, `use_lockfile = true`).
  - Store R2 credentials write-only in `<data>/secrets/r2-backend.json` (`0600`, scrubbed from logs) and wire isolated backend config (`backend.tf` + ephemeral `0600` `-backend-config`) per workspace (`proxmox/<id>`, `cloudflare/<id>`, `aws/<id>`, `stacks/<id>`) without clashing with AWS EC2 provider env vars.
  - Add native **Test R2 Connection** (`aws-sdk-go-v2/service/s3` `HeadBucket`) and guided **Migrate Local State → R2** (`terraform init -migrate-state`) action with pre-migration local backup.
- [ ] **Single-VPS native encrypted off-site disaster recovery (`cmd/infra-node/`, `internal/backup/`, `docs/deploy.md`):**
  - Add `infra-node backup` CLI subcommand (and optional scheduled backup) creating a consistent SQLite snapshot (`VACUUM INTO`) bundled with `keys/` and `secrets/`, encrypted natively via `filippo.io/age`, and uploaded directly to Cloudflare R2 via `aws-sdk-go-v2/service/s3` (no `rclone` or `gpg` required).
  - Document `infra-node restore` and optional Litestream continuous WAL replication to Cloudflare R2 in `docs/deploy.md`.
- [ ] **Hybrid GitOps with Private GitHub Repo (`internal/gitops/`, Migration `#42`):**
  - Invoke the system `git` binary via `internal/run` using a write-only SSH Deploy Key at `<data>/secrets/git_deploy_key` (`0600`) and pinned `known_hosts`.
  - **Outbound (Audit Mirror):** `git_sync_config` automatically commits and pushes redacted/vault-encrypted `ansible/` and `terraform/` snapshots to the private repo after config mutations or successful applies; include a ready-to-use `.github/workflows/iac-check.yml` template (`ansible-lint`, `tflint`, `trivy config`).
  - **Inbound (Code-First Pull):** `git_sources` lets admins bind Custom Playbooks and Custom Terraform Stacks to a private repo branch, tag, or pinned commit SHA with manual/API-triggered `Sync now` and AST guardrail validation on every pull.

**Done when:**
- `Test R2 Connection` succeeds via `service/s3`, a Proxmox or AWS workspace migrates cleanly to Cloudflare R2 with lockfile locking enabled, and `infra-node backup` uploads an `age`-encrypted archive to R2 that decrypts cleanly on restore.
- Saving a host/variable change pushes a clean, secret-free commit to the private GitHub repo, and syncing an Inbound Custom Stack or Playbook pulls the pinned commit, validates it via AST guardrails, and makes it runnable.

### Stage 16 — Senior-Grade Ansible: Task Builder v2, Raw YAML Editor & Guardrail Refinement (OD-54)
- [ ] **Task Builder v2 (`internal/ansible/builder.go`, `web/static/builder.js`):**
  - Backward-compatible `BuilderVersion = 2` (loads v1 `builder_json` seamlessly).
  - Upgrade `copy_file` with optional `validate` (e.g., `nginx -t -c %s`), `backup: true`, and handler mode (`reloaded` | `restarted`, plus `daemon_reload`).
  - Add Play-level options: `serial`, `max_fail_percentage`, and `gather_facts`.
  - Add a collapsible per-task **Advanced** panel across all tasks: `tags`, `when`, `become_user`, and `ignore_errors`.
  - Expand `TaskCatalog` from 7 to **11 curated tasks**: add `http_healthcheck` (`ansible.builtin.uri` + `until`/`retries`/`delay`), `file_path` (`ansible.builtin.file`), `line_in_file` (`ansible.builtin.lineinfile`), and `download_file` (`ansible.builtin.get_url` with `checksum`).
- [ ] **First-class Raw YAML editor (`web/static/builder.js`, `app.js`):**
  - Add live debounced syntax + AST guardrail preview to the Raw YAML editor.
  - Add an **"Insert Task Snippet"** picker generating clean YAML from `TaskCatalog` at the cursor position.
- [ ] **Repo-scoped guardrail refinement (`internal/ansible/playbook_check.go`):**
  - Keep all control-plane blocks (`local_action`, `connection: local`, `delegate_to: localhost`, `lookup`/`query`/`q`, `add_host`, transport var overrides).
  - Allow relative `include_vars` and `ansible.builtin.template` for Git-synced playbooks strictly confined inside the synced repo root (blocking absolute paths, `..`, and escaping symlinks).

**Done when:**
- A v2 Task Builder playbook deploys a config with `validate`, triggers a `reloaded` handler, verifies readiness via `http_healthcheck`, and respects `serial: 1` and `tags`.
- Existing v1 `builder_json` playbooks still open and render without loss.
- Git-synced playbooks using relative `include_vars` and `.j2` templates pass guardrails while path-traversal attempts (`../secrets/...`, `/etc/passwd`) are blocked by unit tests.

### Stage 17 — Visual Dry-Run, Targeted Execution & Persisted Run Permalinks (OD-55)
- [ ] **Persisted runs & permalinks (`internal/store`, Migration `#43`):**
  - Add a `runs` table storing `id` (UUID), `kind`, `target`, `user_id`, `username`, `status`, `dry_run`, `tags`, `failed_hosts_json`, `log_text`, `started_at`, `finished_at` (with configurable retention pruning so SQLite stays compact).
  - Add a `#/runs/<id>` detail view with shareable permalink, log line filter (`All` | `Changed` | `Failed`), and **Copy Failed Error** button.
- [ ] **Visual Dry-Run & Plan Highlighter (`internal/ansible`, `internal/tf/plan.go`, `web/static`):**
  - Ansible: 1-click **Dry Run (`--check --diff`)** button with colored `+`/`-` unified diff rendering in Vanilla JS (zero `innerHTML`, pure DOM nodes).
  - Terraform: visual plan breakdown separating `Add`, `Change`, **`Replace` (high-visibility red badge)**, and `Destroy` before Apply.
- [ ] **Targeted runs & Retry Failed Hosts:**
  - Support dynamic target selection by environment/group/tag (`--limit`) and Ansible `--tags` input.
  - Add a 1-click **"Retry Failed Hosts"** button on partially failed runs, pre-populating `--limit` from `failed_hosts_json`.

**Done when:**
- Running Ansible Dry Run renders colored config diffs without mutating the target host.
- A partially failed multi-host run records `failed_hosts_json`, opens via `#/runs/<id>`, filters down to failed lines, and re-runs only the failed hosts in one click.
- A Terraform plan with a resource replacement highlights `Replace` in red and enforces Stage 13 typed confirmation.

### Stage 18 — Operator Ergonomics, Bastion SSH Reachability & Scoped CI/CD API Tokens (OD-55)
- [ ] **Command Palette (`Ctrl+K`) & host operational context (`web/static`, `internal/remote`):**
  - Keyboard-first `Ctrl+K` palette to jump directly to any host, group, stack, playbook, or common action.
  - Enrich the host probe with `uptime`, a `/var/run/reboot-required` indicator, and a lightweight disk/RAM summary.
  - Display editable **Notes / Runbook URL** on host and group pages (columns arrive in Migration `#40`).
- [ ] **SSH Bastion / `ProxyJump` reachability (`internal/remote`, `internal/ansible/generate.go`):**
  - Support optional `jump_host`, `jump_user`, `jump_port` per host: the Go SSH client dials via the bastion tunnel, and the generated `inventory.ini` emits `ansible_ssh_common_args='-o ProxyJump=...'`.
  - Add a 1-click **"Copy SSH Command"** button on Host Details (auto-including `-p`, `-J`, and the username).
- [ ] **Scoped API Tokens for CI/CD (`internal/web/auth.go`, Migration `#43`):**
  - Add an `api_tokens` table (256-bit random token, SHA-256 hash stored, explicit expiry, one-time display on creation).
  - Support `Authorization: Bearer <token>` on strictly scoped endpoints only (`read:inventory`, `trigger:git_sync`, `trigger:playbook`); deny all admin/secret/user-management endpoints regardless of token.

**Done when:**
- A private-subnet host behind a bastion enrolls, passes SSH health probes, and runs Ansible playbooks via `ProxyJump` without exposing public port 22.
- Pressing `Ctrl+K` navigates to any host or stack in under 2 seconds.
- A GitHub Actions workflow using a `trigger:git_sync` scoped token triggers a sync on `infra-node` and receives `403` if it attempts any out-of-scope endpoint.

---

## After the MVP (not scheduled)
To be chosen later by the owner:
- ~~**Proxmox itself as a configuration target**~~ Promoted to Stage 5 above.
- ~~**GitOps PR workflow (GitHub / GitLab integration)**~~ Promoted to Stage 15 (OD-53) as hybrid GitOps (outbound audit mirror + inbound pinned pull); a full PR-review workflow for IaC changes stays unplanned.
- ~~Roles scoped to groups~~ Promoted to Stage 13 (OD-51).
- ~~Off-site Terraform state and encrypted backup~~ Promoted to Stage 15 (OD-53), with Cloudflare R2 and `filippo.io/age`.
- **SSO / OIDC / SAML** (Google Workspace, Authentik, Keycloak, Okta), OD-51 defers it.
- **Two-Person Approval (*Four-Eyes*)** for larger teams (more than 2 operators), OD-51 defers it.
- **Ansible Galaxy / Collections auto-install** (OD-54 keeps this out; custom roles can be committed inside the private GitOps repo).
- **External secret managers** (HashiCorp Vault, AWS Secrets Manager, SOPS/age) for machine secrets; `age` is used in Stage 15 only for the dashboard's own backup.
- [x] 2FA: mandatory RFC 6238 TOTP for every user (OD-22).
- ~~Notifications (Telegram or email) for offline hosts, failed applies and drift.~~ Headnode owns runtime host telemetry alerts (OD-23); IaC drift, run and SSH alerts are promoted to Stage 14 (OD-52), through `infra-node`'s own Telegram bot.
- [x] Working with headnode (OD-23, OD-41): a headnode URL in Settings (OD-34), **Open in headnode** on a host row and Details dialog, `#/hosts?q=` filter with empty-state actions, and the Add host dialog filled from `#/hosts/add?name=&address=&port=` (filled only with lowercase name normalization, checked like typed input, sent only by Add host).
- ~~Proxmox VMs, not only containers.~~ Promoted to OD-43 Stage 2 above.
- ~~Proxmox snapshots before risky changes.~~ Promoted to Stage 4 above.
- ~~Other Terraform providers (Cloudflare DNS, a cloud VPS).~~ Cloudflare DNS and AWS promoted to OD-49 Stages 10–12 above.
- **GCP Provisioning (optional):** follow OD-49's multi-provider pattern (`provider_targets` `kind = 'gcp'`, `GOOGLE_APPLICATION_CREDENTIALS` `0600` env-injected Service Account JSON, `golang.org/x/oauth2` + stdlib `net/http` JSON for discovery, pinned `hashicorp/google` Custom Stacks first, optional Guided GCE VM later).
- **Additional AWS Guided Blueprints (RDS, S3, VPC, EKS):** covered today via AWS Custom Terraform Stacks (Stage 12); guided forms only if a specific AWS resource becomes a frequent routine workflow.
- Community roles from Ansible Galaxy.
- A web terminal (headnode already does this).
- Building, testing, releasing and deploying app code (OD-25): that is GitHub Actions, started from `workflow-node` (was `factory-node`, OD-50). `infra-node` configures the machines that code runs on.
- **Backups (OD-27)**: a `backup` role applied per group. It installs restic, a systemd timer, the paths, pre-hooks that dump databases (and `age` encryption for very sensitive dumps), and the retention. Each host has its own `rest:` repository and its own password, kept in the vault.
  - A **`backup-gateway` role** for the one machine that runs `rclone serve restic --append-only --private-repos` in front of Google Drive. It writes one htpasswd user per host, and runs the pruning and the weekly `restic copy` of the small, critical repositories to the USB disk.
  - A **restore test** playbook, run on a schedule (`restic check --read-data-subset`, then a restore into a temporary folder).
  - The Drive token and the recovery passwords are the owner's to set up by hand: they are never generated or stored by `infra-node`.

