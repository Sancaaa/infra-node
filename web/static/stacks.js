'use strict';

// Provider-Agnostic Provisioning Sub-Tabs (Targets, Blueprints, Machines, Stacks, Topology)
// & Custom Terraform Stacks (raw HCL) UI — OD-47 Stage 9.
// Loaded after app.js, builder.js, and blueprints.js via <script defer>.

const STACK_STARTER_HCL = `# Raw HCL inside this stack runs in its own isolated Terraform state.
# versions.tf and provider.tf are locked and managed by infra-node
# (var.proxmox_endpoint, var.proxmox_token_id, var.proxmox_insecure, var.ssh_public_key).

resource "proxmox_virtual_environment_pool" "lab_pool" {
  pool_id = "custom-stack"
  comment = "Managed by infra-node custom stack"
}

# Optional: expose output "enroll_hosts" to one-click enroll provisioned guests into Hosts.
# output "enroll_hosts" {
#   value = [{ name = "my-node", address = "192.168.1.90", ssh_user = "ubuntu" }]
# }
`;

const CLOUDFLARE_STACK_STARTER_HCL = `# Raw HCL inside this stack runs in its own isolated Terraform state.
# CLOUDFLARE_API_TOKEN is injected via environment variables (never in .tfvars).

resource "cloudflare_dns_record" "example" {
  zone_id = "YOUR_ZONE_ID"
  name    = "app"
  type    = "A"
  content = "203.0.113.10"
  ttl     = 300
}
`;

const AWS_STACK_STARTER_HCL = `# Raw HCL inside this stack runs in its own isolated Terraform state.
# AWS credentials are injected via environment variables; var.aws_region and var.ssh_public_key are provided.

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

resource "aws_key_pair" "infra_node" {
  key_name_prefix = "infra-node-"
  public_key      = var.ssh_public_key
}

resource "aws_security_group" "web" {
  name_prefix = "infra-node-web-"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "app" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.micro"
  key_name               = aws_key_pair.infra_node.key_name
  vpc_security_group_ids = [aws_security_group.web.id]
  tags = {
    Name = "aws-stack-app"
  }
}

output "enroll_hosts" {
  value = [{
    name     = "aws-stack-app"
    address  = aws_instance.app.public_ip
    ssh_user = "ubuntu"
  }]
}
`;

const AWS_STACK_STARTER_S3_HCL = `# S3 Bucket starter (isolated state; credentials injected via AWS_* env vars).
resource "aws_s3_bucket" "data" {
  bucket_prefix = "infra-node-"
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}
`;

const AWS_STACK_STARTER_RDS_HCL = `# RDS PostgreSQL starter (isolated state; replace password/subnet settings before applying).
resource "aws_db_instance" "pg" {
  identifier          = "infra-node-pg"
  engine              = "postgres"
  engine_version      = "16"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  db_name             = "app"
  username            = "postgres"
  manage_master_user_password = true
  skip_final_snapshot = true
}
`;

const AWS_STACK_TEMPLATES = [
  { id: 'ec2', label: 'EC2 + Security Group + enroll_hosts', hcl: AWS_STACK_STARTER_HCL },
  { id: 's3', label: 'S3 Bucket (encrypted & versioned)', hcl: AWS_STACK_STARTER_S3_HCL },
  { id: 'rds', label: 'RDS PostgreSQL', hcl: AWS_STACK_STARTER_RDS_HCL },
];

function provisionSubTabs(activeTab) {
  const items = [
    { id: 'machines', label: 'Machines', show: true },
    { id: 'dns', label: 'DNS', show: true },
    { id: 'aws', label: 'AWS EC2', show: true },
    { id: 'stacks', label: 'Stacks (Raw HCL)', show: isAdmin() },
    { id: 'blueprints', label: 'Blueprints', show: canOperate() },
    { id: 'targets', label: 'Targets / Providers', show: isAdmin() },
    { id: 'topology', label: 'Topology', show: true },
  ].filter((t) => t.show);

  return h('div', { class: 'hosts-filters prov-tabs' },
    items.map((t) => button(
      t.label,
      'btn btn-small' + (t.id === activeTab ? ' active' : ''),
      () => {
        location.hash = t.id === 'machines' ? '#/machines' : '#/machines?tab=' + t.id;
      }
    )));
}

async function renderTargetsSubTab(container) {
  const [px, prov] = await Promise.all([api('GET', '/api/proxmox'), api('GET', '/api/providers/targets')]);
  if (!px.ok) {
    container.replaceChildren(
      pageHead('Targets / Providers', 'Connect Proxmox VE, Cloudflare, and AWS providers with isolated credentials and Terraform workspaces.'),
      provisionSubTabs('targets'),
      notice(px.data.error));
    return;
  }
  const p = px.data || {};
  const targets = p.targets || [];
  const provTargets = prov.ok ? (prov.data.targets || []) : [];
  const cfTargets = provTargets.filter((t) => t.kind === 'cloudflare');
  const awsTargets = provTargets.filter((t) => t.kind === 'aws');
  const tfInfo = p.terraform;
  const reloadTargets = () => route();

  const addProxmoxBtn = button('Add Proxmox target', 'btn btn-primary', () => proxmoxTargetDialog(null, reloadTargets));
  const addCFBtn = button('Add Cloudflare target', 'btn', () => providerTargetDialog('cloudflare', null, reloadTargets));
  const addAWSBtn = button('Add AWS target', 'btn', () => providerTargetDialog('aws', null, reloadTargets));
  const backupsBtn = targets.length > 0 ? button('State backups…', 'btn', () => stateBackupsDialog(targets)) : null;

  const targetsSection = targets.length === 0
    ? emptyText('No Proxmox VE targets yet. Add a standalone Proxmox VE server for LXC, QEMU VM, and custom stack provisioning.')
    : h('table', {},
      h('thead', {}, h('tr', {}, th('Target'), th('Endpoint', 'col-hide'), th('Discovery'), th('Global defaults', 'col-hide'), th('Machines'), th('', 'col-act'))),
      h('tbody', {}, targets.map((t) => {
        const d = t.discovery;
        const discText = d && d.checked_at
          ? 'PVE ' + (d.version || '?') + ' · ' + (d.nodes || []).length + ' node(s), ' + (d.pools || []).length + ' pool(s), ' + ((d.templates || []).length + (d.vm_templates || []).length) + ' tmpl' + (d.next_vmid ? ' · next ' + d.next_vmid : '')
          : 'Not checked yet';
        const defParts = summarizeDefaults(t.defaults);
        return h('tr', {},
          h('td', { class: 'name' },
            t.name,
            t.is_default ? h('span', { class: 'tag' }, 'Default') : null,
            h('div', { class: 'sub mono' }, t.token_id)),
          h('td', { class: 'col-hide mono' }, t.endpoint, t.insecure ? h('div', { class: 'sub' }, 'self-signed TLS allowed') : null),
          h('td', {}, discText, d && d.checked_at ? h('div', { class: 'sub' }, 'checked ' + ago(d.checked_at)) : null),
          h('td', { class: 'col-hide' }, defParts.length ? defParts.join(' · ') : h('span', { class: 'sub' }, 'None')),
          h('td', { class: 'num' }, String(t.machine_count || 0)),
          h('td', { class: 'col-act' }, rowMenu([
            {
              label: 'Test / Refresh discovery',
              run: async () => {
                const done = toast('Testing ' + t.name + '…');
                const res = await api('POST', '/api/proxmox/targets/' + t.id + '/test', {});
                done();
                if (!res.ok) { infoDialog('Test ' + t.name, notice(res.data.error)); return; }
                infoDialog('Discovery — ' + t.name, renderDiscovery(res.data.discovery));
                reloadTargets();
              },
            },
            d && d.checked_at && {
              label: 'Discovery details…',
              run: () => infoDialog('Discovery — ' + t.name, renderDiscovery(d)),
            },
            { label: 'Global defaults…', run: () => proxmoxTargetDefaultsDialog(t, reloadTargets) },
            { label: 'Edit target…', run: () => proxmoxTargetDialog(t, reloadTargets) },
            !t.is_default && {
              label: 'Set as default',
              run: async () => {
                const res = await api('POST', '/api/proxmox/targets/' + t.id + '/default', {});
                if (!res.ok) { infoDialog('Set default target', notice(res.data.error)); return; }
                reloadTargets();
              },
            },
            {
              label: 'Enroll Proxmox node as Host…',
              run: () => {
                let addr = '';
                try { addr = new URL(t.endpoint).hostname; } catch (e) { /* leave blank */ }
                const nodeName = (d && d.nodes && d.nodes[0] && d.nodes[0].name) || '';
                const hostName = (nodeName || addr || t.name || 'pve').toLowerCase().replace(/[^a-z0-9._-]/g, '-');
                location.hash = '#/hosts';
                addHostDialog({ name: hostName, address: addr, port: 22, user: 'root' });
              },
            },
            {
              label: 'Remove target…',
              danger: true,
              run: () => {
                if (t.machine_count > 0) {
                  infoDialog('Cannot remove ' + t.name, notice('This Proxmox target still has ' + t.machine_count + ' machine(s). Remove or discard them on Machines first.'));
                  return;
                }
                openDialog({
                  title: 'Remove Proxmox target ' + t.name + '?',
                  submitLabel: 'Remove target',
                  danger: true,
                  body: [h('p', {}, 'Deletes target "' + t.name + '" (' + t.endpoint + '), its token secret file, and its empty Terraform workspace.')],
                  onSubmit: async () => {
                    const msg = await submitting('POST', '/api/proxmox/targets/' + t.id + '/delete', {});
                    if (msg) return msg;
                    reloadTargets();
                    return null;
                  },
                });
              },
            },
          ], 'Actions for ' + t.name)));
      })));

  const renderProviderSection = (kind, list) => {
    const isAWS = kind === 'aws';
    if (list.length === 0) {
      return emptyText(isAWS
        ? 'No AWS targets yet. Add IAM credentials (stored 0600 and injected via AWS_* env vars) to launch Guided EC2 instances or run AWS Custom Stacks.'
        : 'No Cloudflare targets yet. Add an API token (stored 0600 and injected via CLOUDFLARE_API_TOKEN) to manage DNS records or Cloudflare Custom Stacks.');
    }
    return h('table', {},
      h('thead', {}, h('tr', {},
        th('Target'),
        th(isAWS ? 'Region' : 'Account ID', 'col-hide'),
        th('Credentials'),
        th('Discovery', 'col-hide'),
        th('Defaults', 'col-hide'),
        th(isAWS ? 'Stacks / EC2' : 'Stacks / DNS'),
        th('', 'col-act'))),
      h('tbody', {}, list.map((t) => {
        const cfg = t.config || {};
        const meta = isAWS ? (cfg.region || '—') : (cfg.account_id || '—');
        const zones = (!isAWS && t.discovery && Array.isArray(t.discovery.zones)) ? t.discovery.zones : [];
        const vpcs = (isAWS && t.discovery && Array.isArray(t.discovery.vpcs)) ? t.discovery.vpcs : [];
        const defParts = isAWS
          ? (typeof summarizeAWSDefaults === 'function' ? summarizeAWSDefaults(t.defaults) : [])
          : (typeof summarizeCloudflareDefaults === 'function' ? summarizeCloudflareDefaults(t.defaults) : []);
        const usedCount = (t.stack_count || 0) + (isAWS ? (t.ec2_count || 0) : (t.dns_count || 0));
        return h('tr', {},
          h('td', { class: 'name' }, t.name, t.is_default ? h('span', { class: 'tag' }, 'Default') : null),
          h('td', { class: 'col-hide mono' }, meta),
          h('td', {}, dot(t.configured ? 'ok' : 'bad'), t.configured ? 'Configured' : 'Missing secret'),
          h('td', { class: 'col-hide' }, t.discovery
            ? [
              h('span', {}, isAWS
                ? ('Acct ' + (t.discovery.account_id || '—') + ' · ' + vpcs.length + ' VPC' + (vpcs.length === 1 ? '' : 's'))
                : (zones.length + ' zone' + (zones.length === 1 ? '' : 's'))),
              t.discovery.checked_at ? h('div', { class: 'sub' }, ago(t.discovery.checked_at)) : null,
            ]
            : h('span', { class: 'sub' }, 'Not tested')),
          h('td', { class: 'col-hide sub' }, defParts.length ? defParts.join(' · ') : '—'),
          h('td', { class: 'num' }, isAWS ? ((t.stack_count || 0) + ' / ' + (t.ec2_count || 0)) : ((t.stack_count || 0) + ' / ' + (t.dns_count || 0))),
          h('td', { class: 'col-act' }, rowMenu([
            {
              label: 'Test / Refresh discovery',
              run: async () => {
                const res = await api('POST', '/api/providers/targets/' + t.id + '/test', {});
                if (!res.ok) { infoDialog((isAWS ? 'AWS' : 'Cloudflare') + ' test failed', notice(res.data.error)); return; }
                if (isAWS) {
                  const d = res.data.discovery || {};
                  toast('Account ' + (d.account_id || 'verified') + ' · ' + ((d.vpcs || []).length) + ' VPC(s)');
                } else {
                  const zCount = (res.data.discovery && res.data.discovery.zones) ? res.data.discovery.zones.length : 0;
                  toast('Token active · ' + zCount + ' zone' + (zCount === 1 ? '' : 's') + ' discovered');
                }
                reloadTargets();
              },
            },
            t.discovery && {
              label: 'Discovery details…',
              run: () => infoDialog(
                (isAWS ? 'AWS discovery — ' : 'Cloudflare discovery — ') + t.name,
                isAWS ? renderAWSDiscovery(t.discovery) : renderCloudflareDiscovery(t.discovery)),
            },
            {
              label: 'Defaults…',
              run: () => (isAWS ? awsDefaultsDialog(t, reloadTargets) : cloudflareDefaultsDialog(t, reloadTargets)),
            },
            { label: 'Edit target…', run: () => providerTargetDialog(kind, t, reloadTargets) },
            !t.is_default && {
              label: 'Set as default',
              run: async () => {
                const res = await api('POST', '/api/providers/targets/' + t.id + '/default', {});
                if (!res.ok) { infoDialog('Set default target', notice(res.data.error)); return; }
                reloadTargets();
              },
            },
            {
              label: 'Remove target…',
              danger: true,
              run: () => {
                if (usedCount > 0) {
                  infoDialog('Cannot remove ' + t.name, notice(isAWS
                    ? ('This target is still used by ' + (t.stack_count || 0) + ' stack(s) and ' + (t.ec2_count || 0) + ' EC2 instance(s). Remove those first.')
                    : ('This target is still used by ' + (t.stack_count || 0) + ' stack(s) and ' + (t.dns_count || 0) + ' DNS record(s). Remove those first.')));
                  return;
                }
                openDialog({
                  title: 'Remove ' + (isAWS ? 'AWS' : 'Cloudflare') + ' target ' + t.name + '?',
                  submitLabel: 'Remove target',
                  danger: true,
                  body: [h('p', {}, 'Deletes target "' + t.name + '" and its 0600 credentials file.')],
                  onSubmit: async () => {
                    const msg = await submitting('POST', '/api/providers/targets/' + t.id + '/delete', {});
                    if (msg) return msg;
                    reloadTargets();
                    return null;
                  },
                });
              },
            },
          ], 'Actions for ' + t.name)));
      })));
  };

  container.replaceChildren(...[
    pageHead('Targets / Providers', 'Manage Proxmox VE, Cloudflare, and AWS connections with isolated credentials and Terraform workspaces.', backupsBtn),
    provisionSubTabs('targets'),
    tfInfo && !tfInfo.installed ? notice(tfInfo.hint) : null,
    tfInfo && tfInfo.installed ? h('p', { class: 'sub' }, tfInfo.version) : null,
    !prov.ok ? notice(prov.data.error) : null,
    sectionHead('Proxmox VE', 'Hypervisor targets for LXC containers, QEMU VMs, discovery, and custom stacks.', addProxmoxBtn),
    targetsSection,
    sectionHead('Cloudflare', 'API token targets injected via CLOUDFLARE_API_TOKEN for custom Terraform stacks.', addCFBtn),
    renderProviderSection('cloudflare', cfTargets),
    sectionHead('AWS', 'IAM credential targets injected via AWS_* environment variables for custom Terraform stacks.', addAWSBtn),
    renderProviderSection('aws', awsTargets),
  ].filter(Boolean));
}

function providerTargetDialog(kind, existing, onSaved) {
  const isEdit = Boolean(existing && existing.id);
  const isAWS = kind === 'aws';
  const cfg = (existing && existing.config) || {};
  const name = input({
    type: 'text',
    value: (existing && existing.name) || '',
    placeholder: isAWS ? 'aws-prod' : 'cf-main',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
  });
  const accountID = !isAWS ? input({
    type: 'text',
    value: cfg.account_id || '',
    placeholder: 'Optional 32-char Cloudflare account ID',
    autocapitalize: 'none',
    spellcheck: 'false',
  }) : null;
  const apiToken = !isAWS ? input({
    type: 'password',
    autocomplete: 'new-password',
    placeholder: isEdit && existing.has_secret ? 'Leave blank to keep existing token' : 'Cloudflare API token',
    required: isEdit && existing.has_secret ? null : '',
  }) : null;

  const region = isAWS ? input({
    type: 'text',
    value: cfg.region || 'us-east-1',
    placeholder: 'us-east-1',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
  }) : null;
  const accessKeyID = isAWS ? input({
    type: 'password',
    autocomplete: 'off',
    placeholder: isEdit && existing.has_secret ? 'Leave blank to keep existing Access Key ID' : 'AKIA...',
    required: isEdit && existing.has_secret ? null : '',
  }) : null;
  const secretKey = isAWS ? input({
    type: 'password',
    autocomplete: 'new-password',
    placeholder: isEdit && existing.has_secret ? 'Leave blank to keep existing Secret Key' : 'AWS Secret Access Key',
    required: isEdit && existing.has_secret ? null : '',
  }) : null;
  const sessionToken = isAWS ? input({
    type: 'password',
    autocomplete: 'off',
    placeholder: 'Optional STS session token',
  }) : null;

  openDialog({
    title: (isEdit ? 'Edit ' : 'Add ') + (isAWS ? 'AWS' : 'Cloudflare') + ' target',
    submitLabel: isEdit ? 'Save target' : 'Add target',
    body: isAWS
      ? [
        h('p', { class: 'sub' }, 'Credentials are stored in a 0600 file and injected exclusively via AWS_* subprocess environment variables.'),
        field('Target slug name', name),
        field('AWS region', region),
        field('Access Key ID', accessKeyID),
        field('Secret Access Key', secretKey),
        field('Session Token (optional)', sessionToken),
      ]
      : [
        h('p', { class: 'sub' }, 'API tokens are stored in a 0600 file and injected exclusively via CLOUDFLARE_API_TOKEN.'),
        field('Target slug name', name),
        field('Account ID (optional)', accountID),
        field('API Token', apiToken),
      ],
    onSubmit: async () => {
      const payload = isAWS
        ? {
          kind: 'aws',
          name: name.value.trim(),
          region: region.value.trim(),
          access_key_id: accessKeyID.value.trim(),
          secret_access_key: secretKey.value.trim(),
          session_token: sessionToken.value.trim(),
        }
        : {
          kind: 'cloudflare',
          name: name.value.trim(),
          account_id: accountID.value.trim(),
          api_token: apiToken.value.trim(),
        };
      const path = isEdit ? '/api/providers/targets/' + existing.id : '/api/providers/targets';
      const msg = await submitting('POST', path, payload);
      if (msg) return msg;
      if (onSaved) onSaved();
      else route();
      return null;
    },
  });
}

async function renderBlueprintsSubTab(container) {
  const [bpRes, pxRes, dnsRes, awsRes] = await Promise.all([
    api('GET', '/api/blueprints'),
    api('GET', '/api/proxmox/targets'),
    api('GET', '/api/dns'),
    api('GET', '/api/aws/ec2'),
  ]);
  if (!bpRes.ok) {
    container.replaceChildren(pageHead('Blueprints'), provisionSubTabs('blueprints'), notice(bpRes.data.error));
    return;
  }
  const blueprints = bpRes.data.blueprints || [];
  const targets = pxRes && pxRes.ok ? (pxRes.data.targets || []) : [];
  const targetNames = new Map(targets.map((t) => [t.id, t.name]));
  const hasConfigured = targets.some((t) => t.configured);
  const dnsData = dnsRes && dnsRes.ok ? dnsRes.data : null;
  const hasCFConfigured = Boolean(dnsData && dnsData.configured);
  const awsData = awsRes && awsRes.ok ? awsRes.data : null;
  const hasAWSConfigured = Boolean(awsData && awsData.configured);

  const newBtn = isAdmin()
    ? button('+ New custom blueprint', 'btn btn-primary', () => customBlueprintEditorDialog(null, targets, route))
    : null;
  const deployBtnFor = (bpID) => hasConfigured
    ? button(isAdmin() ? 'Deploy…' : 'Request…', 'btn btn-small btn-primary', () => {
      if (isAdmin()) createMachineDialog(bpID);
      else requestMachineDialog(bpID);
    })
    : null;
  const cfDeployBtn = isAdmin() && hasCFConfigured && typeof dnsRecordDialog === 'function'
    ? button('Deploy…', 'btn btn-small btn-primary', () => dnsRecordDialog(null, dnsData, () => { location.hash = '#/machines?tab=dns'; }))
    : (isAdmin() ? button('Configure Cloudflare…', 'btn btn-small', () => { location.hash = '#/machines?tab=targets'; }) : null);
  const awsDeployBtn = isAdmin() && hasAWSConfigured && typeof ec2Dialog === 'function'
    ? button('Deploy…', 'btn btn-small btn-primary', () => ec2Dialog(null, awsData, () => { location.hash = '#/machines?tab=aws'; }))
    : (isAdmin() ? button('Configure AWS…', 'btn btn-small', () => { location.hash = '#/machines?tab=targets'; }) : null);

  const customSection = blueprints.length === 0
    ? h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'No custom blueprints yet'),
      h('div', {}, 'Admins can build constrained LXC or VM templates with locked pools, storages, templates, and size caps.'),
      newBtn)
    : h('table', {},
      h('thead', {}, h('tr', {}, th('Blueprint'), th('Kind'), th('Target', 'col-hide'), th('Locked fields'), th('', 'col-act'))),
      h('tbody', {}, blueprints.map((b) => h('tr', {},
        h('td', { class: 'name' }, b.title, h('div', { class: 'sub mono' }, 'custom:' + b.name)),
        h('td', {}, h('span', { class: 'tag' }, b.kind.toUpperCase())),
        h('td', { class: 'col-hide' }, b.target_id ? (targetNames.get(b.target_id) || 'Target #' + b.target_id) : 'Any'),
        h('td', { class: 'sub' }, (b.schema && b.schema.locked_fields && b.schema.locked_fields.length) ? b.schema.locked_fields.join(', ') : '—'),
        h('td', { class: 'col-act' },
          deployBtnFor('custom:' + b.name),
          isAdmin() ? ' ' : null,
          isAdmin() ? button('Edit', 'btn btn-small', () => customBlueprintEditorDialog(b, targets, route)) : null,
          isAdmin() ? ' ' : null,
          isAdmin() ? button('Delete', 'btn btn-small danger-text', async () => {
            const dr = await api('POST', '/api/blueprints/' + b.id + '/delete', {});
            if (!dr.ok) infoDialog('Delete blueprint', notice(dr.data.error));
            else route();
          }) : null)))));

  container.replaceChildren(...[
    pageHead('Blueprints', 'Reusable LXC, QEMU VM, and Cloudflare DNS blueprints with live HCL preview.', newBtn),
    provisionSubTabs('blueprints'),
    sectionHead('Built-in Blueprints & Presets', 'Standard templates ready to deploy or request.'),
    h('div', { class: 'bp-grid' },
      ...MACHINE_BLUEPRINTS.map((def) => h('div', { class: 'bp-card' },
        h('div', { class: 'bp-card-head' },
          h('span', { class: 'bp-card-title' }, def.title),
          h('span', { class: 'tag' }, def.kind.toUpperCase())),
        h('div', { class: 'sub bp-card-desc' }, def.subtitle),
        h('div', { class: 'toolbar' }, deployBtnFor(def.id)))),
      h('div', { class: 'bp-card' },
        h('div', { class: 'bp-card-head' },
          h('span', { class: 'bp-card-title' }, 'Cloudflare DNS Record'),
          h('span', { class: 'tag' }, 'DNS')),
        h('div', { class: 'sub bp-card-desc' }, 'Guided A, AAAA, CNAME, TXT, or MX record with Host/Machine IP picker, zone conflict checks, and live HCL preview.'),
        h('div', { class: 'toolbar' }, cfDeployBtn)),
      h('div', { class: 'bp-card' },
        h('div', { class: 'bp-card-head' },
          h('span', { class: 'bp-card-title' }, 'AWS EC2 Instance'),
          h('span', { class: 'tag' }, 'AWS')),
        h('div', { class: 'sub bp-card-desc' }, 'Guided EC2 VM with VPC/Subnet/AMI discovery, Security Group rules, cost guardrails, and automatic Host enrollment.'),
        h('div', { class: 'toolbar' }, awsDeployBtn))),
    sectionHead('Custom Blueprints (Mini Foundry)', 'Constrained organization templates with locked fields and size caps.'),
    customSection,
  ].filter(Boolean));
}

async function renderTopologySubTab(container) {
  const r = await api('GET', '/api/topology');
  if (!r.ok) {
    container.replaceChildren(pageHead('Topology'), provisionSubTabs('topology'), notice(r.data.error));
    return;
  }
  const nodes = r.data.nodes || [];
  container.replaceChildren(
    pageHead('Topology', 'Read-only map from Proxmox targets and nodes to machines, groups, and applied Ansible roles.'),
    provisionSubTabs('topology'),
    renderTopologyTree(nodes));
}

async function renderStacksSubTab(container) {
  const [stRes, pxRes, provRes, gitSrcRes] = await Promise.all([
    api('GET', '/api/stacks'),
    api('GET', '/api/proxmox/targets'),
    api('GET', '/api/providers/targets'),
    isAdmin() ? api('GET', '/api/git/sources') : Promise.resolve({ ok: false }),
  ]);
  if (!stRes.ok) {
    container.replaceChildren(pageHead('Custom Terraform Stacks'), provisionSubTabs('stacks'), notice(stRes.data.error));
    return;
  }
  const { stacks = [], terraform } = stRes.data;
  const gitByStack = new Map();
  if (gitSrcRes && gitSrcRes.ok) {
    for (const s of (gitSrcRes.data.sources || [])) {
      if (s.kind === 'stack') gitByStack.set(s.target_name, s);
    }
  }
  const pxTargets = pxRes && pxRes.ok ? (pxRes.data.targets || []) : [];
  const provTargets = provRes && provRes.ok ? (provRes.data.targets || []) : [];
  const allTargets = {
    proxmox: pxTargets,
    cloudflare: provTargets.filter((t) => t.kind === 'cloudflare'),
    aws: provTargets.filter((t) => t.kind === 'aws'),
  };
  const anyConfigured = pxTargets.some((t) => t.configured) || provTargets.some((t) => t.configured);

  const newBtn = anyConfigured
    ? button('New custom stack', 'btn btn-primary', () => stackEditorDialog(null, allTargets, route))
    : null;

  const body = stacks.length === 0
    ? h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'No custom Terraform stacks yet'),
      h('div', {}, anyConfigured
        ? 'Write raw HCL in isolated workspaces for Proxmox, Cloudflare, or AWS — guarded by AST HCL checks.'
        : 'Configure a Proxmox, Cloudflare, or AWS target in Targets / Providers first before creating a Terraform stack.'),
      newBtn)
    : h('table', {},
      h('thead', {}, h('tr', {}, th('Stack'), th('Provider'), th('Target', 'col-hide'), th('Resources'), th('Last applied', 'col-hide'), th('', 'col-act'))),
      h('tbody', {}, stacks.map((st) => {
        const gsrc = gitByStack.get(st.name);
        return h('tr', {},
          h('td', { class: 'name' }, st.title || st.name, envBadge(st.environment),
            gsrc ? h('span', { class: 'tag', title: gsrc.repo_url + ' @ ' + gsrc.ref }, 'Git: ' + gsrc.ref) : null,
            h('div', { class: 'sub mono' }, st.name)),
          h('td', {}, h('span', { class: 'tag' }, (st.provider_kind || 'proxmox').toUpperCase())),
          h('td', { class: 'col-hide' }, st.target_name || ('Target #' + st.target_id)),
          h('td', { class: 'num' }, st.active_resources ? String(st.active_resources) + ' active' : h('span', { class: 'sub' }, '0')),
          h('td', { class: 'col-hide' }, st.last_applied_at ? when(st.last_applied_at) : h('span', { class: 'sub' }, 'Never')),
          h('td', { class: 'col-act' }, rowMenu([
            gsrc && {
              label: 'Sync from Git (' + gsrc.ref + ')',
              run: async () => {
                const sr = await api('POST', '/api/git/sources/' + gsrc.id + '/sync', {});
                if (!sr.ok) { infoDialog('Sync stack from Git', notice(sr.data.error)); return; }
                route();
              },
            },
            { label: 'Edit HCL…', run: () => stackEditorDialog(st, allTargets, route) },
            st.configured && { label: 'Plan & Apply…', run: () => stackPlanDialog(st, 'plan') },
            st.configured && st.active_resources > 0 && { label: 'Check drift', run: () => runStackDriftCheck(st) },
            st.configured && st.active_resources > 0 && { label: 'Enroll outputs to Hosts…', run: () => enrollStackDialog(st) },
            { label: 'State backups…', run: () => stackBackupsDialog(st) },
            { label: 'Export .zip', run: () => downloadExport('/api/stacks/' + st.id + '/export', 'terraform-stack-' + st.name + '.zip') },
            st.configured && st.active_resources > 0 && { label: 'Destroy resources…', danger: true, run: () => stackPlanDialog(st, 'destroy') },
            { label: st.active_resources > 0 ? 'Unmanage & Delete…' : 'Delete…', danger: true, run: () => deleteStackDialog(st) },
          ], 'Actions for ' + st.name)));
      })));

  container.replaceChildren(...[
    pageHead('Custom Terraform Stacks', 'Raw HCL workspaces completely isolated from Blueprint-managed Machines state.', newBtn),
    provisionSubTabs('stacks'),
    terraform && !terraform.installed ? notice(terraform.hint) : null,
    body,
  ].filter(Boolean));
}

function starterHCLForProvider(kind) {
  if (kind === 'cloudflare') return CLOUDFLARE_STACK_STARTER_HCL;
  if (kind === 'aws') return AWS_STACK_STARTER_HCL;
  return STACK_STARTER_HCL;
}

async function stackEditorDialog(existing, targetsInput, onSaved) {
  const isEdit = Boolean(existing && existing.id);
  let byProvider = targetsInput;
  if (!byProvider || Array.isArray(byProvider)) {
    const [px, prov] = await Promise.all([api('GET', '/api/proxmox/targets'), api('GET', '/api/providers/targets')]);
    const pxTargets = px && px.ok ? (px.data.targets || []) : [];
    const provTargets = prov && prov.ok ? (prov.data.targets || []) : [];
    byProvider = {
      proxmox: pxTargets,
      cloudflare: provTargets.filter((t) => t.kind === 'cloudflare'),
      aws: provTargets.filter((t) => t.kind === 'aws'),
    };
  }
  const availableProviders = ['proxmox', 'cloudflare', 'aws'].filter((k) => (byProvider[k] || []).length > 0);
  if (availableProviders.length === 0) {
    infoDialog('Custom Terraform Stack', notice('Add and configure a Proxmox, Cloudflare, or AWS target under Machines → Targets / Providers first.'));
    return;
  }

  const initKind = (existing && existing.provider_kind && availableProviders.includes(existing.provider_kind))
    ? existing.provider_kind
    : availableProviders[0];

  const name = input({
    type: 'text',
    value: (existing && (existing.name || existing.suggestedName)) || '',
    placeholder: 'lab-pool-stack',
    required: '',
    autocapitalize: 'none',
    spellcheck: 'false',
  });
  const title = input({
    type: 'text',
    value: (existing && existing.title) || '',
    placeholder: 'Optional friendly title',
  });
  const desc = input({
    type: 'text',
    value: (existing && existing.description) || '',
    placeholder: 'Optional description',
  });
  const providerLabels = { proxmox: 'Proxmox VE', cloudflare: 'Cloudflare', aws: 'AWS' };
  const providerSel = h('select', { class: 'input' },
    availableProviders.map((k) => h('option', { value: k, selected: k === initKind }, providerLabels[k])));
  if (isEdit && existing.active_resources > 0) {
    providerSel.disabled = true;
  }
  const targetSel = h('select', { class: 'input' });
  const envSel = envSelect((existing && existing.environment) || 'prod');
  const hclBox = h('textarea', {
    class: 'input editor',
    rows: '16',
    spellcheck: 'false',
    required: '',
  }, (existing && (existing.hcl_content || existing.prefillHCL)) || starterHCLForProvider(initKind));
  const valOut = h('div');

  const syncTargetsForProvider = () => {
    const kind = providerSel.value;
    const list = byProvider[kind] || [];
    const configured = list.filter((t) => t.configured);
    const pool = configured.length > 0 ? configured : list;
    const picked = (existing && existing.provider_kind === kind && existing.target_id && pool.find((t) => t.id === existing.target_id))
      || pool.find((t) => t.is_default) || pool[0];
    targetSel.replaceChildren(...pool.map((t) => h('option', { value: String(t.id), selected: picked && t.id === picked.id }, t.name)));
  };
  syncTargetsForProvider();

  const isKnownStarter = (raw) => {
    const s = raw.trim();
    return s === STACK_STARTER_HCL.trim() ||
      s === CLOUDFLARE_STACK_STARTER_HCL.trim() ||
      AWS_STACK_TEMPLATES.some((tpl) => s === tpl.hcl.trim());
  };

  const awsTmplSel = h('select', { class: 'input' },
    AWS_STACK_TEMPLATES.map((tpl) => h('option', { value: tpl.id }, tpl.label)));
  const awsTmplRow = field('AWS starter template', awsTmplSel);
  const syncAWSTemplateRow = () => {
    awsTmplRow.hidden = isEdit || providerSel.value !== 'aws';
  };
  syncAWSTemplateRow();
  awsTmplSel.addEventListener('change', () => {
    const tpl = AWS_STACK_TEMPLATES.find((x) => x.id === awsTmplSel.value);
    if (tpl) hclBox.value = tpl.hcl;
  });

  providerSel.addEventListener('change', () => {
    syncTargetsForProvider();
    syncAWSTemplateRow();
    if (!isEdit && !(existing && existing.prefillHCL)) {
      if (isKnownStarter(hclBox.value)) {
        hclBox.value = starterHCLForProvider(providerSel.value);
      }
    }
  });

  openDialog({
    title: isEdit ? 'Edit stack: ' + existing.name : 'New custom Terraform stack',
    submitLabel: 'Validate & save',
    busyLabel: 'Validating HCL… (first AWS init may take several minutes)',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'infra-node manages versions.tf and provider.tf for your chosen Target automatically. Provisioners, module blocks, manual provider blocks, local/external providers, host file functions, and cross-provider resources are blocked by AST checks.'),
      h('div', { class: 'row three' },
        field('Stack slug name', name),
        field('Provider', providerSel),
        field('Target', targetSel)),
      h('div', { class: 'row three' },
        field('Environment', envSel),
        field('Title (optional)', title),
        field('Description (optional)', desc)),
      awsTmplRow,
      field('main.tf (HCL)', hclBox),
      valOut,
    ],
    onSubmit: async () => {
      valOut.replaceChildren();
      const endpoint = isEdit ? '/api/stacks/' + existing.id : '/api/stacks';
      const r = await api('POST', endpoint, {
        name: name.value.trim(),
        title: title.value.trim(),
        description: desc.value.trim(),
        provider_kind: providerSel.value,
        environment: envSel.value,
        target_id: Number(targetSel.value),
        hcl_content: hclBox.value,
      });
      if (!r.ok) {
        if (r.data.detail || r.data.commands) {
          valOut.replaceChildren(...[problem(r.data), ranBlock(r.data.commands)].filter(Boolean));
          return KEEP_OPEN;
        }
        return r.data.error;
      }
      if (onSaved) onSaved();
      else route();
      toast('Validated & saved stack ' + name.value.trim());
      return null;
    },
  });
}

function stackPlanDialog(st, mode) {
  const isDestroy = mode === 'destroy';
  const initHint = st.provider_kind === 'aws'
    ? ' (first AWS init downloads ~600 MB hashicorp/aws provider binary and may take up to 10 minutes)'
    : '';
  const box = h('div', {}, h('p', { class: 'sub' }, 'Running terraform plan for stack ' + st.name + initHint + '…'));
  let dlg = null;

  dlg = openDialog({
    title: (isDestroy ? 'Destroy stack ' : 'Plan stack ') + st.name,
    submitLabel: '',
    wide: true,
    body: [box],
  });

  api('POST', '/api/stacks/' + st.id + '/plan', { mode: mode || 'plan' }).then((r) => {
    if (!dlg.isConnected) return;
    if (!r.ok) {
      box.replaceChildren(...[problem(r.data), ranBlock(r.data.commands)].filter(Boolean));
      return;
    }
    const { plan, plain_summary, changes, guardrails, applicable, commands, environment, target_name, requires_confirm } = r.data;
    const needsAck = Boolean(guardrails && guardrails.status === 'warning');
    const confirmTargetName = target_name || st.name;
    const stackEnv = environment || st.environment || 'prod';
    const needsConfirm = applicable && Boolean(requires_confirm || stackEnv === 'prod' || isDestroy);
    let acked = false;
    let applyBtn = null;
    const syncApply = () => {
      if (!applyBtn) return;
      applyBtn.disabled = (needsAck && !acked) || (confirmCtrl && !confirmCtrl.isValid());
    };
    const confirmCtrl = needsConfirm ? typedConfirmControl(
      confirmTargetName,
      (stackEnv === 'prod' ? 'PROD STACK · ' : 'DESTRUCTIVE PLAN · ') + confirmTargetName,
      syncApply
    ) : null;
    if (applicable) {
      applyBtn = button(isDestroy ? 'Confirm & Destroy' : 'Apply stack plan', isDestroy ? 'btn btn-danger' : 'btn btn-primary', () => {
        if (confirmCtrl && !confirmCtrl.isValid()) return;
        dlg.close();
        runStackApplyStream(st, {
          plan_id: plan.id,
          ...(confirmCtrl ? { confirm_target: confirmCtrl.value() } : {}),
          ...(needsAck ? { acknowledged_warnings: guardrails.items || [] } : {}),
        });
      });
      syncApply();
    }
    box.replaceChildren(...[
      h('p', {}, envBadge(stackEnv), ' ', plain_summary),
      renderPlanBreakdownBar(plan.summary),
      changes && changes.length ? planChangesTable(changes) : null,
      renderGuardrailsBox(guardrails, needsAck ? (v) => { acked = v; syncApply(); } : null),
      confirmCtrl ? confirmCtrl.node : null,
      applyBtn ? h('div', { class: 'toolbar' }, applyBtn) : null,
      ranBlock(commands),
    ].filter(Boolean));
  });
}

function runStackApplyStream(st, payload) {
  const pre = h('pre', { class: 'log' }, '');
  const statusEl = h('div', { class: 'log-status' }, 'Applying stack ' + st.name + '…');
  const postWrap = h('div');
  const dlg = openDialog({
    title: 'Applying stack ' + st.name,
    submitLabel: '',
    wide: true,
    body: [statusEl, pre, postWrap],
  });

  apiStream('/api/stacks/' + st.id + '/apply', payload, (line) => {
    pre.textContent += line;
    pre.scrollTop = pre.scrollHeight;
  }).then((res) => {
    if (!dlg.isConnected) return;
    const out = res.result || {};
    if (res.error || out.error) {
      statusEl.replaceChildren(notice(res.error || out.error));
      return;
    }
    statusEl.replaceChildren(h('div', { class: 'notice ok-box' },
      'Stack applied cleanly (' + (out.active_resources || 0) + ' active resource(s)).'));
    const cands = out.enrolled_candidates || [];
    const postBtns = [];
    if (cands.length > 0) {
      postBtns.push(button('Enroll ' + cands.length + ' output host(s) into Hosts…', 'btn btn-primary', () => {
        dlg.close();
        enrollStackDialog(st, cands);
      }));
    }
    if (out.run_id) {
      postBtns.push(button('Open permalink log', 'btn btn-small', () => openRunPermalink(out.run_id)));
    }
    if (postBtns.length > 0) {
      postWrap.replaceChildren(h('div', { class: 'toolbar me-gap' }, ...postBtns));
    }
    route();
  });
}

async function runStackDriftCheck(st) {
  const done = toast('Checking drift for stack ' + st.name + '…');
  const r = await api('POST', '/api/stacks/' + st.id + '/plan', { mode: 'drift' });
  done();
  if (!r.ok) {
    infoDialog('Stack drift check', problem(r.data));
    return;
  }
  const items = r.data.drift || [];
  infoDialog('Drift — ' + st.name,
    items.length === 0
      ? [h('p', {}, 'No drift found in stack ' + st.name + '.'), ranBlock(r.data.commands)]
      : [h('ul', {}, items.map((d) => h('li', {}, d.sentence || d.machine))), ranBlock(r.data.commands)]);
}

async function enrollStackDialog(st, initialCandidates) {
  const cands = initialCandidates || [];
  const boxes = cands.map((c) => ({ c, box: h('input', { type: 'checkbox', checked: true }) }));
  if (boxes.length === 0) {
    const done = toast('Reading stack outputs…');
    const r = await api('POST', '/api/stacks/' + st.id + '/enroll', { hosts: [] });
    done();
    if (!r.ok) { infoDialog('Enroll stack hosts', notice(r.data.error)); return; }
    infoDialog('Enroll stack hosts', h('div', {},
      (r.data.added && r.data.added.length) ? h('p', {}, 'Enrolled: ' + r.data.added.join(', ')) : null,
      (r.data.skipped && r.data.skipped.length) ? notice('Skipped: ' + r.data.skipped.join('; ')) : null));
    route();
    return;
  }
  openDialog({
    title: 'Enroll hosts from stack ' + st.name,
    submitLabel: 'Enroll selected hosts',
    busyLabel: 'Checking SSH & TOFU…',
    body: [
      h('p', { class: 'sub' }, 'Enrolls guests exposed by output "enroll_hosts" into Hosts using the dashboard\'s SSH key.'),
      h('div', { class: 'choices' }, boxes.map((b) => check(b.box, [b.c.name, ' ', h('span', { class: 'sub mono' }, b.c.ssh_user + '@' + b.c.address)]))),
    ],
    onSubmit: async () => {
      const selected = boxes.filter((b) => b.box.checked).map((b) => b.c);
      if (!selected.length) return 'Select at least one host.';
      const r = await api('POST', '/api/stacks/' + st.id + '/enroll', { hosts: selected });
      if (!r.ok) return r.data.error;
      route();
      infoDialog('Enroll result', h('div', {},
        r.data.added && r.data.added.length ? h('p', {}, 'Added: ' + r.data.added.join(', ')) : null,
        r.data.skipped && r.data.skipped.length ? notice('Skipped: ' + r.data.skipped.join('; ')) : null));
      return null;
    },
  });
}

function deleteStackDialog(st) {
  const hasActive = st.active_resources > 0;
  const unmanageBox = hasActive ? h('input', { type: 'checkbox' }) : null;
  openDialog({
    title: (hasActive ? 'Unmanage & delete stack ' : 'Delete stack ') + st.name + '?',
    submitLabel: 'Delete stack',
    danger: true,
    body: [
      h('p', {}, hasActive
        ? 'This stack still tracks ' + st.active_resources + ' active resource(s) in terraform.tfstate. Run Destroy first, or tick Unmanage below to remove only the stack directory from infra-node.'
        : 'Removes this custom stack and its Terraform workspace directory.'),
      unmanageBox ? check(unmanageBox, 'Unmanage (leave Proxmox resources running and delete state)') : null,
    ],
    onSubmit: async () => {
      if (unmanageBox && !unmanageBox.checked) return 'Tick Unmanage to confirm deleting a stack with active resources, or run Destroy first.';
      const r = await api('POST', '/api/stacks/' + st.id + '/delete', { unmanage: Boolean(unmanageBox && unmanageBox.checked) });
      if (!r.ok) return r.data.error;
      route();
      return null;
    },
  });
}

async function stackBackupsDialog(st) {
  const r = await api('GET', '/api/stacks/' + st.id + '/backups');
  if (!r.ok) { infoDialog('Stack backups', notice(r.data.error)); return; }
  const backups = r.data.backups || [];
  const preview = h('div');
  let dlg = null;

  const list = backups.length === 0
    ? h('p', { class: 'sub' }, 'No state backups saved for this stack yet.')
    : h('table', {},
      h('thead', {}, h('tr', {}, th('Backup'), th('Taken'), th('Size'), th('', 'col-act'))),
      h('tbody', {}, backups.map((b) => h('tr', {},
        h('td', { class: 'mono' }, b.id),
        h('td', {}, when(b.created_at)),
        h('td', { class: 'num' }, b.size + ' B'),
        h('td', { class: 'col-act' },
          button('Preview', 'btn btn-small', async () => {
            preview.replaceChildren(h('p', { class: 'sub' }, 'Running plan against ' + b.id + '…'));
            const pr = await api('POST', '/api/stacks/' + st.id + '/backups/' + encodeURIComponent(b.id) + '/preview', {});
            if (!pr.ok) { preview.replaceChildren(problem(pr.data)); return; }
            preview.replaceChildren(...[
              h('p', {}, pr.data.plain_summary),
              pr.data.changes && pr.data.changes.length ? planChangesTable(pr.data.changes) : null,
              ranBlock(pr.data.commands),
            ].filter(Boolean));
          }),
          ' ',
          button('Restore', 'btn btn-small danger-text', async () => {
            const rr = await api('POST', '/api/stacks/' + st.id + '/backups/' + encodeURIComponent(b.id) + '/restore', {});
            if (!rr.ok) { infoDialog('Restore stack state', notice(rr.data.error)); return; }
            dlg.close();
            toast('Restored state backup ' + b.id + ' for ' + st.name);
          }))))));

  dlg = openDialog({
    title: 'State backups — ' + st.name,
    submitLabel: '',
    wide: true,
    body: [list, preview],
  });
}
