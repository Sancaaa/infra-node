'use strict';

// Guided AWS EC2 Provisioning & Discovery UI (OD-49 Stage 12).
// Strict-CSP vanilla JS loaded via <script defer> after stacks.js and dns.js.

const AWS_EC2_STATUS = {
  running: { dot: 'ok', text: 'Running' },
  stopped: { dot: 'off', text: 'Stopped' },
  pending: { dot: 'warn', text: 'Pending' },
  will_be_created: { dot: 'warn', text: 'Will be created' },
  will_change: { dot: 'warn', text: 'Will change' },
  will_be_removed: { dot: 'bad', text: 'Will be removed' },
  unknown: { dot: 'off', text: 'Unknown' },
};

const AWS_INSTANCE_PRESETS = ['t3.micro', 't3.small', 't3.medium', 't3a.micro', 't2.micro', 'm5.large'];

let awsFilterTarget = 'all';

function renderAWSDiscovery(d) {
  if (!d) return emptyText('No AWS discovery data yet.');
  const vpcs = (d.vpcs || []).map((v) => (v.name ? v.name + ' — ' : '') + v.id + ' (' + v.cidr + (v.is_default ? ', default' : '') + ')');
  const subnets = (d.subnets || []).map((s) => (s.name ? s.name + ' — ' : '') + s.id + ' · ' + s.az + ' (' + s.cidr + ')');
  const sgs = (d.security_groups || []).map((sg) => sg.name + ' (' + sg.id + ')');
  const keys = (d.key_pairs || []).map((k) => k.name + (k.key_pair_id ? ' (' + k.key_pair_id + ')' : ''));
  const amis = (d.amis || []).map((a) => a.os_label + ' — ' + a.id + ' (ssh: ' + a.ssh_user + ')');
  return h('div', { class: 'me-gap' },
    factRows([
      ['AWS Account ID', d.account_id || '—'],
      ['IAM ARN', d.iam_arn || '—'],
      ['Region', d.region || '—'],
      ['Checked', d.checked_at ? when(d.checked_at) : '—'],
      ['VPCs', vpcs.length ? vpcs.map((x) => h('div', { class: 'mono' }, x)) : 'None found'],
      ['Subnets', subnets.length ? subnets.map((x) => h('div', { class: 'mono' }, x)) : 'None found'],
      ['Security Groups', sgs.length ? sgs.map((x) => h('div', { class: 'mono' }, x)) : 'None found'],
      ['Key Pairs', keys.length ? keys.join(', ') : 'None found'],
      ['Official AMIs', amis.length ? amis.map((x) => h('div', { class: 'mono' }, x)) : 'None resolved'],
    ]));
}

function summarizeAWSDefaults(def) {
  if (!def) return [];
  const out = [];
  if (def.default_instance_type) out.push(def.default_instance_type);
  if (def.allowed_instance_types && def.allowed_instance_types.length) out.push('allow: ' + def.allowed_instance_types.join(','));
  if (def.max_ebs_gb) out.push('max ' + def.max_ebs_gb + ' GB');
  if (def.cost_control_mode === 'block') out.push('cost: block');
  if (def.default_subnet_id) out.push(def.default_subnet_id);
  if (def.naming_prefix) out.push('prefix ' + def.naming_prefix);
  return out;
}

function parseTagLines(text) {
  const out = {};
  for (const line of String(text || '').split('\n')) {
    const t = line.trim();
    if (!t || !t.includes('=')) continue;
    const idx = t.indexOf('=');
    const k = t.slice(0, idx).trim();
    const v = t.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function formatTagLines(tags) {
  if (!tags) return '';
  return Object.entries(tags).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => k + '=' + v).join('\n');
}

function awsDefaultsDialog(t, onSaved) {
  const def = t.defaults || {};
  const disc = t.discovery || {};
  const vpcCtl = flexSelectControl({
    value: def.default_vpc_id || '',
    noneLabel: '(No default VPC)',
    placeholder: 'vpc-0123456789abcdef0',
    options: (disc.vpcs || []).map((v) => ({ value: v.id, label: (v.name ? v.name + ' · ' : '') + v.id + ' (' + v.cidr + ')' })),
  });
  const subnetCtl = flexSelectControl({
    value: def.default_subnet_id || '',
    noneLabel: '(No default Subnet)',
    placeholder: 'subnet-0123456789abcdef0',
    options: (disc.subnets || []).map((s) => ({ value: s.id, label: (s.name ? s.name + ' · ' : '') + s.id + ' (' + s.az + ')' })),
  });
  const sgCtl = flexSelectControl({
    value: def.default_sg_id || '',
    noneLabel: '(No default Security Group)',
    placeholder: 'sg-0123456789abcdef0',
    options: (disc.security_groups || []).map((sg) => ({ value: sg.id, label: sg.name + ' (' + sg.id + ')' })),
  });
  const instType = input({
    type: 'text',
    value: def.default_instance_type || '',
    placeholder: 't3.micro',
    autocapitalize: 'none',
    spellcheck: 'false',
  });
  const allowTypes = input({
    type: 'text',
    value: (def.allowed_instance_types || []).join(', '),
    placeholder: 't3.micro, t3.small',
    autocapitalize: 'none',
    spellcheck: 'false',
  });
  const maxEBS = input({
    type: 'number',
    value: def.max_ebs_gb ? String(def.max_ebs_gb) : '',
    placeholder: '50',
    min: '8',
    max: '16384',
  });
  const costMode = h('select', { class: 'input' },
    h('option', { value: 'warn', selected: def.cost_control_mode !== 'block' }, 'Warn (require acknowledgement)'),
    h('option', { value: 'block', selected: def.cost_control_mode === 'block' }, 'Block (refuse non-compliant instances)'));
  const prefix = input({
    type: 'text',
    value: def.naming_prefix || '',
    placeholder: 'prod-',
    autocapitalize: 'none',
    spellcheck: 'false',
  });
  const tagsBox = h('textarea', { class: 'input', rows: '3', spellcheck: 'false', placeholder: 'Env=prod\nOwner=platform' }, formatTagLines(def.default_tags));

  openDialog({
    title: 'AWS defaults & cost controls — ' + t.name,
    submitLabel: 'Save defaults',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Pre-populates Guided EC2 forms and enforces instance type / EBS cost controls for this AWS target.'),
      h('div', { class: 'row' },
        field('Default VPC', vpcCtl.node),
        field('Default Subnet', subnetCtl.node)),
      h('div', { class: 'row' },
        field('Default Security Group', sgCtl.node),
        field('Default instance type', instType)),
      h('div', { class: 'row three' },
        field('Allowed instance types', allowTypes, 'Comma-separated (leave empty for any).'),
        field('Max root EBS (GB)', maxEBS),
        field('Cost control enforcement', costMode)),
      h('div', { class: 'row' },
        field('Naming prefix (optional)', prefix),
        field('Default tags (Key=Value per line)', tagsBox)),
    ],
    onSubmit: async () => {
      const allowed = allowTypes.value.split(',').map((s) => s.trim()).filter(Boolean);
      const payload = {
        default_vpc_id: vpcCtl.getValue().trim(),
        default_subnet_id: subnetCtl.getValue().trim(),
        default_sg_id: sgCtl.getValue().trim(),
        default_instance_type: instType.value.trim(),
        allowed_instance_types: allowed,
        max_ebs_gb: maxEBS.value.trim() ? Number(maxEBS.value.trim()) : 0,
        cost_control_mode: costMode.value,
        naming_prefix: prefix.value.trim(),
        default_tags: parseTagLines(tagsBox.value),
      };
      const msg = await submitting('POST', '/api/providers/targets/' + t.id + '/defaults', payload);
      if (msg) return msg;
      if (onSaved) onSaved();
      else route();
      return null;
    },
  });
}

async function renderAWSSubTab(container) {
  const [ec2Res, grpRes] = await Promise.all([api('GET', '/api/aws/ec2'), isAdmin() ? api('GET', '/api/groups') : null]);
  if (!ec2Res.ok) {
    container.replaceChildren(pageHead('AWS EC2', 'Manage AWS EC2 instances, security groups, and EBS snapshots with Terraform.'), provisionSubTabs('aws'), notice(ec2Res.data.error));
    return;
  }

  const data = ec2Res.data || {};
  data.groups = grpRes && grpRes.ok ? (grpRes.data.groups || []) : [];
  const { configured, terraform, targets = [], instances = [], has_pending, drift } = data;
  const multiTarget = targets.length > 1;
  const configuredTargets = targets.filter((t) => t.configured);
  const pendingTargets = targets.filter((t) => t.has_pending);

  const pickAWSTarget = (title, submitLabel, list, onPick) => {
    if (list.length === 1) { onPick(list[0].id); return; }
    const sel = h('select', { class: 'input' },
      list.map((t) => h('option', { value: String(t.id), selected: Boolean(t.is_default) }, t.name + ' (' + t.region + ')')));
    openDialog({
      title,
      submitLabel,
      body: [field('AWS target', sel)],
      onSubmit: async () => { onPick(Number(sel.value)); return null; },
    });
  };

  const createBtn = isAdmin() && configured
    ? button('Launch EC2…', 'btn btn-primary', () => ec2Dialog(null, data, route))
    : null;
  const reviewBtn = isAdmin() && configured && has_pending
    ? button('Review changes…', 'btn btn-primary', () => {
      if (pendingTargets.length === 1) { reviewEC2ChangesDialog({ target_id: pendingTargets[0].id }); return; }
      pickAWSTarget('Review EC2 changes', 'Review plan', pendingTargets.length ? pendingTargets : configuredTargets, (tid) => reviewEC2ChangesDialog({ target_id: tid }));
    })
    : null;
  const moreMenu = isAdmin() && configured
    ? rowMenu([
      {
        label: 'Check drift',
        run: () => {
          const applied = targets.filter((t) => t.has_applied);
          const pool = applied.length ? applied : configuredTargets;
          if (pool.length === 1) { runEC2DriftCheck(pool[0].id); return; }
          pickAWSTarget('Check AWS EC2 drift', 'Check drift', pool, (tid) => runEC2DriftCheck(tid));
        },
      },
      { label: 'State backups…', run: () => ec2BackupsDialog(targets) },
      instances.length > 0 && {
        label: 'Export bundle (.zip)',
        run: () => {
          const withInst = targets.filter((t) => t.instance_count > 0);
          const pool = withInst.length ? withInst : configuredTargets;
          if (pool.length === 1) {
            downloadExport('/api/aws/ec2/export?target_id=' + pool[0].id, 'aws-ec2-' + pool[0].name + '.zip');
            return;
          }
          pickAWSTarget('Export AWS EC2 bundle', 'Download .zip', pool, (tid) => {
            const tgt = pool.find((x) => x.id === tid);
            downloadExport('/api/aws/ec2/export?target_id=' + tid, 'aws-ec2-' + (tgt ? tgt.name : tid) + '.zip');
          });
        },
      },
    ], 'More AWS actions')
    : null;

  const banners = [];
  if (isAdmin() && configured && has_pending) {
    const list = pendingTargets.length > 0 ? pendingTargets : configuredTargets.slice(0, 1);
    for (const pt of list) {
      banners.push(h('div', { class: 'banner waiting' },
        h('div', {}, h('strong', {}, 'Unapplied AWS EC2 changes' + (multiTarget ? ' on ' + pt.name : '') + '. '), 'Review the Terraform plan before changing resources in AWS.'),
        button('Review changes…', 'btn btn-primary', () => reviewEC2ChangesDialog({ target_id: pt.id }))));
    }
  }

  const driftBox = drift && drift.items && drift.items.length > 0
    ? h('div', { class: 'notice' },
      h('div', {}, h('strong', {}, 'Drift detected in AWS'), ' ', h('span', { class: 'sub' }, '(checked ' + ago(drift.checked_at) + ')')),
      h('ul', {}, drift.items.map((item) => h('li', {},
        item.target_name && multiTarget ? h('span', { class: 'tag' }, item.target_name) : null,
        item.target_name && multiTarget ? ' ' : null,
        item.sentence, ' ',
        isAdmin() ? button('Put it back…', 'btn btn-small', () => reviewEC2ChangesDialog(item.target_id ? { target_id: item.target_id } : {})) : null))))
    : null;

  const tbody = h('tbody', {});
  const renderRows = () => {
    const visible = instances.filter((e) => awsFilterTarget === 'all' || String(e.target_id) === awsFilterTarget);
    setContent(tbody,
      visible.length
        ? visible.map((e) => {
          const st = AWS_EC2_STATUS[e.status] || AWS_EC2_STATUS.unknown;
          const hostSt = e.host_status ? (STATUS[e.host_status] || STATUS.unknown) : null;
          const meta = [e.region, 'ssh ' + e.ssh_user];
          if (e.instance_id) meta.push(e.instance_id);
          return h('tr', {},
            h('td', { class: 'name' },
              e.name,
              multiTarget && e.target_name ? h('span', { class: 'tag bp-kind' }, e.target_name) : null,
              h('div', { class: 'sub mono' }, meta.filter(Boolean).join(' · '))),
            h('td', { class: 'num' }, e.instance_type, h('div', { class: 'sub' }, ((e.extra && e.extra.root_volume_gb) || 20) + ' GB gp3')),
            h('td', { class: 'col-hide mono' },
              e.ip_resolved || '—',
              h('div', { class: 'sub' }, e.subnet_id + (e.extra && e.extra.allocate_eip ? ' · EIP' : ''))),
            h('td', { class: 'col-hide' }, (e.groups && e.groups.length) ? e.groups.map((g) => h('span', { class: 'tag' }, g)) : h('span', { class: 'sub' }, '—')),
            h('td', {}, dot(st.dot), st.text),
            h('td', { class: 'col-hide' }, e.host_id
              ? h('a', { href: '#/hosts' }, hostSt ? dot(hostSt.dot) : null, e.host_name || e.name)
              : h('span', { class: 'sub' }, '—')),
            h('td', { class: 'col-act' }, rowMenu([
              canOperate() && e.applied_at > 0 && e.instance_id && e.real_status === 'stopped' && {
                label: 'Start',
                run: async () => {
                  const res = await api('POST', '/api/aws/ec2/' + e.id + '/start', {});
                  if (!res.ok) infoDialog('Start EC2 ' + e.name, notice(res.data.error));
                  else { toast('Starting ' + e.name); route(); }
                },
              },
              canOperate() && e.applied_at > 0 && e.instance_id && e.real_status === 'running' && {
                label: 'Stop',
                danger: true,
                run: async () => {
                  const res = await api('POST', '/api/aws/ec2/' + e.id + '/stop', {});
                  if (!res.ok) infoDialog('Stop EC2 ' + e.name, notice(res.data.error));
                  else { toast('Stopping ' + e.name); route(); }
                },
              },
              canOperate() && e.applied_at > 0 && e.instance_id && e.real_status === 'running' && {
                label: 'Reboot',
                run: async () => {
                  const res = await api('POST', '/api/aws/ec2/' + e.id + '/reboot', {});
                  if (!res.ok) infoDialog('Reboot EC2 ' + e.name, notice(res.data.error));
                  else toast('Rebooting ' + e.name);
                },
              },
              e.applied_at > 0 && e.volume_id && { label: 'EBS Snapshots…', run: () => ec2SnapshotsDialog(e) },
              isAdmin() && !e.pending_delete && { label: 'Edit…', run: () => ec2Dialog(e, data, route) },
              isAdmin() && e.applied_at > 0 && (e.pending_delete || e.status === 'will_change') && {
                label: 'Cancel changes',
                run: async () => {
                  const res = await api('POST', '/api/aws/ec2/' + e.id + '/cancel', {});
                  if (!res.ok) infoDialog('Cancel changes', notice(res.data.error));
                  else route();
                },
              },
              isAdmin() && !e.pending_delete && {
                label: e.applied_at === 0 ? 'Discard' : 'Remove…',
                danger: true,
                run: async () => {
                  if (e.applied_at === 0) {
                    const res = await api('POST', '/api/aws/ec2/' + e.id + '/remove', {});
                    if (!res.ok) infoDialog('Discard EC2', notice(res.data.error));
                    else route();
                    return;
                  }
                  openDialog({
                    title: 'Terminate & remove EC2 ' + e.name + '?',
                    submitLabel: 'Mark for removal',
                    danger: true,
                    body: [h('p', {}, 'Marks ' + e.name + ' (' + (e.instance_id || e.instance_type) + ') for termination on the next Terraform Apply and removes its Host entry.')],
                    onSubmit: async () => {
                      const msg = await submitting('POST', '/api/aws/ec2/' + e.id + '/remove', {});
                      if (msg) return msg;
                      route();
                      return null;
                    },
                  });
                },
              },
            ], 'Actions for ' + e.name)));
        })
        : h('tr', {}, h('td', { colspan: '7', class: 'sub' }, 'No EC2 instances match the selected target filter.')));
  };

  let filterBar = null;
  if (instances.length > 0 && multiTarget) {
    filterBar = h('div', { class: 'hosts-filters' },
      h('button', { class: 'btn btn-small' + (awsFilterTarget === 'all' ? ' active' : ''), type: 'button' }, 'All targets')
    );
    filterBar.replaceChildren(
      button('All targets', 'btn btn-small' + (awsFilterTarget === 'all' ? ' active' : ''), () => { awsFilterTarget = 'all'; route(); }),
      ...targets.map((t) => button(t.name, 'btn btn-small' + (awsFilterTarget === String(t.id) ? ' active' : ''), () => { awsFilterTarget = String(t.id); route(); })));
  }

  let body;
  if (!configured) {
    const hasMissingSecret = targets.length > 0;
    body = h('div', { class: 'empty' },
      h('div', { class: 'name' }, hasMissingSecret ? 'AWS credentials incomplete' : 'No AWS target configured'),
      h('div', {}, isAdmin()
        ? (hasMissingSecret
          ? 'Add missing IAM credentials under Providers to launch EC2 instances.'
          : 'Add an AWS target under Providers to launch EC2 instances.')
        : 'An admin needs to configure AWS credentials first.'),
      isAdmin() ? button('Open Providers', 'btn btn-primary', () => { location.hash = '#/machines?tab=targets'; }) : null);
  } else if (instances.length === 0) {
    body = h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'No EC2 instances yet'),
      h('div', {}, 'Launch EC2 instances with cost guardrails, security groups, and EBS snapshots.'),
      createBtn);
  } else {
    renderRows();
    body = h('table', {},
      h('thead', {}, h('tr', {},
        th('Instance'),
        th('Size'),
        th('Network / IP', 'col-hide'),
        th('Groups', 'col-hide'),
        th('Status'),
        th('Host', 'col-hide'),
        th('', 'col-act'))),
      tbody);
  }

  container.replaceChildren(...[
    pageHead('AWS EC2', 'Provision EC2 instances, security groups, and EBS snapshots.', createBtn, reviewBtn, moreMenu),
    provisionSubTabs('aws'),
    terraform && !terraform.installed ? notice(terraform.hint) : null,
    driftBox,
    ...banners,
    filterBar,
    body,
  ].filter(Boolean));
}

function ec2Dialog(existing, data, onSaved) {
  const isEdit = Boolean(existing && existing.id);
  const targets = (data && data.targets) || [];
  const avail = targets.filter((t) => t.configured);
  const pool = avail.length > 0 ? avail : targets;
  if (pool.length === 0) {
    infoDialog('Launch AWS EC2', notice('Configure an AWS target under Machines → Targets / Providers first.'));
    return;
  }
  const initTarget = (existing && pool.find((t) => t.id === existing.target_id))
    || pool.find((t) => t.is_default) || pool[0];
  const initDef = (initTarget && initTarget.defaults) || {};
  const initDisc = (initTarget && initTarget.discovery) || {};
  const groups = (data && data.groups) || [];

  const targetSel = h('select', { class: 'input', disabled: isEdit },
    pool.map((t) => h('option', { value: String(t.id), selected: initTarget && t.id === initTarget.id }, t.name + ' (' + t.region + ')')));
  const curTarget = () => pool.find((t) => t.id === Number(targetSel.value)) || initTarget;
  const curDisc = () => (curTarget() && curTarget().discovery) || {};
  const curDef = () => (curTarget() && curTarget().defaults) || {};

  const nameInput = input({
    type: 'text',
    value: (existing && existing.name) || (initDef.naming_prefix || ''),
    placeholder: 'web-1',
    readonly: isEdit ? '' : null,
    required: '',
    autocapitalize: 'none',
    spellcheck: 'false',
  });

  const amiOptionsFor = (d) => ((d && d.amis) || []).map((a) => ({
    value: a.id,
    label: a.os_label + ' · ' + a.id + ' (' + a.ssh_user + ')',
  }));
  const amiCtl = flexSelectControl({
    value: (existing && existing.ami) || ((initDisc.amis && initDisc.amis[0] && initDisc.amis[0].id) || ''),
    placeholder: 'ami-0123456789abcdef0',
    options: amiOptionsFor(initDisc),
    required: true,
    onChange: (val) => {
      const a = ((curDisc().amis) || []).find((x) => x.id === val);
      if (a && a.ssh_user) sshUserInput.value = a.ssh_user;
      schedulePreview();
    },
  });

  const sshUserInput = input({
    type: 'text',
    value: (existing && existing.ssh_user) || ((initDisc.amis && initDisc.amis[0] && initDisc.amis[0].ssh_user) || 'ubuntu'),
    placeholder: 'ubuntu',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
  });

  const instanceTypeOptionsFor = (def) => {
    const base = (def && def.allowed_instance_types && def.allowed_instance_types.length)
      ? def.allowed_instance_types
      : AWS_INSTANCE_PRESETS;
    return base.map((it) => ({ value: it, label: it }));
  };
  const typeCtl = flexSelectControl({
    value: (existing && existing.instance_type) || initDef.default_instance_type || 't3.micro',
    placeholder: 't3.micro',
    options: instanceTypeOptionsFor(initDef),
    required: true,
    onChange: () => schedulePreview(),
  });

  const rootGB = input({
    type: 'number',
    value: String((existing && existing.extra && existing.extra.root_volume_gb) || 20),
    min: '8',
    max: '16384',
    required: '',
  });

  const vpcCtl = flexSelectControl({
    value: (existing && existing.vpc_id) || initDef.default_vpc_id || ((initDisc.vpcs && initDisc.vpcs[0] && initDisc.vpcs[0].id) || ''),
    noneLabel: '(None)',
    placeholder: 'vpc-0123456789abcdef0',
    options: ((initDisc.vpcs) || []).map((v) => ({ value: v.id, label: (v.name ? v.name + ' · ' : '') + v.id + ' (' + v.cidr + ')' })),
    onChange: () => schedulePreview(),
  });
  const subnetCtl = flexSelectControl({
    value: (existing && existing.subnet_id) || initDef.default_subnet_id || ((initDisc.subnets && initDisc.subnets[0] && initDisc.subnets[0].id) || ''),
    placeholder: 'subnet-0123456789abcdef0',
    options: ((initDisc.subnets) || []).map((s) => ({ value: s.id, label: (s.name ? s.name + ' · ' : '') + s.id + ' (' + s.az + ', ' + s.cidr + ')' })),
    required: true,
    onChange: () => schedulePreview(),
  });
  const existingSGInput = input({
    type: 'text',
    value: (existing && existing.extra && existing.extra.existing_sg_ids)
      ? existing.extra.existing_sg_ids.join(', ')
      : (initDef.default_sg_id || ''),
    placeholder: 'sg-0123456789abcdef0',
    autocapitalize: 'none',
    spellcheck: 'false',
  });

  // Security group ingress rule rows
  let rules = (existing && existing.extra && Array.isArray(existing.extra.ingress_rules))
    ? existing.extra.ingress_rules.map((r) => ({ ...r }))
    : (isEdit ? [] : [{ port: 22, protocol: 'tcp', cidr: '0.0.0.0/0', description: 'SSH' }]);
  const rulesWrap = h('div', { class: 'bp-list' });
  const renderRules = () => {
    rulesWrap.replaceChildren(
      ...rules.map((r, idx) => {
        const portIn = input({ type: 'number', value: String(r.port || 22), min: '1', max: '65535' });
        const protoSel = h('select', { class: 'input' },
          h('option', { value: 'tcp', selected: r.protocol !== 'udp' }, 'tcp'),
          h('option', { value: 'udp', selected: r.protocol === 'udp' }, 'udp'));
        const cidrIn = input({ type: 'text', value: r.cidr || '', placeholder: '203.0.113.5/32', autocapitalize: 'none', spellcheck: 'false' });
        const descIn = input({ type: 'text', value: r.description || '', placeholder: 'Description' });
        const sync = () => {
          rules[idx] = { port: Number(portIn.value) || 22, protocol: protoSel.value, cidr: cidrIn.value.trim(), description: descIn.value.trim() };
          schedulePreview();
        };
        for (const el of [portIn, protoSel, cidrIn, descIn]) el.addEventListener('input', sync);
        return h('div', { class: 'row three' },
          portIn,
          protoSel,
          h('div', { class: 'toolbar' },
            cidrIn,
            descIn,
            button('×', 'btn btn-small danger-text', () => { rules.splice(idx, 1); renderRules(); schedulePreview(); })));
      }),
      button('+ Add ingress rule', 'btn btn-small', () => {
        rules.push({ port: 443, protocol: 'tcp', cidr: '0.0.0.0/0', description: 'HTTPS' });
        renderRules();
        schedulePreview();
      }));
  };
  renderRules();

  const assocPublic = h('input', {
    type: 'checkbox',
    checked: existing && existing.extra ? Boolean(existing.extra.associate_public_ip) : true,
  });
  const allocEIP = h('input', {
    type: 'checkbox',
    checked: existing && existing.extra ? Boolean(existing.extra.allocate_eip) : false,
  });
  const tagsBox = h('textarea', { class: 'input', rows: '2', spellcheck: 'false', placeholder: 'Env=prod' },
    formatTagLines((existing && existing.extra && existing.extra.tags) || initDef.default_tags));

  const selectedGroups = new Set((existing && existing.extra && existing.extra.group_ids) || []);
  const groupBoxes = groups.map((g) => {
    const cb = h('input', { type: 'checkbox', checked: selectedGroups.has(g.id) });
    return { id: g.id, cb, node: check(cb, g.name) };
  });
  const autoCfg = h('input', {
    type: 'checkbox',
    checked: existing && existing.extra ? Boolean(existing.extra.auto_configure) : true,
  });

  // Live HCL / tfvars Preview & Guardrails pane
  let previewTab = 'hcl';
  let lastPreview = { hcl: '', tfvars: '', valid: false, validation_error: '', guardrails: null };
  const previewCode = h('pre', { class: 'log bp-preview-code' }, '');
  const previewStatus = h('div', { class: 'sub' });
  const previewGuard = h('div');
  const hclTabBtn = button('HCL', 'btn btn-small active', () => { previewTab = 'hcl'; renderPreview(); });
  const varsTabBtn = button('tfvars', 'btn btn-small', () => { previewTab = 'tfvars'; renderPreview(); });

  function renderPreview() {
    hclTabBtn.classList.toggle('active', previewTab === 'hcl');
    varsTabBtn.classList.toggle('active', previewTab === 'tfvars');
    previewCode.textContent = (previewTab === 'hcl' ? lastPreview.hcl : lastPreview.tfvars) || '// Fill in fields to preview Terraform HCL';
    previewStatus.textContent = lastPreview.valid ? 'Valid AWS EC2 specification.' : (lastPreview.validation_error || '');
    previewStatus.className = lastPreview.valid ? 'sub st-ok' : 'sub';
    previewGuard.replaceChildren(lastPreview.guardrails ? renderGuardrailsBox(lastPreview.guardrails) : '');
  }

  const buildPayload = () => ({
    target_id: Number(targetSel.value),
    name: nameInput.value.trim(),
    instance_type: typeCtl.getValue().trim(),
    ami: amiCtl.getValue().trim(),
    ssh_user: sshUserInput.value.trim(),
    vpc_id: vpcCtl.getValue().trim(),
    subnet_id: subnetCtl.getValue().trim(),
    existing_sg_ids: existingSGInput.value.split(',').map((s) => s.trim()).filter(Boolean),
    ingress_rules: rules.filter((r) => r.cidr),
    root_volume_gb: Number(rootGB.value) || 20,
    associate_public_ip: Boolean(assocPublic.checked),
    allocate_eip: Boolean(allocEIP.checked),
    tags: parseTagLines(tagsBox.value),
    group_ids: groupBoxes.filter((g) => g.cb.checked).map((g) => g.id),
    auto_configure: Boolean(autoCfg.checked),
  });

  let previewTimer = null;
  let previewSeq = 0;
  function schedulePreview() {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(async () => {
      const seq = ++previewSeq;
      const r = await api('POST', '/api/aws/ec2/preview', buildPayload());
      if (seq !== previewSeq || !r.ok) return;
      lastPreview = r.data || lastPreview;
      renderPreview();
    }, 150);
  }

  targetSel.addEventListener('change', () => {
    const d = curDisc();
    const def = curDef();
    amiCtl.setOptions(amiOptionsFor(d), (d.amis && d.amis[0] && d.amis[0].id) || '');
    if (d.amis && d.amis[0] && d.amis[0].ssh_user) sshUserInput.value = d.amis[0].ssh_user;
    typeCtl.setOptions(instanceTypeOptionsFor(def), def.default_instance_type || 't3.micro');
    vpcCtl.setOptions(((d.vpcs) || []).map((v) => ({ value: v.id, label: (v.name ? v.name + ' · ' : '') + v.id + ' (' + v.cidr + ')' })), def.default_vpc_id || ((d.vpcs && d.vpcs[0] && d.vpcs[0].id) || ''));
    subnetCtl.setOptions(((d.subnets) || []).map((s) => ({ value: s.id, label: (s.name ? s.name + ' · ' : '') + s.id + ' (' + s.az + ')' })), def.default_subnet_id || ((d.subnets && d.subnets[0] && d.subnets[0].id) || ''));
    if (!isEdit && def.default_sg_id) existingSGInput.value = def.default_sg_id;
    schedulePreview();
  });

  for (const el of [nameInput, sshUserInput, rootGB, existingSGInput, assocPublic, allocEIP, tagsBox]) {
    el.addEventListener('input', schedulePreview);
    el.addEventListener('change', schedulePreview);
  }
  schedulePreview();

  const split = h('div', { class: 'bp-split' },
    h('div', { class: 'bp-form' },
      h('div', { class: 'row' },
        field('AWS target', targetSel),
        field('Instance name', nameInput)),
      h('div', { class: 'row' },
        field('AMI', amiCtl.node),
        field('SSH user', sshUserInput, 'Ubuntu=ubuntu, Debian=admin, AL2023=ec2-user.')),
      h('div', { class: 'row' },
        field('Instance type', typeCtl.node),
        field('Root EBS (gp3 GB)', rootGB)),
      h('div', { class: 'row' },
        field('VPC', vpcCtl.node),
        field('Subnet', subnetCtl.node)),
      field('Existing Security Group IDs (comma-separated, optional)', existingSGInput),
      field('Managed Security Group ingress rules (optional)', rulesWrap),
      h('div', { class: 'row' },
        check(assocPublic, 'Associate public IPv4 address'),
        check(allocEIP, 'Allocate dedicated Elastic IP')),
      field('EC2 tags (Key=Value per line)', tagsBox),
      groups.length ? field('Ansible groups', h('div', {}, groupBoxes.map((g) => g.node))) : null,
      groups.length ? check(autoCfg, 'Auto-configure with Ansible Template Config after SSH comes up') : null),
    h('div', { class: 'bp-preview' },
      h('div', { class: 'bp-preview-head' },
        h('h3', {}, 'Live Terraform Preview'),
        copyButton('Copy', () => (previewTab === 'hcl' ? lastPreview.hcl : lastPreview.tfvars) || '')),
      h('div', { class: 'bp-tabs' }, hclTabBtn, varsTabBtn),
      previewStatus,
      previewCode,
      previewGuard));

  openDialog({
    title: isEdit ? 'Edit EC2 ' + existing.name : 'Launch AWS EC2 instance',
    submitLabel: isEdit ? 'Save & review' : 'Create & review',
    wide: true,
    body: [split],
    onSubmit: async () => {
      const payload = buildPayload();
      const url = isEdit ? '/api/aws/ec2/' + existing.id + '/edit' : '/api/aws/ec2';
      const r = await api('POST', url, payload);
      if (!r.ok) return r.data.error;
      if (onSaved) onSaved();
      else route();
      reviewEC2ChangesDialog({ target_id: payload.target_id });
      return null;
    },
  });
}

function reviewEC2ChangesDialog(reqBody) {
  const body = h('div', {},
    h('p', { class: 'sub' }, 'Running terraform plan on AWS workspace (first init downloads ~600 MB hashicorp/aws binary and may take up to 10 minutes)…'));
  const dlg = openDialog({ title: 'Review AWS EC2 changes', submitLabel: '', wide: true, body: [body] });

  api('POST', '/api/aws/ec2/plan', reqBody || {}).then((r) => {
    if (!dlg.isConnected) return;
    if (!r.ok) {
      body.replaceChildren(...[r.data.missing ? notice(r.data.error) : problem(r.data), ranBlock(r.data.commands)].filter(Boolean));
      return;
    }
    const { target_id, target_name, plan, plain_summary, changes, guardrails, applicable, requires_confirm, commands } = r.data;
    const destructive = (plan.summary.replace || 0) > 0 || (plan.summary.destroy || 0) > 0;
    const needsConfirm = Boolean(requires_confirm || destructive);
    const confirmTargetName = target_name || 'default';
    const needsAck = Boolean(guardrails && guardrails.status === 'warning');
    let acked = false;
    let applyBtn = null;
    const syncApply = () => {
      if (!applyBtn) return;
      applyBtn.disabled = (needsAck && !acked) || (confirmCtrl && !confirmCtrl.isValid());
    };
    const confirmCtrl = applicable && isAdmin() && needsConfirm ? typedConfirmControl(
      confirmTargetName,
      'DESTRUCTIVE EC2 PLAN · ' + confirmTargetName,
      syncApply
    ) : null;
    applyBtn = applicable && isAdmin()
      ? button(destructive ? 'Apply (destroys / replaces EC2)' : 'Apply EC2 plan', destructive ? 'btn btn-danger' : 'btn btn-primary', () => {
        if (confirmCtrl && !confirmCtrl.isValid()) return;
        dlg.close();
        runEC2ApplyStream({
          target_id,
          plan_id: plan.id,
          ...(confirmCtrl ? { confirm_target: confirmCtrl.value() } : {}),
          ...(needsAck ? { acknowledged_warnings: guardrails.items || [] } : {}),
        });
      })
      : null;
    syncApply();

    body.replaceChildren(h('div', {},
      h('div', { class: 'review-head' }, h('p', { class: 'plan-summary' }, plain_summary), applyBtn),
      renderPlanBreakdownBar(plan.summary),
      renderGuardrailsBox(guardrails, needsAck ? (v) => { acked = v; syncApply(); } : null),
      confirmCtrl ? confirmCtrl.node : null,
      changes && changes.length ? planChangesTable(changes) : h('p', { class: 'sub' }, 'Everything in AWS already matches the desired EC2 instances.'),
      applicable ? h('p', { class: 'sub' }, 'Only this exact saved plan is applied, once, within 15 minutes.') : null,
      ranBlock(commands)));
  });
}

function runEC2ApplyStream(reqBody) {
  logDialog('Applying AWS EC2 plan', reqBody, {
    path: '/api/aws/ec2/apply',
    recap: tfRecap,
    failed: (a) => Boolean(a.error),
  });
}

async function runEC2DriftCheck(targetID) {
  const done = toast('Checking AWS EC2 drift…');
  const r = await api('POST', '/api/aws/ec2/drift', targetID ? { target_id: targetID } : {});
  done();
  if (!r.ok) {
    infoDialog('AWS EC2 drift check failed', problem(r.data), ranBlock(r.data.commands));
    return;
  }
  const n = (r.data.drift && r.data.drift.items || []).length;
  if (n === 0) infoDialog('AWS EC2 drift check', h('p', {}, 'No drift found: AWS EC2 matches the dashboard.'), ranBlock(r.data.commands));
  route();
}

async function ec2SnapshotsDialog(e) {
  const listWrap = h('div', {}, h('p', { class: 'sub' }, 'Loading EBS snapshots for ' + e.volume_id + '…'));
  const descIn = input({ type: 'text', placeholder: 'Optional snapshot description' });
  const createBtn = canOperate()
    ? button('+ Create EBS snapshot', 'btn btn-primary', async () => {
      createBtn.disabled = true;
      const res = await api('POST', '/api/aws/ec2/' + e.id + '/snapshots', { description: descIn.value.trim() });
      createBtn.disabled = false;
      if (!res.ok) { infoDialog('Create EBS snapshot', notice(res.data.error)); return; }
      descIn.value = '';
      toast('Snapshot created: ' + res.data.snapshot_id);
      await load();
    })
    : null;

  async function load() {
    const r = await api('GET', '/api/aws/ec2/' + e.id + '/snapshots');
    if (!r.ok) { listWrap.replaceChildren(notice(r.data.error)); return; }
    const snaps = r.data.snapshots || [];
    listWrap.replaceChildren(snaps.length === 0
      ? emptyText('No EBS snapshots found for volume ' + e.volume_id + '.')
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Snapshot ID'), th('Status'), th('Size'), th('Created', 'col-hide'), th('Description', 'col-hide'), th('', 'col-act'))),
        h('tbody', {}, snaps.map((s) => h('tr', {},
          h('td', { class: 'mono' }, s.snapshot_id),
          h('td', {}, s.state || '—'),
          h('td', { class: 'num' }, (s.volume_size || 0) + ' GB'),
          h('td', { class: 'col-hide' }, s.start_time ? when(s.start_time) : '—'),
          h('td', { class: 'col-hide sub' }, s.description || '—'),
          h('td', { class: 'col-act' }, isAdmin()
            ? button('Delete', 'btn btn-small danger-text', async () => {
              const dr = await api('POST', '/api/aws/ec2/' + e.id + '/snapshots/' + encodeURIComponent(s.snapshot_id) + '/delete', {});
              if (!dr.ok) infoDialog('Delete EBS snapshot', notice(dr.data.error));
              else { toast('Deleted ' + s.snapshot_id); await load(); }
            })
            : null))))));
  }

  openDialog({
    title: 'EBS Snapshots — ' + e.name + ' (' + e.volume_id + ')',
    submitLabel: '',
    wide: true,
    body: [
      createBtn ? h('div', { class: 'row' }, descIn, createBtn) : null,
      listWrap,
    ].filter(Boolean),
  });
  await load();
}

async function ec2BackupsDialog(targets) {
  const listTargets = Array.isArray(targets) ? targets : [];
  let currentTargetID = (listTargets.find((t) => t.is_default) || listTargets[0] || {}).id || 0;
  if (!currentTargetID) {
    infoDialog('AWS EC2 state backups', notice('No AWS target configured.'));
    return;
  }
  const listWrap = h('div');
  const preview = h('div');
  let dlg = null;

  async function load() {
    preview.replaceChildren();
    listWrap.replaceChildren(h('p', { class: 'sub' }, 'Loading state backups…'));
    const r = await api('GET', '/api/aws/ec2/backups?target_id=' + currentTargetID);
    if (!r.ok) { listWrap.replaceChildren(notice(r.data.error)); return; }
    const backups = r.data.backups || [];
    listWrap.replaceChildren(backups.length === 0
      ? emptyText('No AWS EC2 state backups saved yet.')
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Backup'), th('Taken'), th('Size'), th('', 'col-act'))),
        h('tbody', {}, backups.map((b) => h('tr', {},
          h('td', { class: 'mono' }, b.id),
          h('td', {}, when(b.created_at)),
          h('td', { class: 'num' }, b.size + ' B'),
          h('td', { class: 'col-act' },
            button('Preview', 'btn btn-small', async () => {
              preview.replaceChildren(h('p', { class: 'sub' }, 'Running plan against ' + b.id + '…'));
              const pr = await api('POST', '/api/aws/ec2/backups/' + encodeURIComponent(b.id) + '/preview', { target_id: currentTargetID });
              if (!pr.ok) { preview.replaceChildren(problem(pr.data)); return; }
              preview.replaceChildren(...[
                h('p', {}, pr.data.plain_summary),
                pr.data.changes && pr.data.changes.length ? planChangesTable(pr.data.changes) : null,
                ranBlock(pr.data.commands),
              ].filter(Boolean));
            }),
            ' ',
            button('Restore', 'btn btn-small danger-text', async () => {
              const rr = await api('POST', '/api/aws/ec2/backups/' + encodeURIComponent(b.id) + '/restore', { target_id: currentTargetID });
              if (!rr.ok) { infoDialog('Restore AWS state', notice(rr.data.error)); return; }
              dlg.close();
              toast('Restored AWS EC2 state backup ' + b.id);
              route();
            })))))));
  }

  let targetSelRow = null;
  if (listTargets.length > 1) {
    const sel = h('select', { class: 'input' },
      listTargets.map((t) => h('option', { value: String(t.id), selected: t.id === currentTargetID }, t.name)));
    sel.addEventListener('change', () => { currentTargetID = Number(sel.value); load(); });
    targetSelRow = field('AWS target', sel);
  }
  dlg = openDialog({
    title: 'AWS EC2 state backups',
    submitLabel: '',
    wide: true,
    body: [targetSelRow, listWrap, preview].filter(Boolean),
  });
  await load();
}
