'use strict';

// Guided Cloudflare DNS Provisioning UI (OD-49 Stage 11).
// Loaded after app.js, blueprints.js, and stacks.js via <script defer>
// with zero inline scripts and strict-CSP DOM construction via h().

const DNS_RECORD_STATUS = {
  active: { dot: 'ok', text: 'Active' },
  will_be_created: { dot: 'warn', text: 'Will be created' },
  will_change: { dot: 'warn', text: 'Will change' },
  will_be_removed: { dot: 'bad', text: 'Will be removed' },
};

let dnsFilterTarget = 'all';
let dnsFilterType = 'all';

function renderCloudflareDiscovery(d) {
  if (!d) return emptyText('No Cloudflare discovery data yet.');
  const zones = d.zones || [];
  return h('div', {},
    h('p', {}, 'API token status: ', h('strong', {}, d.token_status || 'active'),
      d.checked_at ? h('span', { class: 'sub' }, ' · checked ' + ago(d.checked_at)) : null),
    zones.length === 0
      ? emptyText('No accessible zones found for this API token.')
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Zone'), th('Zone ID'), th('Status'), th('Account', 'col-hide'))),
        h('tbody', {}, zones.map((z) => h('tr', { class: 'static' },
          h('td', { class: 'name' }, z.name),
          h('td', { class: 'mono sub' }, z.id),
          h('td', {}, z.status || 'active'),
          h('td', { class: 'col-hide sub' }, z.account_name || z.account_id || '—'))))));
}

function summarizeCloudflareDefaults(def) {
  if (!def) return [];
  const out = [];
  if (def.default_zone_id) out.push('zone ' + def.default_zone_id.slice(0, 8) + '…');
  if (def.default_ttl) out.push('TTL ' + (def.default_ttl === 1 ? 'Auto' : def.default_ttl + 's'));
  if (def.default_proxied === true) out.push('proxied');
  if (def.default_proxied === false) out.push('DNS only');
  return out;
}

function cloudflareDefaultsDialog(t, onSaved) {
  const def = t.defaults || {};
  const zones = (t.discovery && t.discovery.zones) || [];
  const zoneCtl = flexSelectControl({
    value: def.default_zone_id || '',
    noneLabel: '(No default zone)',
    placeholder: 'Cloudflare zone ID',
    options: zones.map((z) => ({ value: z.id, label: z.name + ' (' + z.id.slice(0, 8) + '…)' })),
  });
  const ttl = input({
    type: 'number',
    value: def.default_ttl ? String(def.default_ttl) : '',
    placeholder: '1 (Auto) or 60–86400',
    min: '1',
    max: '86400',
  });
  const proxiedSel = h('select', { class: 'input' },
    h('option', { value: '', selected: def.default_proxied == null }, '(Unset)'),
    h('option', { value: 'true', selected: def.default_proxied === true }, 'Proxied (orange cloud)'),
    h('option', { value: 'false', selected: def.default_proxied === false }, 'DNS only (grey cloud)'));

  openDialog({
    title: 'Cloudflare defaults — ' + t.name,
    submitLabel: 'Save defaults',
    body: [
      h('p', { class: 'sub' }, 'Pre-populates Guided DNS forms for this Cloudflare target.'),
      field('Default zone', zoneCtl.node),
      field('Default TTL (seconds)', ttl, 'Use 1 for Auto, or 60 to 86400. Leave blank for no default.'),
      field('Default proxy mode (A/AAAA/CNAME)', proxiedSel),
    ],
    onSubmit: async () => {
      const payload = {
        default_zone_id: zoneCtl.getValue().trim(),
        default_ttl: ttl.value.trim() ? Number(ttl.value.trim()) : 0,
      };
      if (proxiedSel.value === 'true') payload.default_proxied = true;
      else if (proxiedSel.value === 'false') payload.default_proxied = false;
      const msg = await submitting('POST', '/api/providers/targets/' + t.id + '/defaults', payload);
      if (msg) return msg;
      if (onSaved) onSaved();
      else route();
      return null;
    },
  });
}

async function renderDNSSubTab(container) {
  const r = await api('GET', '/api/dns');
  if (!r.ok) {
    container.replaceChildren(
      pageHead('Cloudflare DNS', 'Manage A, AAAA, CNAME, TXT, and MX records with Terraform.'),
      provisionSubTabs('dns'),
      notice(r.data.error));
    return;
  }

  const data = r.data || {};
  const { records = [], targets = [], configured, has_pending, terraform, drift } = data;
  const configuredTargets = targets.filter((t) => t.configured);
  const pendingTargets = targets.filter((t) => t.has_pending);
  const hasApplied = records.some((rec) => rec.applied_at > 0);
  const multiTarget = targets.length > 1;

  const pickCFTarget = (title, submitLabel, list, onPick) => {
    const sel = h('select', { class: 'input' },
      list.map((t) => h('option', { value: String(t.id), selected: Boolean(t.is_default) }, t.name + ' (' + (t.record_count || 0) + ' records)')));
    openDialog({
      title,
      submitLabel,
      body: [field('Cloudflare target', sel)],
      onSubmit: async () => {
        onPick(Number(sel.value));
        return null;
      },
    });
  };

  const reviewDNS = () => {
    const withChanges = pendingTargets.length > 0 ? pendingTargets : configuredTargets;
    if (withChanges.length === 1) {
      reviewDNSChangesDialog({ target_id: withChanges[0].id });
      return;
    }
    if (withChanges.length > 1) {
      pickCFTarget('Review Cloudflare DNS changes', 'Review changes', withChanges, (tid) => reviewDNSChangesDialog({ target_id: tid }));
      return;
    }
    reviewDNSChangesDialog({});
  };

  const createBtn = isAdmin() && configured
    ? button('Create DNS record', has_pending ? 'btn' : 'btn btn-primary', () => dnsRecordDialog(null, data, route))
    : null;
  const reviewBtn = isAdmin() && configured && (has_pending || records.length > 0)
    ? button('Review changes…', has_pending ? 'btn btn-primary' : 'btn', reviewDNS)
    : null;
  const driftBtn = canOperate() && configured && hasApplied
    ? button('Check drift', 'btn', () => runDNSDriftCheck(configuredTargets))
    : null;

  const moreMenu = isAdmin() && configured
    ? rowMenu([
      {
        label: 'Refresh Cloudflare discovery',
        run: async () => {
          const done = toast('Refreshing Cloudflare zones…');
          const results = await Promise.all(configuredTargets.map(async (t) => ({
            target: t,
            res: await api('POST', '/api/providers/targets/' + t.id + '/test', {}),
          })));
          done();
          infoDialog('Cloudflare discovery refreshed', h('div', {}, results.map(({ target, res }) => {
            if (!res.ok) return notice(target.name + ': ' + res.data.error);
            const zones = (res.data.discovery && res.data.discovery.zones) || [];
            return h('p', {}, h('strong', {}, target.name), ': ' + zones.length + ' zone(s) accessible.');
          })));
          route();
        },
      },
      { label: 'Adopt DNS record…', run: () => adoptDNSRecordDialog(data) },
      { label: 'State backups…', run: () => dnsBackupsDialog(targets) },
      records.length > 0 && {
        label: 'Export bundle (.zip)',
        run: () => {
          const withRecs = targets.filter((t) => t.record_count > 0);
          if (withRecs.length > 1) {
            pickCFTarget('Export Cloudflare DNS bundle', 'Download .zip', withRecs, (tid) => {
              const tgt = withRecs.find((x) => x.id === tid);
              downloadExport('/api/dns/export?target_id=' + tid, 'cloudflare-dns-' + (tgt ? tgt.name : tid) + '.zip');
            });
            return;
          }
          const tid = withRecs[0] ? withRecs[0].id : (configuredTargets[0] ? configuredTargets[0].id : '');
          const tgt = targets.find((x) => x.id === tid);
          downloadExport('/api/dns/export' + (tid ? '?target_id=' + tid : ''), 'cloudflare-dns-' + (tgt ? tgt.name : 'export') + '.zip');
        },
      },
    ], 'More DNS actions')
    : null;

  const banners = [];
  if (isAdmin() && configured && has_pending) {
    const list = pendingTargets.length > 0 ? pendingTargets : configuredTargets.slice(0, 1);
    for (const pt of list) {
      banners.push(h('div', { class: 'banner waiting' },
        h('div', {}, h('strong', {}, 'Unapplied DNS changes' + (multiTarget ? ' on ' + pt.name : '') + '. '), 'Review the Terraform plan before changing records in Cloudflare.'),
        button('Review changes…', 'btn btn-primary', () => reviewDNSChangesDialog({ target_id: pt.id }))));
    }
  }

  const driftBox = drift && drift.items && drift.items.length > 0
    ? h('div', { class: 'notice' },
      h('div', {}, h('strong', {}, 'Drift detected in Cloudflare'), ' ', h('span', { class: 'sub' }, '(checked ' + ago(drift.checked_at) + ')')),
      h('ul', {}, drift.items.map((item) => h('li', {},
        item.target_name && multiTarget ? h('span', { class: 'tag' }, item.target_name) : null,
        item.target_name && multiTarget ? ' ' : null,
        item.sentence, ' ',
        isAdmin() ? button('Put it back…', 'btn btn-small', () => reviewDNSChangesDialog(item.target_id ? { target_id: item.target_id } : {})) : null))))
    : null;

  const tbody = h('tbody', {});
  const renderRows = () => {
    const visible = records.filter((rec) => {
      if (dnsFilterTarget !== 'all' && String(rec.target_id) !== dnsFilterTarget) return false;
      if (dnsFilterType !== 'all' && rec.type !== dnsFilterType) return false;
      return true;
    });
    setContent(tbody,
      visible.length
        ? visible.map((rec) => {
          const st = DNS_RECORD_STATUS[rec.status] || DNS_RECORD_STATUS.active;
          const proxyCell = (rec.type === 'A' || rec.type === 'AAAA' || rec.type === 'CNAME')
            ? (rec.proxied ? h('span', { class: 'tag' }, 'Proxied') : h('span', { class: 'sub' }, 'DNS only'))
            : h('span', { class: 'sub' }, '—');
          const menuItems = isAdmin()
            ? [
              !rec.pending_delete && { label: 'Edit…', run: () => dnsRecordDialog(rec, data, route) },
              rec.applied_at > 0 && (rec.pending_delete || rec.status === 'will_change') && {
                label: 'Cancel changes',
                run: async () => {
                  const res = await api('POST', '/api/dns/' + rec.id + '/cancel', {});
                  if (!res.ok) infoDialog('Cancel changes', notice(res.data.error));
                  else route();
                },
              },
              !rec.pending_delete && {
                label: rec.applied_at === 0 ? 'Discard' : 'Remove…',
                danger: true,
                run: async () => {
                  if (rec.applied_at === 0) {
                    const res = await api('POST', '/api/dns/' + rec.id + '/remove', {});
                    if (!res.ok) infoDialog('Remove DNS record', notice(res.data.error));
                    else route();
                    return;
                  }
                  openDialog({
                    title: 'Remove ' + rec.name + ' (' + rec.type + ')?',
                    submitLabel: 'Mark for removal',
                    danger: true,
                    body: [h('p', {}, 'Marks ' + rec.name + ' (' + rec.type + ' → ' + rec.content + ') for removal on the next Terraform Apply.')],
                    onSubmit: async () => {
                      const msg = await submitting('POST', '/api/dns/' + rec.id + '/remove', {});
                      if (msg) return msg;
                      route();
                      return null;
                    },
                  });
                },
              },
            ]
            : [];
          return h('tr', {},
            h('td', { class: 'name' },
              rec.name,
              multiTarget && rec.target_name ? h('span', { class: 'tag bp-kind' }, rec.target_name) : null,
              h('div', { class: 'sub' }, rec.zone_name || rec.zone_id, rec.comment ? ' · ' + rec.comment : '')),
            h('td', {}, h('span', { class: 'tag' }, rec.type)),
            h('td', { class: 'mono wrap' }, rec.type === 'MX' ? (rec.priority + ' ' + rec.content) : rec.content),
            h('td', { class: 'num' }, rec.ttl === 1 ? 'Auto' : (rec.ttl + ' s')),
            h('td', {}, proxyCell),
            h('td', {}, dot(st.dot), st.text),
            h('td', { class: 'col-act' }, menuItems.filter(Boolean).length ? rowMenu(menuItems, 'Actions for ' + rec.name) : null));
        })
        : h('tr', {}, h('td', { colspan: '7', class: 'sub' }, 'No DNS records match the selected filter.'))
    );
  };

  let filterBar = null;
  if (records.length > 0) {
    const typeSel = h('select', { class: 'input input-small' },
      h('option', { value: 'all', selected: dnsFilterType === 'all' }, 'All types'),
      ['A', 'AAAA', 'CNAME', 'TXT', 'MX'].map((t) => h('option', { value: t, selected: dnsFilterType === t }, t)));
    typeSel.addEventListener('change', () => { dnsFilterType = typeSel.value; renderRows(); });
    let targetSel = null;
    if (multiTarget) {
      targetSel = h('select', { class: 'input input-small' },
        h('option', { value: 'all', selected: dnsFilterTarget === 'all' }, 'All Cloudflare targets'),
        targets.map((t) => h('option', { value: String(t.id), selected: dnsFilterTarget === String(t.id) }, t.name)));
      targetSel.addEventListener('change', () => { dnsFilterTarget = targetSel.value; renderRows(); });
    }
    filterBar = h('div', { class: 'hosts-filters' }, targetSel, typeSel);
  }

  let body;
  if (!configured && records.length === 0) {
    const hasMissingSecret = targets.length > 0;
    body = h('div', { class: 'empty' },
      h('div', { class: 'name' }, hasMissingSecret ? 'Cloudflare credentials incomplete' : 'No Cloudflare target configured'),
      h('div', {}, isAdmin()
        ? (hasMissingSecret
          ? 'Add the missing API token secret under Providers to manage DNS records.'
          : 'Add a Cloudflare target under Providers to manage DNS records.')
        : 'An admin needs to configure Cloudflare credentials first.'),
      isAdmin() ? h('a', { class: 'btn btn-primary', href: '#/machines?tab=targets' }, 'Open Providers') : null);
  } else if (records.length === 0) {
    body = h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'No DNS records yet'),
      h('div', {}, isAdmin() ? 'Create a DNS record or adopt an existing Cloudflare record.' : 'Managed DNS records appear here.'),
      createBtn);
  } else {
    renderRows();
    body = h('table', {},
      h('thead', {}, h('tr', {}, th('Name'), th('Type'), th('Content'), th('TTL'), th('Proxy'), th('Status'), th('', 'col-act'))),
      tbody);
  }

  container.replaceChildren(...[
    pageHead('Cloudflare DNS', 'Managed DNS records in isolated Cloudflare workspaces.', driftBtn, reviewBtn, createBtn, moreMenu),
    provisionSubTabs('dns'),
    terraform && !terraform.installed ? notice(terraform.hint) : null,
    driftBox,
    ...banners,
    filterBar,
    body,
  ].filter(Boolean));
}

function dnsRecordDialog(existing, data, onSaved) {
  const isEdit = Boolean(existing && existing.id);
  const targets = (data && data.targets) || [];
  const availTargets = targets.filter((t) => t.configured);
  const pool = availTargets.length > 0 ? availTargets : targets;
  if (pool.length === 0) {
    infoDialog('Create DNS record', notice('Configure a Cloudflare target under Machines → Targets / Providers first.'));
    return;
  }
  const initTarget = (existing && pool.find((t) => t.id === existing.target_id))
    || pool.find((t) => t.is_default) || pool[0];
  const ipCandidates = (data && data.ip_candidates) || [];

  const targetSel = h('select', { class: 'input', disabled: isEdit },
    pool.map((t) => h('option', { value: String(t.id), selected: initTarget && t.id === initTarget.id }, t.name)));

  const currentTarget = () => pool.find((t) => t.id === Number(targetSel.value)) || initTarget;
  const currentZones = () => ((currentTarget().discovery && currentTarget().discovery.zones) || []);

  const zoneCtl = flexSelectControl({
    value: (existing && existing.zone_id) || (initTarget.defaults && initTarget.defaults.default_zone_id) || (currentZones()[0] && currentZones()[0].id) || '',
    placeholder: 'Cloudflare Zone ID',
    options: currentZones().map((z) => ({ value: z.id, label: z.name + ' (' + z.id.slice(0, 8) + '…)' })),
    required: true,
    onChange: () => schedulePreview(),
  });

  const typeSel = h('select', { class: 'input' },
    ['A', 'AAAA', 'CNAME', 'TXT', 'MX'].map((tp) => h('option', { value: tp, selected: ((existing && existing.type) || 'A') === tp }, tp)));

  const nameInput = input({
    type: 'text',
    value: (existing && existing.name) || '',
    placeholder: 'app (or @ for apex)',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
  });
  const contentInput = input({
    type: 'text',
    value: (existing && existing.content) || '',
    placeholder: '203.0.113.10',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
  });
  const ipPickerSel = h('select', { class: 'input' });
  const ipPickerWrap = field('Pick IP from Host / Machine (optional)', ipPickerSel);

  const initTTL = (existing && existing.ttl) || (initTarget.defaults && initTarget.defaults.default_ttl) || 1;
  const ttlInput = input({ type: 'number', value: String(initTTL), min: '1', max: '86400', required: '' });
  const prioInput = input({ type: 'number', value: String((existing && existing.priority) || 10), min: '0', max: '65535' });
  const prioWrap = field('MX Priority', prioInput);

  const initProxied = existing
    ? Boolean(existing.proxied)
    : Boolean(initTarget.defaults && initTarget.defaults.default_proxied === true);
  const proxiedBox = h('input', { type: 'checkbox', checked: initProxied });
  const proxiedWrap = check(proxiedBox, 'Proxy traffic through Cloudflare (orange cloud)');
  const commentInput = input({
    type: 'text',
    value: (existing && existing.comment) || '',
    placeholder: 'Optional note',
  });

  const syncIPPicker = () => {
    const typ = typeSel.value;
    const isIP = typ === 'A' || typ === 'AAAA';
    ipPickerWrap.hidden = !isIP || ipCandidates.length === 0;
    if (isIP) {
      const ver = typ === 'A' ? 4 : 6;
      const list = ipCandidates.filter((c) => c.ip_version === ver);
      ipPickerWrap.hidden = list.length === 0;
      ipPickerSel.replaceChildren(
        h('option', { value: '' }, '— Choose an existing host/machine IP —'),
        ...list.map((c) => h('option', { value: c.address }, c.name + ' (' + c.source + ') — ' + c.address)));
    }
    prioWrap.hidden = typ !== 'MX';
    const proxyAllowed = typ === 'A' || typ === 'AAAA' || typ === 'CNAME';
    proxiedBox.disabled = !proxyAllowed;
    if (!proxyAllowed) proxiedBox.checked = false;
    contentInput.placeholder = typ === 'A' ? '203.0.113.10' : typ === 'AAAA' ? '2001:db8::1' : typ === 'CNAME' ? 'origin.example.com' : typ === 'MX' ? 'mail.example.com' : 'v=spf1 ~all';
  };

  ipPickerSel.addEventListener('change', () => {
    if (ipPickerSel.value) {
      contentInput.value = ipPickerSel.value;
      schedulePreview();
    }
  });

  targetSel.addEventListener('change', () => {
    const t = currentTarget();
    const zs = (t.discovery && t.discovery.zones) || [];
    zoneCtl.setOptions(zs.map((z) => ({ value: z.id, label: z.name + ' (' + z.id.slice(0, 8) + '…)' })),
      (t.defaults && t.defaults.default_zone_id) || (zs[0] && zs[0].id) || '');
    if (!isEdit && t.defaults) {
      if (t.defaults.default_ttl) ttlInput.value = String(t.defaults.default_ttl);
      if (t.defaults.default_proxied != null && !proxiedBox.disabled) proxiedBox.checked = Boolean(t.defaults.default_proxied);
    }
    schedulePreview();
  });

  // Live HCL Preview & Guardrails pane (reusing .bp-split / .bp-preview from Stage 7).
  let previewTab = 'hcl';
  let lastPreview = { hcl: '', tfvars: '', valid: false, validation_error: '', guardrails: null };
  const previewCode = h('pre', { class: 'log bp-preview-code' }, '');
  const previewStatus = h('div', { class: 'sub' });
  const previewGuard = h('div');
  const hclTabBtn = button('HCL', 'btn btn-small active', () => { previewTab = 'hcl'; renderPreviewPane(); });
  const varsTabBtn = button('tfvars', 'btn btn-small', () => { previewTab = 'tfvars'; renderPreviewPane(); });

  function renderPreviewPane() {
    hclTabBtn.classList.toggle('active', previewTab === 'hcl');
    varsTabBtn.classList.toggle('active', previewTab === 'tfvars');
    previewCode.textContent = (previewTab === 'hcl' ? lastPreview.hcl : lastPreview.tfvars) || '// Fill in fields to preview Terraform HCL';
    if (lastPreview.valid) {
      previewStatus.textContent = 'Valid Cloudflare DNS configuration.';
      previewStatus.className = 'sub st-ok';
    } else {
      previewStatus.textContent = lastPreview.validation_error || '';
      previewStatus.className = 'sub';
    }
    previewGuard.replaceChildren(lastPreview.guardrails ? renderGuardrailsBox(lastPreview.guardrails) : '');
  }

  const buildPayload = () => {
    const zoneID = zoneCtl.getValue().trim();
    const zObj = currentZones().find((z) => z.id === zoneID);
    return {
      target_id: Number(targetSel.value),
      zone_id: zoneID,
      zone_name: (zObj && zObj.name) || (existing && existing.zone_name) || '',
      name: nameInput.value.trim(),
      type: typeSel.value,
      content: contentInput.value.trim(),
      ttl: Number(ttlInput.value) || 1,
      proxied: Boolean(proxiedBox.checked),
      priority: typeSel.value === 'MX' ? (Number(prioInput.value) || 0) : 0,
      comment: commentInput.value.trim(),
    };
  };

  let previewTimer = null;
  let previewSeq = 0;
  function schedulePreview() {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(async () => {
      const seq = ++previewSeq;
      const r = await api('POST', '/api/dns/preview', buildPayload());
      if (seq !== previewSeq || !r.ok) return;
      lastPreview = r.data || lastPreview;
      renderPreviewPane();
    }, 150);
  }

  for (const el of [typeSel, nameInput, contentInput, ttlInput, prioInput, proxiedBox, commentInput]) {
    el.addEventListener('input', schedulePreview);
    el.addEventListener('change', () => { syncIPPicker(); schedulePreview(); });
  }
  syncIPPicker();
  schedulePreview();

  const split = h('div', { class: 'bp-split' },
    h('div', { class: 'bp-form' },
      h('div', { class: 'row' },
        field('Cloudflare target', targetSel),
        field('Record type', typeSel)),
      field('Zone', zoneCtl.node),
      field('Name', nameInput, 'Enter subdomain (e.g. test), @ for zone apex, or full FQDN.'),
      ipPickerWrap,
      field('Content', contentInput),
      h('div', { class: 'row' },
        field('TTL (seconds)', ttlInput, '1 = Auto, or 60–86400.'),
        prioWrap),
      proxiedWrap,
      field('Comment (optional)', commentInput)),
    h('div', { class: 'bp-preview' },
      h('div', { class: 'bp-preview-head' },
        h('h3', {}, 'Live Terraform Preview'),
        copyButton('Copy', () => (previewTab === 'hcl' ? lastPreview.hcl : lastPreview.tfvars) || '')),
      h('div', { class: 'bp-tabs' }, hclTabBtn, varsTabBtn),
      previewStatus,
      previewCode,
      previewGuard));

  openDialog({
    title: isEdit ? 'Edit DNS record: ' + existing.name : 'Create Cloudflare DNS record',
    submitLabel: isEdit ? 'Save changes' : 'Create record',
    wide: true,
    body: [split],
    onSubmit: async () => {
      const path = isEdit ? '/api/dns/' + existing.id + '/edit' : '/api/dns';
      const msg = await submitting('POST', path, buildPayload());
      if (msg) return msg;
      if (onSaved) onSaved();
      else route();
      return null;
    },
  });
}

function reviewDNSChangesDialog(reqBody) {
  const body = h('div', {}, h('div', { class: 'sub' }, 'Running terraform plan for Cloudflare DNS…'));
  const dlg = openDialog({ title: 'Review Cloudflare DNS changes', submitLabel: '', wide: true, body: [body] });
  api('POST', '/api/dns/plan', reqBody || {}).then((r) => {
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
      'DESTRUCTIVE DNS PLAN · ' + confirmTargetName,
      syncApply
    ) : null;
    applyBtn = applicable && isAdmin()
      ? button(destructive ? 'Apply (modifies/removes DNS)' : 'Apply DNS plan', destructive ? 'btn btn-danger' : 'btn btn-primary', () => {
        if (confirmCtrl && !confirmCtrl.isValid()) return;
        dlg.close();
        runDNSApplyStream({
          plan_id: plan.id,
          ...(target_id ? { target_id } : {}),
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
      changes && changes.length ? planChangesTable(changes) : h('p', { class: 'sub' }, 'Cloudflare already matches the desired DNS records.'),
      applicable ? h('p', { class: 'sub' }, 'Only this exact saved plan is applied, once, within 15 minutes.') : null,
      ranBlock(commands)));
  });
}

function runDNSApplyStream(payload) {
  const pre = h('pre', { class: 'log' }, '');
  const statusEl = h('div', { class: 'log-status' }, 'Applying Cloudflare DNS plan…');
  const dlg = openDialog({
    title: 'Applying Cloudflare DNS',
    submitLabel: '',
    wide: true,
    body: [statusEl, pre],
  });
  apiStream('/api/dns/apply', payload, (line) => {
    pre.textContent += line;
    pre.scrollTop = pre.scrollHeight;
  }).then((res) => {
    if (!dlg.isConnected) return;
    const out = res.result || {};
    if (res.error || out.error) {
      statusEl.replaceChildren(notice(res.error || out.error));
      return;
    }
    const parts = [];
    if (out.created && out.created.length) parts.push('Created: ' + out.created.join(', '));
    if (out.updated && out.updated.length) parts.push('Updated: ' + out.updated.join(', '));
    if (out.destroyed && out.destroyed.length) parts.push('Removed: ' + out.destroyed.join(', '));
    statusEl.replaceChildren(
      h('div', { class: 'notice ok-box' }, parts.join(' · ') || 'Cloudflare DNS applied cleanly.'),
      out.run_id ? h('div', { class: 'bar' }, button('Open permalink log', () => openRunPermalink(out.run_id))) : null
    );
    route();
  });
}

async function runDNSDriftCheck(targets) {
  const done = toast('Checking Cloudflare DNS for drift…');
  const results = await Promise.all((targets || []).map((t) => api('POST', '/api/dns/drift', { target_id: t.id })));
  done();
  const failed = results.find((x) => !x.ok);
  if (failed && results.every((x) => !x.ok)) {
    infoDialog('DNS drift check failed', problem(failed.data));
    return;
  }
  const items = results.flatMap((x) => (x.ok && x.data.drift && x.data.drift.items) || []);
  const cmds = results.flatMap((x) => (x.ok && x.data.commands) || []);
  if (items.length === 0) {
    infoDialog('DNS drift check', [h('p', {}, 'No drift found: Cloudflare matches the dashboard.'), ranBlock(cmds)]);
  }
  route();
}

function adoptDNSRecordDialog(data) {
  const targets = ((data && data.targets) || []).filter((t) => t.configured);
  if (targets.length === 0) {
    infoDialog('Adopt DNS record', notice('Configure a Cloudflare target first.'));
    return;
  }
  const targetSel = h('select', { class: 'input' },
    targets.map((t) => h('option', { value: String(t.id), selected: Boolean(t.is_default) }, t.name)));
  const zoneSel = h('select', { class: 'input' });
  const loadBtn = button('Load live records', 'btn', loadLive);
  const listWrap = h('div', {}, emptyText('Choose a zone and click Load live records.'));
  const previewWrap = h('div');
  let dlg = null;

  const syncZones = () => {
    const t = targets.find((x) => x.id === Number(targetSel.value)) || targets[0];
    const zs = (t.discovery && t.discovery.zones) || [];
    zoneSel.replaceChildren(...(zs.length
      ? zs.map((z) => h('option', { value: z.id }, z.name))
      : [h('option', { value: '' }, '(Run Test / Refresh discovery on target first)')]));
  };
  targetSel.addEventListener('change', syncZones);
  syncZones();

  async function loadLive() {
    if (!zoneSel.value) return;
    listWrap.replaceChildren(h('p', { class: 'sub' }, 'Fetching live Cloudflare records…'));
    previewWrap.replaceChildren();
    const r = await api('GET', '/api/providers/targets/' + targetSel.value + '/zones/' + encodeURIComponent(zoneSel.value) + '/records');
    if (!r.ok) { listWrap.replaceChildren(notice(r.data.error)); return; }
    const recs = (r.data.records || []).filter((rec) => ['A', 'AAAA', 'CNAME', 'TXT', 'MX'].includes(rec.type));
    if (recs.length === 0) {
      listWrap.replaceChildren(emptyText('No adoptable A/AAAA/CNAME/TXT/MX records found in this zone.'));
      return;
    }
    listWrap.replaceChildren(h('table', {},
      h('thead', {}, h('tr', {}, th('Name'), th('Type'), th('Content'), th('TTL'), th('', 'col-act'))),
      h('tbody', {}, recs.map((rec) => h('tr', {},
        h('td', { class: 'name' }, rec.name),
        h('td', {}, h('span', { class: 'tag' }, rec.type)),
        h('td', { class: 'mono wrap' }, rec.content),
        h('td', { class: 'num' }, rec.ttl === 1 ? 'Auto' : String(rec.ttl)),
        h('td', { class: 'col-act' }, button('Check adopt', 'btn btn-small', async () => {
          previewWrap.replaceChildren(h('p', { class: 'sub' }, 'Running terraform plan import preview…'));
          const pr = await api('POST', '/api/dns/adopt/preview', {
            target_id: Number(targetSel.value),
            zone_id: rec.zone_id,
            zone_name: rec.zone_name || zoneSel.selectedOptions[0].textContent,
            cf_record_id: rec.id,
            name: rec.name,
            type: rec.type,
            content: rec.content,
            ttl: rec.ttl,
            proxied: rec.proxied,
            priority: rec.priority || 0,
            comment: rec.comment || '',
          });
          if (!pr.ok) { previewWrap.replaceChildren(problem(pr.data)); return; }
          if (!pr.data.ready) {
            previewWrap.replaceChildren(notice(pr.data.plain_summary), pr.data.changes ? planChangesTable(pr.data.changes) : null, ranBlock(pr.data.commands));
            return;
          }
          previewWrap.replaceChildren(
            h('div', { class: 'notice ok-box' }, pr.data.plain_summary),
            h('div', { class: 'toolbar' }, button('Adopt into infra-node', 'btn btn-primary', () => {
              dlg.close();
              runDNSApplyStream({ target_id: pr.data.target_id, plan_id: pr.data.plan_id });
            })),
            ranBlock(pr.data.commands));
        })))))));
  }

  dlg = openDialog({
    title: 'Adopt existing Cloudflare DNS record',
    submitLabel: '',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Imports an existing Cloudflare DNS record into Terraform state only when the plan shows zero changes.'),
      h('div', { class: 'row' }, field('Cloudflare target', targetSel), field('Zone', zoneSel)),
      h('div', { class: 'toolbar' }, loadBtn),
      listWrap,
      previewWrap,
    ],
  });
}

async function dnsBackupsDialog(targets) {
  const listTargets = Array.isArray(targets) ? targets : [];
  let currentTargetID = (listTargets.find((t) => t.is_default) || listTargets[0] || {}).id || 0;
  if (!currentTargetID) {
    infoDialog('DNS state backups', notice('No Cloudflare target configured.'));
    return;
  }
  const listWrap = h('div');
  const preview = h('div');
  let dlg = null;

  async function load() {
    preview.replaceChildren();
    listWrap.replaceChildren(h('p', { class: 'sub' }, 'Loading state backups…'));
    const r = await api('GET', '/api/dns/backups?target_id=' + currentTargetID);
    if (!r.ok) { listWrap.replaceChildren(notice(r.data.error)); return; }
    const backups = r.data.backups || [];
    listWrap.replaceChildren(backups.length === 0
      ? emptyText('No DNS state backups saved yet.')
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Backup'), th('Taken'), th('Size'), th('', 'col-act'))),
        h('tbody', {}, backups.map((b) => h('tr', {},
          h('td', { class: 'mono' }, b.id),
          h('td', {}, when(b.created_at)),
          h('td', { class: 'num' }, b.size + ' B'),
          h('td', { class: 'col-act' },
            button('Preview', 'btn btn-small', async () => {
              preview.replaceChildren(h('p', { class: 'sub' }, 'Running plan against ' + b.id + '…'));
              const pr = await api('POST', '/api/dns/backups/' + encodeURIComponent(b.id) + '/preview', { target_id: currentTargetID });
              if (!pr.ok) { preview.replaceChildren(problem(pr.data)); return; }
              preview.replaceChildren(...[
                h('p', {}, pr.data.plain_summary),
                pr.data.changes && pr.data.changes.length ? planChangesTable(pr.data.changes) : null,
                ranBlock(pr.data.commands),
              ].filter(Boolean));
            }),
            ' ',
            button('Restore', 'btn btn-small danger-text', async () => {
              const rr = await api('POST', '/api/dns/backups/' + encodeURIComponent(b.id) + '/restore', { target_id: currentTargetID });
              if (!rr.ok) { infoDialog('Restore DNS state', notice(rr.data.error)); return; }
              dlg.close();
              toast('Restored DNS state backup ' + b.id);
              route();
            })))))));
  }

  let targetSelRow = null;
  if (listTargets.length > 1) {
    const sel = h('select', { class: 'input' },
      listTargets.map((t) => h('option', { value: String(t.id), selected: t.id === currentTargetID }, t.name)));
    sel.addEventListener('change', () => { currentTargetID = Number(sel.value); load(); });
    targetSelRow = field('Cloudflare target', sel);
  }
  dlg = openDialog({
    title: 'Cloudflare DNS state backups',
    submitLabel: '',
    wide: true,
    body: [targetSelRow, listWrap, preview].filter(Boolean),
  });
  await load();
}
