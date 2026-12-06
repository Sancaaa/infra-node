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

function provisionSubTabs(activeTab) {
  const items = [
    { id: 'machines', label: 'Machines', show: true },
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
  const px = await api('GET', '/api/proxmox');
  if (!px.ok) {
    container.replaceChildren(
      pageHead('Provisioning', 'Manage Proxmox targets, discovery, global defaults, blueprints, machines, and custom Terraform stacks.'),
      provisionSubTabs('targets'),
      notice(px.data.error));
    return;
  }
  const p = px.data || {};
  const targets = p.targets || [];
  const tfInfo = p.terraform;
  const reloadTargets = () => route();

  const addTargetBtn = button('Add Proxmox target', 'btn btn-primary', () => proxmoxTargetDialog(null, reloadTargets));
  const backupsBtn = targets.length > 0 ? button('State backups…', 'btn', () => stateBackupsDialog(targets)) : null;

  const targetsSection = targets.length === 0
    ? h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'No Proxmox targets configured yet'),
      h('div', {}, 'Add one or more standalone Proxmox VE servers so Terraform can create, resize, and drift-check machines independently.'),
      addTargetBtn)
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

  container.replaceChildren(...[
    pageHead('Targets / Providers', 'Connect Proxmox VE servers with isolated token secrets, Terraform workspaces, discovery, and global defaults.', backupsBtn, targets.length > 0 ? addTargetBtn : null),
    provisionSubTabs('targets'),
    tfInfo && !tfInfo.installed ? notice(tfInfo.hint) : null,
    tfInfo && tfInfo.installed ? h('p', { class: 'sub' }, tfInfo.version) : null,
    targetsSection,
  ].filter(Boolean));
}

async function renderBlueprintsSubTab(container) {
  const [bpRes, pxRes] = await Promise.all([api('GET', '/api/blueprints'), api('GET', '/api/proxmox/targets')]);
  if (!bpRes.ok) {
    container.replaceChildren(pageHead('Blueprints'), provisionSubTabs('blueprints'), notice(bpRes.data.error));
    return;
  }
  const blueprints = bpRes.data.blueprints || [];
  const targets = pxRes && pxRes.ok ? (pxRes.data.targets || []) : [];
  const targetNames = new Map(targets.map((t) => [t.id, t.name]));
  const hasConfigured = targets.some((t) => t.configured);

  const newBtn = isAdmin()
    ? button('+ New custom blueprint', 'btn btn-primary', () => customBlueprintEditorDialog(null, targets, route))
    : null;
  const deployBtnFor = (bpID) => hasConfigured
    ? button(isAdmin() ? 'Deploy…' : 'Request…', 'btn btn-small btn-primary', () => {
      if (isAdmin()) createMachineDialog(bpID);
      else requestMachineDialog(bpID);
    })
    : null;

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
    pageHead('Blueprints', 'Reusable LXC and QEMU VM blueprints with optional locked parameters and live HCL preview.', newBtn),
    provisionSubTabs('blueprints'),
    sectionHead('Built-in Blueprints & Presets', 'Standard templates ready to deploy or request.'),
    h('div', { class: 'bp-grid' },
      MACHINE_BLUEPRINTS.map((def) => h('div', { class: 'bp-card' },
        h('div', { class: 'bp-card-head' },
          h('span', { class: 'bp-card-title' }, def.title),
          h('span', { class: 'tag' }, def.kind.toUpperCase())),
        h('div', { class: 'sub bp-card-desc' }, def.subtitle),
        h('div', { class: 'toolbar' }, deployBtnFor(def.id))))),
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
  const [stRes, pxRes] = await Promise.all([api('GET', '/api/stacks'), api('GET', '/api/proxmox/targets')]);
  if (!stRes.ok) {
    container.replaceChildren(pageHead('Custom Terraform Stacks'), provisionSubTabs('stacks'), notice(stRes.data.error));
    return;
  }
  const { stacks = [], terraform } = stRes.data;
  const targets = pxRes && pxRes.ok ? (pxRes.data.targets || []) : [];
  const configuredTargets = targets.filter((t) => t.configured);

  const newBtn = configuredTargets.length > 0
    ? button('New custom stack', 'btn btn-primary', () => stackEditorDialog(null, targets, route))
    : null;

  const body = stacks.length === 0
    ? h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'No custom Terraform stacks yet'),
      h('div', {}, configuredTargets.length > 0
        ? 'Write raw HCL in isolated workspaces for Proxmox pools, SDN, firewall rules, or advanced VM/LXC options — guarded by static HCL checks.'
        : 'Configure a Proxmox target in Targets / Providers first before creating a Terraform stack.'),
      newBtn)
    : h('table', {},
      h('thead', {}, h('tr', {}, th('Stack'), th('Target', 'col-hide'), th('Resources'), th('Last applied', 'col-hide'), th('', 'col-act'))),
      h('tbody', {}, stacks.map((st) => h('tr', {},
        h('td', { class: 'name' }, st.title || st.name, h('div', { class: 'sub mono' }, st.name)),
        h('td', { class: 'col-hide' }, st.target_name || ('Target #' + st.target_id)),
        h('td', { class: 'num' }, st.active_resources ? String(st.active_resources) + ' active' : h('span', { class: 'sub' }, '0')),
        h('td', { class: 'col-hide' }, st.last_applied_at ? when(st.last_applied_at) : h('span', { class: 'sub' }, 'Never')),
        h('td', { class: 'col-act' }, rowMenu([
          { label: 'Edit HCL…', run: () => stackEditorDialog(st, targets, route) },
          st.configured && { label: 'Plan & Apply…', run: () => stackPlanDialog(st, 'plan') },
          st.configured && st.active_resources > 0 && { label: 'Check drift', run: () => runStackDriftCheck(st) },
          st.configured && st.active_resources > 0 && { label: 'Enroll outputs to Hosts…', run: () => enrollStackDialog(st) },
          { label: 'State backups…', run: () => stackBackupsDialog(st) },
          { label: 'Export .zip', run: () => downloadExport('/api/stacks/' + st.id + '/export', 'terraform-stack-' + st.name + '.zip') },
          st.configured && st.active_resources > 0 && { label: 'Destroy resources…', danger: true, run: () => stackPlanDialog(st, 'destroy') },
          { label: st.active_resources > 0 ? 'Unmanage & Delete…' : 'Delete…', danger: true, run: () => deleteStackDialog(st) },
        ], 'Actions for ' + st.name))))));

  container.replaceChildren(...[
    pageHead('Custom Terraform Stacks', 'Raw HCL workspaces completely isolated from Blueprint-managed Machines state.', newBtn),
    provisionSubTabs('stacks'),
    terraform && !terraform.installed ? notice(terraform.hint) : null,
    body,
  ].filter(Boolean));
}

async function stackEditorDialog(existing, targetsInput, onSaved) {
  const isEdit = Boolean(existing && existing.id);
  let targets = targetsInput;
  if (!targets) {
    const px = await api('GET', '/api/proxmox/targets');
    targets = px && px.ok ? (px.data.targets || []) : [];
  }
  const configuredTargets = targets.filter((t) => t.configured);
  const availTargets = configuredTargets.length > 0 ? configuredTargets : targets;
  if (availTargets.length === 0) {
    infoDialog('Custom Terraform Stack', notice('Add and configure a Proxmox target under Machines → Targets / Providers first.'));
    return;
  }

  const defaultTarget = (existing && existing.target_id && availTargets.find((t) => t.id === existing.target_id))
    || availTargets.find((t) => t.is_default) || availTargets[0];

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
    placeholder: 'Lab Proxmox Pool & Firewall',
  });
  const desc = input({
    type: 'text',
    value: (existing && existing.description) || '',
    placeholder: 'Optional description',
  });
  const targetSel = h('select', { class: 'input' },
    availTargets.map((t) => h('option', { value: String(t.id), selected: defaultTarget && t.id === defaultTarget.id }, t.name)));
  const hclBox = h('textarea', {
    class: 'input editor',
    rows: '16',
    spellcheck: 'false',
    required: '',
  }, (existing && (existing.hcl_content || existing.prefillHCL)) || STACK_STARTER_HCL);
  const valOut = h('div');

  openDialog({
    title: isEdit ? 'Edit stack: ' + existing.name : 'New custom Terraform stack',
    submitLabel: 'Validate & save',
    busyLabel: 'Validating HCL…',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'infra-node manages versions.tf and provider.tf for your chosen Target automatically. Provisioners, manual provider blocks, local/external providers, and host file functions are blocked.'),
      h('div', { class: 'row three' },
        field('Stack slug name', name),
        field('Title (optional)', title),
        field('Proxmox target', targetSel)),
      field('Description (optional)', desc),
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
  const box = h('div', {}, h('p', { class: 'sub' }, 'Running terraform plan for stack ' + st.name + '…'));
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
    const { plan, plain_summary, changes, guardrails, applicable, commands } = r.data;
    const needsAck = Boolean(guardrails && guardrails.status === 'warning');
    let acked = false;
    let applyBtn = null;
    if (applicable) {
      applyBtn = button(isDestroy ? 'Confirm & Destroy' : 'Apply stack plan', isDestroy ? 'btn btn-danger' : 'btn btn-primary', () => {
        dlg.close();
        runStackApplyStream(st, {
          plan_id: plan.id,
          ...(needsAck ? { acknowledged_warnings: guardrails.items || [] } : {}),
        });
      });
      if (needsAck) applyBtn.disabled = true;
    }
    box.replaceChildren(...[
      h('p', {}, plain_summary),
      changes && changes.length ? planChangesTable(changes) : null,
      renderGuardrailsBox(guardrails, needsAck ? (v) => { acked = v; if (applyBtn) applyBtn.disabled = !acked; } : null),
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
    if (cands.length > 0) {
      postWrap.replaceChildren(h('div', { class: 'toolbar me-gap' },
        button('Enroll ' + cands.length + ' output host(s) into Hosts…', 'btn btn-primary', () => {
          dlg.close();
          enrollStackDialog(st, cands);
        })));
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
