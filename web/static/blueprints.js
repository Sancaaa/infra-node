'use strict';

// Guided Terraform Multi-Blueprint & Stack Preset UI (OD-43 Stage 2, OD-46 Stage 6).
// Loaded after app.js and builder.js via <script defer> with zero build step
// and strict-CSP DOM construction via h().

const MACHINE_BLUEPRINTS = [
  {
    id: 'proxmox_lxc',
    kind: 'lxc',
    title: 'Proxmox LXC Container',
    subtitle: 'Lightweight Linux container from a Proxmox template.',
    cores: 1,
    memory_mb: 512,
    disk_gb: 8,
    auto_configure: true,
    matchGroups: [],
  },
  {
    id: 'proxmox_vm',
    kind: 'vm',
    title: 'Proxmox QEMU VM (Cloud-Init)',
    subtitle: 'Full KVM virtual machine with QEMU Guest Agent, cloud-init SSH user, and optional VLAN.',
    cores: 2,
    memory_mb: 2048,
    disk_gb: 16,
    ssh_user: 'ubuntu',
    auto_configure: true,
    matchGroups: [],
  },
  {
    id: 'web_app_node',
    kind: 'vm',
    title: 'Web App Node (Preset Stack)',
    subtitle: 'Cloud-Init VM (2 CPU, 2 GB RAM, 16 GB disk) pre-configured for web/app workloads.',
    cores: 2,
    memory_mb: 2048,
    disk_gb: 16,
    ssh_user: 'ubuntu',
    auto_configure: true,
    matchGroups: ['web', 'app', 'apps', 'proxy'],
  },
  {
    id: 'db_node',
    kind: 'vm',
    title: 'Database / State Node (Preset Stack)',
    subtitle: 'Cloud-Init VM (2 CPU, 4 GB RAM, 32 GB disk) sized for stateful database workloads.',
    cores: 2,
    memory_mb: 4096,
    disk_gb: 32,
    ssh_user: 'ubuntu',
    auto_configure: true,
    matchGroups: ['db', 'database', 'postgres', 'mysql', 'redis'],
  },
];

function inferDefaultSSHUser(label) {
  const s = (label || '').toLowerCase();
  if (s.includes('debian')) return 'debian';
  if (s.includes('alpine')) return 'alpine';
  if (s.includes('rocky')) return 'rocky';
  if (s.includes('alma')) return 'almalinux';
  return 'ubuntu';
}

function parseDNSInput(raw) {
  return (raw || '')
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatStorageOptionLabel(s) {
  const caps = [];
  if (s.type) caps.push(s.type);
  if (s.thin) caps.push('thin');
  if (s.snapshottable) caps.push('snapshots');
  return s.name + (caps.length ? ' (' + caps.join(' · ') + ')' : '');
}

function formatBridgeOptionLabel(b) {
  const hints = [];
  if (b.cidr) hints.push(b.cidr);
  if (b.vlan_aware) hints.push('VLAN-aware');
  return b.name + (hints.length ? ' — ' + hints.join(' · ') : '');
}

function selectPreferredOption(ctrl, preferred) {
  if (!preferred || !ctrl) return;
  if (ctrl.tagName === 'SELECT') {
    for (const opt of ctrl.options) {
      if (opt.value === preferred) {
        ctrl.value = preferred;
        return;
      }
    }
    return;
  }
  ctrl.value = preferred;
}

// Shared Proxmox blueprint form controls used by Create machine and Adopt machine.
function blueprintMachineControls(initialDisc, opts) {
  const isAdopt = Boolean(opts && opts.adopt);
  const initialKind = (opts && opts.kind) || 'lxc';
  let disc = initialDisc || {};
  let defaults = (opts && opts.defaults) || {};

  const nodeWrap = h('div');
  const lxcStorageWrap = h('div');
  const vmStorageWrap = h('div');
  const bridgeWrap = h('div');
  const lxcTemplateWrap = h('div');
  const vmTemplateWrap = h('div');
  const cloudImageWrap = h('div');

  const vmSource = h('select', { class: 'input' },
    h('option', { value: 'clone' }, 'Clone VM Template'),
    h('option', { value: 'cloud_image' }, 'Cloud Image (.qcow2 / .img)'));

  const sshUser = input({
    type: 'text',
    value: defaults.default_ssh_user || 'ubuntu',
    autocomplete: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    placeholder: 'ubuntu',
  });
  let sshUserEdited = false;
  sshUser.addEventListener('input', () => {
    sshUserEdited = true;
  });

  const vlanID = input({
    type: 'number',
    min: '1',
    max: '4094',
    placeholder: 'Untagged',
  });
  const diskInterface = h('select', { class: 'input' },
    h('option', { value: 'scsi0' }, 'scsi0 (VirtIO SCSI)'),
    h('option', { value: 'virtio0' }, 'virtio0 (VirtIO Block)'),
    h('option', { value: 'sata0' }, 'sata0 (SATA)'));
  const dnsServers = input({
    type: 'text',
    value: defaults.default_dns || '',
    autocomplete: 'off',
    spellcheck: 'false',
    placeholder: '1.1.1.1, 8.8.8.8',
  });
  let dnsEdited = false;
  dnsServers.addEventListener('input', () => {
    dnsEdited = true;
  });

  let currentKind = initialKind;
  let nodeCtrl, lxcStorageCtrl, vmStorageCtrl, bridgeCtrl, lxcTemplateCtrl, vmTemplateCtrl, vmTemplateCustomCtrl, cloudImageCtrl;

  function maybeAutoSSHUser(label) {
    if (!sshUserEdited && !defaults.default_ssh_user && label) {
      sshUser.value = inferDefaultSSHUser(label);
    }
  }

  function syncVMSourceVisibility() {
    const isVM = currentKind === 'vm';
    lxcStorageWrap.hidden = isVM;
    vmStorageWrap.hidden = !isVM;
    lxcTemplateWrap.hidden = isVM;
    vmSection.hidden = !isVM;
    if (isVM) {
      const isClone = vmSource.value === 'clone';
      vmTemplateWrap.hidden = !isClone;
      cloudImageWrap.hidden = isClone;
    }
  }

  function fillNodeLists() {
    const n = nodeCtrl ? nodeCtrl.value : '';
    lxcStorageCtrl = selectOrInput(
      (disc.storages || []).filter((s) => !n || s.node === n).map((s) => ({
        value: s.name,
        label: formatStorageOptionLabel(s),
      })),
      defaults.default_storage || 'local-lvm'
    );
    selectPreferredOption(lxcStorageCtrl, defaults.default_storage);

    vmStorageCtrl = selectOrInput(
      (disc.vm_storages || []).filter((s) => !n || s.node === n).map((s) => ({
        value: s.name,
        label: formatStorageOptionLabel(s),
      })),
      defaults.default_vm_storage || 'local-lvm'
    );
    selectPreferredOption(vmStorageCtrl, defaults.default_vm_storage);

    bridgeCtrl = selectOrInput(
      (disc.bridges || []).filter((b) => !n || b.node === n).map((b) => ({
        value: b.name,
        label: formatBridgeOptionLabel(b),
      })),
      defaults.default_bridge || 'vmbr0'
    );
    selectPreferredOption(bridgeCtrl, defaults.default_bridge);

    lxcTemplateCtrl = selectOrInput(
      (disc.templates || []).filter((t) => !n || t.node === n).map((t) => ({
        value: t.volid,
        label: t.volid,
      })),
      'local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst'
    );

    const vmTemplates = (disc.vm_templates || []).filter((t) => !n || t.node === n);
    if (vmTemplates.length > 0) {
      vmTemplateCtrl = h('select', { class: 'input' },
        vmTemplates.map((t) => h('option', { value: String(t.vmid) }, t.vmid + (t.name ? ' — ' + t.name : ''))),
        h('option', { value: '__custom__' }, 'Custom VM ID…'));
      vmTemplateCustomCtrl = input({
        type: 'number',
        min: '100',
        placeholder: '9000',
        hidden: true,
      });
      vmTemplateCtrl.addEventListener('change', () => {
        const custom = vmTemplateCtrl.value === '__custom__';
        vmTemplateCustomCtrl.hidden = !custom;
        if (!custom && vmTemplateCtrl.selectedOptions[0]) {
          maybeAutoSSHUser(vmTemplateCtrl.selectedOptions[0].textContent);
        }
      });
      if (vmSource.value === 'clone' && vmTemplates[0]) {
        maybeAutoSSHUser(vmTemplates[0].name);
      }
      vmTemplateWrap.replaceChildren(
        field('Source VM Template', h('div', { class: 'bp-stack' }, vmTemplateCtrl, vmTemplateCustomCtrl),
          'Proxmox QEMU template (template = 1) with cloud-init enabled.')
      );
    } else {
      vmTemplateCtrl = input({ type: 'number', min: '100', placeholder: '9000' });
      vmTemplateCustomCtrl = null;
      vmTemplateWrap.replaceChildren(
        field('Source Template VM ID', vmTemplateCtrl, 'Numeric Proxmox VM ID of the template to clone (for example 9000).')
      );
    }

    const cloudImages = (disc.cloud_images || []).filter((c) => !n || c.node === n);
    cloudImageCtrl = selectOrInput(
      cloudImages.map((c) => ({ value: c.volid, label: c.volid })),
      'local:import/ubuntu-24.04-server-cloudimg-amd64.qcow2'
    );
    if (cloudImageCtrl.tagName === 'SELECT') {
      cloudImageCtrl.addEventListener('change', () => maybeAutoSSHUser(cloudImageCtrl.value));
    }

    lxcStorageWrap.replaceChildren(field('Storage (rootdir)', lxcStorageCtrl));
    vmStorageWrap.replaceChildren(field('VM Storage (images)', vmStorageCtrl));
    bridgeWrap.replaceChildren(field('Network bridge', bridgeCtrl));
    lxcTemplateWrap.replaceChildren(field(isAdopt ? 'Template (for OS type)' : 'LXC Template', lxcTemplateCtrl, 'Debian or Ubuntu LXC template on the chosen node.'));
    cloudImageWrap.replaceChildren(field('Cloud Image (.qcow2 / .img)', cloudImageCtrl, 'Cloud-init image stored in Proxmox import or iso storage.'));
    syncVMSourceVisibility();
  }

  function rebuildNodes() {
    const nodeOpts = (disc.nodes || []).map((n) => ({
      value: n.name,
      label: n.name + (n.status ? ' (' + n.status + ')' : ''),
    }));
    nodeCtrl = selectOrInput(nodeOpts, 'pve');
    nodeWrap.replaceChildren(field('Node', nodeCtrl));
    if (nodeCtrl.tagName === 'SELECT') {
      nodeCtrl.addEventListener('change', fillNodeLists);
    }
    fillNodeLists();
  }

  const vmSection = h('div', { class: 'bp-vm-section' },
    h('div', { class: 'row' },
      field('VM image source', vmSource),
      field('Cloud-init SSH user', sshUser, 'Created via cloud-init and enrolled into Hosts.')),
    vmTemplateWrap,
    cloudImageWrap,
    h('div', { class: 'row three' },
      field('VLAN tag (optional)', vlanID, '1–4094, or empty for untagged.'),
      field('Disk interface', diskInterface),
      field('DNS servers (optional)', dnsServers, 'Comma-separated IPs.')));

  vmSource.addEventListener('change', () => {
    syncVMSourceVisibility();
    if (vmSource.value === 'cloud_image' && cloudImageCtrl) {
      maybeAutoSSHUser(cloudImageCtrl.value);
    } else if (vmSource.value === 'clone' && vmTemplateCtrl && vmTemplateCtrl.selectedOptions && vmTemplateCtrl.selectedOptions[0]) {
      maybeAutoSSHUser(vmTemplateCtrl.selectedOptions[0].textContent);
    }
  });

  rebuildNodes();

  return {
    nodeWrap,
    storageSlot: h('div', {}, lxcStorageWrap, vmStorageWrap),
    bridgeWrap,
    lxcTemplateWrap,
    vmSection,
    setDiscovery(nextDisc, nextDefaults) {
      disc = nextDisc || {};
      defaults = nextDefaults || {};
      if (!sshUserEdited) {
        sshUser.value = defaults.default_ssh_user || 'ubuntu';
      }
      if (!dnsEdited) {
        dnsServers.value = defaults.default_dns || '';
      }
      rebuildNodes();
    },
    setKind(kind, presetSSHUser) {
      currentKind = kind === 'vm' ? 'vm' : 'lxc';
      if (!sshUserEdited) {
        if (defaults.default_ssh_user) {
          sshUser.value = defaults.default_ssh_user;
        } else if (presetSSHUser) {
          sshUser.value = presetSSHUser;
        }
      }
      syncVMSourceVisibility();
    },
    read(blueprintId) {
      const isVM = currentKind === 'vm';
      const storage = (isVM ? vmStorageCtrl.value : lxcStorageCtrl.value).trim();
      const base = {
        kind: currentKind,
        node: nodeCtrl.value.trim(),
        storage,
        bridge: bridgeCtrl.value.trim(),
        blueprint: blueprintId || '',
      };
      if (!isVM) {
        return { ...base, template: lxcTemplateCtrl.value.trim() };
      }
      let templateVMID = 0;
      if (vmSource.value === 'clone') {
        const rawID = vmTemplateCtrl.value === '__custom__' && vmTemplateCustomCtrl
          ? vmTemplateCustomCtrl.value
          : vmTemplateCtrl.value;
        templateVMID = Number(rawID) || 0;
      }
      return {
        ...base,
        vm_source: vmSource.value,
        template_vm_id: templateVMID,
        cloud_image: vmSource.value === 'cloud_image' ? cloudImageCtrl.value.trim() : '',
        ssh_user: sshUser.value.trim(),
        vlan_id: vlanID.value.trim() ? Number(vlanID.value) : 0,
        disk_interface: diskInterface.value,
        dns_servers: parseDNSInput(dnsServers.value),
      };
    },
  };
}

function buildTargetHintsNode(target) {
  if (!target) return null;
  const def = target.defaults || {};
  const d = target.discovery || {};
  const hints = [];
  if (def.naming_prefix) hints.push('prefix: ' + def.naming_prefix);
  if (def.default_pool_id) hints.push('pool: ' + def.default_pool_id);
  if (def.default_tags) hints.push('tags: ' + def.default_tags);
  if (d.next_vmid) hints.push('next free VMID: ' + d.next_vmid);
  if (hints.length === 0) return null;
  return h('p', { class: 'hint' }, 'Target "' + target.name + '" conventions: ' + hints.join(' · '));
}

async function createMachineDialog() {
  const [px, groupsRes] = await Promise.all([api('GET', '/api/proxmox/targets'), api('GET', '/api/groups')]);
  if (!px.ok) {
    infoDialog('Create machine', notice(px.data.error));
    return;
  }
  const targets = px.data.targets || [];
  let selectedTarget = targets.find((t) => t.is_default) || targets[0] || null;
  const disc = (selectedTarget && selectedTarget.discovery) || {};
  const defaults = (selectedTarget && selectedTarget.defaults) || {};
  const groups = groupsRes.ok ? groupsRes.data.groups : [];

  let activeBP = MACHINE_BLUEPRINTS[0];
  let lastPrefix = defaults.naming_prefix || '';
  const name = input({
    type: 'text',
    value: lastPrefix,
    autocomplete: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
    placeholder: (lastPrefix || '') + 'web-1',
  });
  let nameEdited = false;
  name.addEventListener('input', () => {
    nameEdited = name.value !== '' && name.value !== lastPrefix;
  });

  const sizeWrap = h('div');
  let size = sizeControls({ cores: activeBP.cores, memory_mb: activeBP.memory_mb, disk_gb: activeBP.disk_gb });
  sizeWrap.replaceChildren(...size.nodes);

  const bp = blueprintMachineControls(disc, { kind: activeBP.kind, adopt: false, defaults });
  const discNoticeWrap = h('div');
  const hintsWrap = h('div');

  function syncTargetMeta() {
    const d = (selectedTarget && selectedTarget.discovery) || {};
    const def = (selectedTarget && selectedTarget.defaults) || {};
    discNoticeWrap.replaceChildren(
      !d.checked_at ? notice('Run "Test / Refresh discovery" in Settings → Proxmox Targets for "' + (selectedTarget ? selectedTarget.name : 'target') + '" to fill node, pool, storage, bridge, template and image lists.') : ''
    );
    const hintNode = buildTargetHintsNode(selectedTarget);
    hintsWrap.replaceChildren(hintNode || '');
    const nextPrefix = def.naming_prefix || '';
    if (!nameEdited || name.value === lastPrefix) {
      name.value = nextPrefix;
    }
    lastPrefix = nextPrefix;
    name.placeholder = (nextPrefix || '') + 'web-1';
  }
  syncTargetMeta();

  let targetSel = null;
  let targetField = null;
  if (targets.length > 0) {
    targetSel = h('select', { class: 'input' },
      targets.map((t) => h('option', { value: String(t.id), selected: selectedTarget && t.id === selectedTarget.id },
        t.name + (t.is_default ? ' (default)' : '') + ' — ' + t.endpoint)));
    targetSel.addEventListener('change', () => {
      const tid = Number(targetSel.value);
      selectedTarget = targets.find((t) => t.id === tid) || selectedTarget;
      bp.setDiscovery(selectedTarget && selectedTarget.discovery, selectedTarget && selectedTarget.defaults);
      syncTargetMeta();
    });
    targetField = field('Proxmox target', targetSel);
  }

  const ipMode = h('select', { class: 'input' }, h('option', { value: 'static' }, 'Static IPv4'), h('option', { value: 'dhcp' }, 'DHCP'));
  const ipCIDR = input({ type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: '192.168.1.50/24', required: '' });
  const gateway = input({ type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: '192.168.1.1' });
  const staticFields = h('div', { class: 'row' }, field('IP address / prefix', ipCIDR), field('Gateway (optional)', gateway));
  ipMode.addEventListener('change', () => {
    staticFields.hidden = ipMode.value !== 'static';
    ipCIDR.required = ipMode.value === 'static';
  });

  const groupBoxes = groups.map((g) => ({ id: g.id, box: h('input', { type: 'checkbox' }), g }));
  const autoCfg = h('input', { type: 'checkbox', checked: true });

  const bpButtons = new Map();
  function selectBlueprint(def) {
    activeBP = def;
    for (const [id, btn] of bpButtons.entries()) {
      btn.classList.toggle('active', id === def.id);
    }
    bp.setKind(def.kind, def.ssh_user);
    size = sizeControls({ cores: def.cores, memory_mb: def.memory_mb, disk_gb: def.disk_gb });
    sizeWrap.replaceChildren(...size.nodes);
    autoCfg.checked = Boolean(def.auto_configure);
    if (def.matchGroups && def.matchGroups.length > 0) {
      const targetsSet = new Set(def.matchGroups);
      for (const b of groupBoxes) {
        if (targetsSet.has(b.g.name.toLowerCase())) {
          b.box.checked = true;
        }
      }
    }
  }

  const bpGrid = h('div', { class: 'bp-grid' },
    MACHINE_BLUEPRINTS.map((def) => {
      const btn = h('button', {
        type: 'button',
        class: 'bp-card' + (def.id === activeBP.id ? ' active' : ''),
      },
      h('div', { class: 'bp-card-head' },
        h('span', { class: 'bp-card-title' }, def.title),
        h('span', { class: 'tag' }, def.kind === 'vm' ? 'VM' : 'LXC')),
      h('div', { class: 'sub bp-card-desc' }, def.subtitle));
      btn.addEventListener('click', () => selectBlueprint(def));
      bpButtons.set(def.id, btn);
      return btn;
    }));

  selectBlueprint(activeBP);

  openDialog({
    title: 'Create machine',
    submitLabel: 'Save and review changes',
    busyLabel: 'Saving…',
    wide: true,
    body: [
      targetField,
      discNoticeWrap,
      hintsWrap,
      h('div', { class: 'cmd-label-plain' }, 'Blueprint or stack preset'),
      bpGrid,
      field('Name', name, 'Lowercase letters, digits and hyphens (for example web-1). Also used as the host name.'),
      sizeWrap,
      h('div', { class: 'row' }, bp.nodeWrap, bp.storageSlot),
      h('div', { class: 'row' }, bp.bridgeWrap, field('IP address', ipMode)),
      staticFields,
      bp.lxcTemplateWrap,
      bp.vmSection,
      groups.length
        ? [h('div', { class: 'cmd-label-plain' }, 'Groups'), h('div', { class: 'choices' }, groupBoxes.map((b) => check(b.box, [b.g.name, h('span', { class: 'sub' }, b.g.hosts.length + ' hosts')])))]
        : h('p', { class: 'sub' }, 'No groups yet. You can assign groups later.'),
      check(autoCfg, 'Configure it after creation'),
      h('p', { class: 'hint' }, 'Applies its groups\' template config once the machine is created and online.'),
    ],
    onSubmit: async () => {
      const targetID = selectedTarget ? selectedTarget.id : 0;
      const r = await api('POST', '/api/machines', {
        ...(targetID ? { target_id: targetID } : {}),
        name: name.value.trim(),
        ...size.read(),
        ...bp.read(activeBP.id),
        ip_mode: ipMode.value,
        ip_cidr: ipMode.value === 'static' ? ipCIDR.value.trim() : '',
        gateway: ipMode.value === 'static' ? gateway.value.trim() : '',
        auto_configure: autoCfg.checked,
        group_ids: groupBoxes.filter((b) => b.box.checked).map((b) => b.id),
      });
      if (!r.ok) return r.data.error;
      route();
      reviewTerraformDialog(targetID ? { target_id: targetID } : undefined);
      return null;
    },
  });
}

async function adoptMachineDialog() {
  const [px, groupsRes] = await Promise.all([api('GET', '/api/proxmox/targets'), api('GET', '/api/groups')]);
  if (!px.ok) {
    infoDialog('Adopt machine', notice(px.data.error));
    return;
  }
  const targets = px.data.targets || [];
  let selectedTarget = targets.find((t) => t.is_default) || targets[0] || null;
  const disc = (selectedTarget && selectedTarget.discovery) || {};
  const defaults = (selectedTarget && selectedTarget.defaults) || {};
  const groups = groupsRes.ok ? groupsRes.data.groups : [];

  const kindSel = h('select', { class: 'input' },
    h('option', { value: 'lxc' }, 'LXC Container'),
    h('option', { value: 'vm' }, 'QEMU VM (Cloud-Init)'));
  const vmid = input({ type: 'number', min: '100', required: '', placeholder: '105' });
  const name = input({ type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'praktikum' });
  const size = sizeControls(MACHINE_PRESETS[0]);
  const bp = blueprintMachineControls(disc, { kind: 'lxc', adopt: true, defaults });

  let targetField = null;
  if (targets.length > 1) {
    const targetSel = h('select', { class: 'input' },
      targets.map((t) => h('option', { value: String(t.id), selected: selectedTarget && t.id === selectedTarget.id }, t.name)));
    targetSel.addEventListener('change', () => {
      const tid = Number(targetSel.value);
      selectedTarget = targets.find((t) => t.id === tid) || selectedTarget;
      bp.setDiscovery(selectedTarget && selectedTarget.discovery, selectedTarget && selectedTarget.defaults);
    });
    targetField = field('Proxmox target', targetSel);
  }

  kindSel.addEventListener('change', () => {
    bp.setKind(kindSel.value, 'ubuntu');
  });

  const ipMode = h('select', { class: 'input' }, h('option', { value: 'static' }, 'Static IPv4'), h('option', { value: 'dhcp' }, 'DHCP'));
  const ipCIDR = input({ type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: '192.168.1.50/24', required: '' });
  const gateway = input({ type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: '192.168.1.1' });
  const staticRow = h('div', { class: 'row' }, field('IP address / prefix', ipCIDR), field('Gateway (optional)', gateway));
  ipMode.addEventListener('change', () => {
    staticRow.hidden = ipMode.value !== 'static';
    ipCIDR.required = ipMode.value === 'static';
  });
  const groupBoxes = groups.map((g) => ({ id: g.id, box: h('input', { type: 'checkbox' }), g }));
  const preview = h('div');

  let dlg = null;
  dlg = openDialog({
    title: 'Adopt a Proxmox machine',
    submitLabel: 'Check for adoption',
    busyLabel: 'Checking…',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Imports a hand-made container or VM into Terraform state. Enter its Proxmox node, VM ID and current settings; the review must show no changes before Adopt is allowed.'),
      targetField,
      h('div', { class: 'row' }, field('Machine kind', kindSel), bp.nodeWrap),
      h('div', { class: 'row' }, field('VM ID', vmid), field('Name', name)),
      size.nodes,
      h('div', { class: 'row' }, bp.storageSlot, bp.bridgeWrap),
      field('IP address', ipMode),
      staticRow,
      bp.lxcTemplateWrap,
      bp.vmSection,
      groups.length ? [h('div', { class: 'cmd-label-plain' }, 'Groups'), h('div', { class: 'choices' }, groupBoxes.map((b) => check(b.box, b.g.name)))] : null,
      preview,
    ],
    onSubmit: async () => {
      preview.replaceChildren();
      const targetID = selectedTarget ? selectedTarget.id : 0;
      const r = await api('POST', '/api/machines/adopt/preview', {
        ...(targetID ? { target_id: targetID } : {}),
        vmid: Number(vmid.value),
        name: name.value.trim(),
        ...size.read(),
        ...bp.read(kindSel.value === 'vm' ? 'proxmox_vm' : 'proxmox_lxc'),
        ip_mode: ipMode.value,
        ip_cidr: ipMode.value === 'static' ? ipCIDR.value.trim() : '',
        gateway: ipMode.value === 'static' ? gateway.value.trim() : '',
        group_ids: groupBoxes.filter((b) => b.box.checked).map((b) => b.id),
      });
      if (!r.ok) {
        if (r.data.detail || r.data.commands) {
          preview.replaceChildren(...[problem(r.data), ranBlock(r.data.commands)].filter(Boolean));
          return KEEP_OPEN;
        }
        return r.data.error;
      }
      if (!r.data.ready) {
        preview.replaceChildren(h('div', {},
          notice(r.data.plain_summary),
          planChangesTable(r.data.changes || []),
          ranBlock(r.data.commands)));
        return KEEP_OPEN;
      }
      const adoptBtn = button('Adopt ' + name.value.trim(), 'btn btn-primary', () => {
        dlg.close();
        logDialog('Adopting ' + name.value.trim(), {
          plan_id: r.data.plan_id,
          ...(r.data.target_id ? { target_id: r.data.target_id } : {}),
        }, { path: '/api/terraform/apply', recap: tfRecap, failed: (a) => Boolean(a.error) });
      });
      preview.replaceChildren(h('div', {},
        h('div', { class: 'notice ok-box' }, r.data.plain_summary),
        h('div', { class: 'toolbar' }, adoptBtn),
        ranBlock(r.data.commands)));
      return KEEP_OPEN;
    },
  });
}

// Structured Pass / Warning / Blocked guardrails box shared by Terraform Plan and Playbook Run.
function renderGuardrailsBox(gr, onAckChange) {
  if (!gr || !gr.status) return null;
  if (gr.status === 'pass') {
    return h('div', { class: 'builder-ok me-gap' }, 'Guardrails passed');
  }
  const items = gr.items || [];
  if (gr.status === 'blocked') {
    return h('div', { class: 'notice danger-box me-gap' },
      h('strong', {}, 'Blocked by guardrails:'),
      h('ul', {}, items.map((i) => h('li', {}, i))));
  }
  let ackRow = null;
  if (onAckChange) {
    const box = h('input', { type: 'checkbox' });
    box.addEventListener('change', () => onAckChange(box.checked));
    ackRow = check(box, 'I acknowledge these guardrail warnings and want to proceed');
  }
  return h('div', { class: 'builder-warn me-gap' },
    h('strong', {}, 'Guardrail warnings:'),
    h('ul', {}, items.map((i) => h('li', {}, i))),
    ackRow);
}

// Read-only infrastructure topology (Proxmox Target / Node -> Machines -> Groups -> Roles).
async function topologyDialog() {
  const r = await api('GET', '/api/topology');
  if (!r.ok) {
    infoDialog('Infrastructure topology', notice(r.data.error));
    return;
  }
  const nodes = r.data.nodes || [];
  openDialog({
    title: 'Infrastructure topology',
    submitLabel: '',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Read-only map from Proxmox targets and nodes to machines, groups, and applied Ansible roles.'),
      nodes.length === 0
        ? emptyText('No machines defined yet.')
        : h('div', { class: 'topo-list' }, nodes.map((n) => h('div', { class: 'topo-node' },
          h('div', { class: 'topo-node-head' },
            h('div', {},
              h('strong', {}, n.node),
              n.target_name ? h('span', { class: 'tag' }, n.target_name) : null,
              n.pve_version ? h('span', { class: 'tag bp-kind' }, 'Proxmox VE ' + n.pve_version) : null),
            h('span', { class: 'sub' }, n.machines.length + ' machine(s)')),
          n.host_name ? h('div', { class: 'sub topo-node-host' },
            'Host: ', n.host_name, n.host_roles && n.host_roles.length ? ' · Node roles: ' + n.host_roles.join(', ') : '') : null,
          n.machines.length === 0
            ? h('div', { class: 'sub' }, 'No guest machines managed on this node yet.')
            : h('div', { class: 'topo-machines' }, n.machines.map((m) => h('div', { class: 'topo-machine' },
            h('div', { class: 'topo-m-head' },
              h('span', { class: 'name' }, m.name),
              h('span', { class: 'tag bp-kind' }, m.kind === 'vm' ? 'VM' : 'LXC'),
              m.vm_id ? h('span', { class: 'sub num' }, (m.kind === 'vm' ? 'VM ' : 'CT ') + m.vm_id) : null,
              m.address ? h('span', { class: 'sub mono' }, m.address) : null),
            h('div', { class: 'sub topo-m-meta' },
              'Groups: ', m.groups.length ? m.groups.map((g) => g.name + (g.roles.length ? ' (' + g.roles.join(', ') + ')' : '')).join(' · ') : 'none',
              m.roles.length ? ' | Effective roles: ' + m.roles.join(', ') : ''))))))),
    ],
  });
}
