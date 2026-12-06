'use strict';

// Guided Terraform Blueprints UX, Live HCL Preview & Expanded Capabilities (Stage 7).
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

function parseCSVList(raw) {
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

// Reusable select-with-custom-fallback control that keeps edited values intact
// even when Proxmox discovery has not run or does not include a custom value.
function flexSelectControl(opts) {
  const wrap = h('div', { class: 'bp-stack' });
  let options = (opts && opts.options) || [];
  let current = (opts && opts.value) || '';
  const placeholder = (opts && opts.placeholder) || '';
  let required = Boolean(opts && opts.required);
  const noneLabel = (opts && opts.noneLabel) || '';
  const allowCustom = !(opts && opts.noCustom);
  const onChange = (opts && opts.onChange) || null;
  let isDisabled = Boolean(opts && opts.disabled);
  let sel = null;
  let customInput = null;

  function render() {
    if (options.length > 0) {
      const hasVal = current === '' && noneLabel !== '' ? true : options.some((o) => o.value === current);
      const useCustom = allowCustom && current !== '' && !hasVal;
      sel = h('select', { class: 'input', disabled: isDisabled },
        noneLabel ? h('option', { value: '', selected: current === '' }, noneLabel) : null,
        options.map((o) => h('option', { value: o.value, selected: !useCustom && o.value === current }, o.label)),
        allowCustom ? h('option', { value: '__custom__', selected: useCustom }, 'Custom…') : null);
      customInput = allowCustom ? input({
        type: 'text',
        value: useCustom ? current : '',
        placeholder,
        autocapitalize: 'none',
        spellcheck: 'false',
        hidden: !useCustom,
        disabled: isDisabled,
      }) : null;
      sel.addEventListener('change', () => {
        if (sel.value === '__custom__') {
          if (customInput) customInput.hidden = false;
          current = customInput ? customInput.value.trim() : '';
        } else {
          if (customInput) customInput.hidden = true;
          current = sel.value;
        }
        if (onChange) onChange(current, sel.selectedOptions[0] ? sel.selectedOptions[0].textContent : current);
      });
      if (customInput) {
        customInput.addEventListener('input', () => {
          current = customInput.value.trim();
          if (onChange) onChange(current, current);
        });
      }
      if (!useCustom && !current && !noneLabel && options[0]) {
        current = options[0].value;
      }
      wrap.replaceChildren(sel, customInput);
      return;
    }

    sel = null;
    customInput = input({
      type: 'text',
      value: current,
      placeholder,
      autocapitalize: 'none',
      spellcheck: 'false',
      required: required ? '' : null,
      disabled: isDisabled,
    });
    customInput.addEventListener('input', () => {
      current = customInput.value.trim();
      if (onChange) onChange(current, current);
    });
    wrap.replaceChildren(customInput);
  }

  render();

  return {
    node: wrap,
    getValue: () => {
      if (sel && sel.value !== '__custom__') return sel.value.trim();
      return customInput ? customInput.value.trim() : '';
    },
    getLabel: () => {
      if (sel && sel.value !== '__custom__' && sel.selectedOptions[0]) {
        return sel.selectedOptions[0].textContent;
      }
      return customInput ? customInput.value.trim() : '';
    },
    setOptions(nextOptions, preferred) {
      const cur = (sel && sel.value !== '__custom__' ? sel.value : (customInput ? customInput.value.trim() : current));
      options = nextOptions || [];
      current = preferred !== undefined && preferred !== '' ? preferred : cur;
      render();
    },
    setValue(v) {
      current = v || '';
      render();
    },
    setRequired(req) {
      required = Boolean(req);
      if (!sel && customInput) customInput.required = required;
    },
    setDisabled(disabled) {
      isDisabled = Boolean(disabled);
      if (sel) sel.disabled = isDisabled;
      if (customInput) customInput.disabled = isDisabled;
    },
  };
}

function mountPointListEditor(initialList, onChange) {
  let rows = (initialList || []).map((mp) => ({
    volume: mp.volume || '',
    size: mp.size || '10G',
    path: mp.path || '/mnt/data',
    read_only: Boolean(mp.read_only),
  }));
  const listWrap = h('div', { class: 'bp-list' });
  const addBtn = button('+ Add mount point', 'btn btn-small', () => {
    rows.push({ volume: 'local-lvm', size: '10G', path: '/mnt/data' + (rows.length ? '-' + (rows.length + 1) : ''), read_only: false });
    render();
    if (onChange) onChange();
  });

  function render() {
    listWrap.replaceChildren(rows.map((mp, idx) => {
      const vol = input({ type: 'text', value: mp.volume, placeholder: 'local-lvm or /host/path', autocapitalize: 'none', spellcheck: 'false' });
      const sz = input({ type: 'text', value: mp.volume.startsWith('/') ? '' : mp.size, placeholder: '10G', autocapitalize: 'none', spellcheck: 'false', disabled: mp.volume.startsWith('/') });
      const path = input({ type: 'text', value: mp.path, placeholder: '/mnt/data', autocapitalize: 'none', spellcheck: 'false' });
      const ro = h('input', { type: 'checkbox', checked: mp.read_only });

      vol.addEventListener('input', () => {
        mp.volume = vol.value.trim();
        const isBind = mp.volume.startsWith('/');
        sz.disabled = isBind;
        if (isBind) sz.value = '';
        else if (!sz.value.trim()) { sz.value = mp.size || '10G'; mp.size = sz.value; }
      });
      sz.addEventListener('input', () => { mp.size = sz.value.trim(); });
      path.addEventListener('input', () => { mp.path = path.value.trim(); });
      ro.addEventListener('change', () => { mp.read_only = ro.checked; });

      return h('div', { class: 'bp-list-row' },
        h('div', { class: 'row three' },
          field('Storage or host path', vol),
          field('Size (storage)', sz),
          field('Container path', path)),
        h('div', { class: 'bp-list-foot' },
          check(ro, 'Read-only'),
          button('Remove', 'btn btn-small', () => {
            rows.splice(idx, 1);
            render();
            if (onChange) onChange();
          })));
    }));
  }
  render();

  return {
    node: h('div', { class: 'field' },
      h('span', {}, 'Extra mount points'),
      h('span', { class: 'hint' }, 'Managed Proxmox storage volumes (size like 10G) or host bind mounts (/srv/data).'),
      listWrap,
      h('div', { class: 'toolbar' }, addBtn)),
    read: () => rows
      .filter((r) => r.volume.trim() && r.path.trim())
      .map((r) => ({
        volume: r.volume.trim(),
        size: r.volume.trim().startsWith('/') ? '' : (r.size.trim() || '10G'),
        path: r.path.trim(),
        read_only: Boolean(r.read_only),
      })),
  };
}

function extraDiskListEditor(initialList, defaultStorage, onChange) {
  let rows = (initialList || []).map((d) => ({
    storage: d.storage || defaultStorage || 'local-lvm',
    interface: d.interface || 'scsi1',
    size_gb: d.size_gb || 20,
  }));
  const listWrap = h('div', { class: 'bp-list' });
  const addBtn = button('+ Add extra disk', 'btn btn-small', () => {
    const nextIdx = rows.length + 1;
    rows.push({ storage: defaultStorage || 'local-lvm', interface: 'scsi' + nextIdx, size_gb: 20 });
    render();
    if (onChange) onChange();
  });

  function render() {
    listWrap.replaceChildren(rows.map((d, idx) => {
      const storage = input({ type: 'text', value: d.storage, placeholder: 'local-lvm', autocapitalize: 'none', spellcheck: 'false' });
      const iface = input({ type: 'text', value: d.interface, placeholder: 'scsi1', autocapitalize: 'none', spellcheck: 'false' });
      const size = input({ type: 'number', value: String(d.size_gb), min: '1', max: '4096' });

      storage.addEventListener('input', () => { d.storage = storage.value.trim(); });
      iface.addEventListener('input', () => { d.interface = iface.value.trim(); });
      size.addEventListener('input', () => { d.size_gb = Number(size.value) || 0; });

      return h('div', { class: 'bp-list-row' },
        h('div', { class: 'row three' },
          field('Storage', storage),
          field('Interface', iface),
          field('Size (GB)', size)),
        h('div', { class: 'bp-list-foot' },
          h('span', { class: 'sub' }, 'Attached in addition to the boot disk.'),
          button('Remove', 'btn btn-small', () => {
            rows.splice(idx, 1);
            render();
            if (onChange) onChange();
          })));
    }));
  }
  render();

  return {
    node: h('div', { class: 'field' },
      h('span', {}, 'Extra VM disks'),
      listWrap,
      h('div', { class: 'toolbar' }, addBtn)),
    read: () => rows
      .filter((r) => r.storage.trim() && r.interface.trim())
      .map((r) => ({ storage: r.storage.trim(), interface: r.interface.trim(), size_gb: Number(r.size_gb) || 0 })),
  };
}

function extraNICListEditor(initialList, defaultBridge, onChange) {
  let rows = (initialList || []).map((n) => ({
    bridge: n.bridge || defaultBridge || 'vmbr0',
    vlan_id: n.vlan_id || 0,
    ip_mode: n.ip_mode || 'dhcp',
    ip_cidr: n.ip_cidr || '',
    gateway: n.gateway || '',
  }));
  const listWrap = h('div', { class: 'bp-list' });
  const addBtn = button('+ Add network interface', 'btn btn-small', () => {
    rows.push({ bridge: defaultBridge || 'vmbr0', vlan_id: 0, ip_mode: 'dhcp', ip_cidr: '', gateway: '' });
    render();
    if (onChange) onChange();
  });

  function render() {
    listWrap.replaceChildren(rows.map((n, idx) => {
      const bridge = input({ type: 'text', value: n.bridge, placeholder: 'vmbr1', autocapitalize: 'none', spellcheck: 'false' });
      const vlan = input({ type: 'number', value: n.vlan_id ? String(n.vlan_id) : '', min: '1', max: '4094', placeholder: 'Untagged' });
      const ipMode = h('select', { class: 'input' },
        h('option', { value: 'dhcp', selected: n.ip_mode !== 'static' }, 'DHCP'),
        h('option', { value: 'static', selected: n.ip_mode === 'static' }, 'Static IPv4'));
      const ipCIDR = input({ type: 'text', value: n.ip_cidr, placeholder: '10.10.20.15/24', autocapitalize: 'none', spellcheck: 'false' });
      const gw = input({ type: 'text', value: n.gateway, placeholder: '10.10.20.1', autocapitalize: 'none', spellcheck: 'false' });
      const staticRow = h('div', { class: 'row', hidden: n.ip_mode !== 'static' },
        field('IP / prefix', ipCIDR),
        field('Gateway (optional)', gw));

      bridge.addEventListener('input', () => { n.bridge = bridge.value.trim(); });
      vlan.addEventListener('input', () => { n.vlan_id = Number(vlan.value) || 0; });
      ipMode.addEventListener('change', () => {
        n.ip_mode = ipMode.value;
        staticRow.hidden = n.ip_mode !== 'static';
      });
      ipCIDR.addEventListener('input', () => { n.ip_cidr = ipCIDR.value.trim(); });
      gw.addEventListener('input', () => { n.gateway = gw.value.trim(); });

      return h('div', { class: 'bp-list-row' },
        h('div', { class: 'row three' },
          field('Bridge', bridge),
          field('VLAN (optional)', vlan),
          field('IP mode', ipMode)),
        staticRow,
        h('div', { class: 'bp-list-foot' },
          h('span', { class: 'sub' }, 'Interface #' + (idx + 1)),
          button('Remove', 'btn btn-small', () => {
            rows.splice(idx, 1);
            render();
            if (onChange) onChange();
          })));
    }));
  }
  render();

  return {
    node: h('div', { class: 'field' },
      h('span', {}, 'Extra network interfaces'),
      listWrap,
      h('div', { class: 'toolbar' }, addBtn)),
    read: () => rows
      .filter((r) => r.bridge.trim())
      .map((r) => ({
        bridge: r.bridge.trim(),
        vlan_id: Number(r.vlan_id) || 0,
        ip_mode: r.ip_mode || 'dhcp',
        ip_cidr: r.ip_mode === 'static' ? r.ip_cidr.trim() : '',
        gateway: r.ip_mode === 'static' ? r.gateway.trim() : '',
      })),
  };
}

// Shared Proxmox blueprint form controls used by Create, Edit, and Adopt dialogs.
function blueprintMachineControls(initialDisc, opts) {
  const isAdopt = Boolean(opts && opts.adopt);
  const existing = (opts && opts.machine) || null;
  const ex = (existing && existing.extra) || {};
  const isApplied = Boolean(existing && existing.applied_at > 0);
  let disc = initialDisc || {};
  let defaults = (opts && opts.defaults) || {};
  let currentKind = (existing && existing.kind) || (opts && opts.kind) || 'lxc';
  const onChange = (opts && opts.onChange) || (() => {});

  const nodeCtrl = flexSelectControl({
    value: (existing && existing.node) || 'pve',
    placeholder: 'pve',
    required: true,
    disabled: isApplied,
    onChange: () => fillNodeLists(),
  });
  const poolCtrl = flexSelectControl({
    value: ex.pool_id !== undefined ? ex.pool_id : (defaults.default_pool_id || ''),
    placeholder: 'homelab',
    noneLabel: 'None',
  });
  const lxcStorageCtrl = flexSelectControl({
    value: (existing && currentKind === 'lxc' ? existing.storage : '') || defaults.default_storage || 'local-lvm',
    placeholder: 'local-lvm',
    required: true,
  });
  const vmStorageCtrl = flexSelectControl({
    value: (existing && currentKind === 'vm' ? existing.storage : '') || defaults.default_vm_storage || 'local-lvm',
    placeholder: 'local-lvm',
    required: true,
  });
  const bridgeCtrl = flexSelectControl({
    value: (existing && existing.bridge) || defaults.default_bridge || 'vmbr0',
    placeholder: 'vmbr0',
    required: true,
  });
  const lxcTemplateCtrl = flexSelectControl({
    value: (existing && currentKind === 'lxc' ? existing.template : '') || (isAdopt ? 'local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst' : ''),
    placeholder: 'local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst',
    required: currentKind === 'lxc',
  });
  const vmTemplateCtrl = flexSelectControl({
    value: ex.template_vm_id ? String(ex.template_vm_id) : '',
    placeholder: '9000',
    onChange: (_val, lbl) => maybeAutoSSHUser(lbl),
  });
  const cloudImageCtrl = flexSelectControl({
    value: ex.cloud_image || '',
    placeholder: 'local:import/ubuntu-24.04-server-cloudimg-amd64.qcow2',
    onChange: (val) => maybeAutoSSHUser(val),
  });
  const snippetCtrl = flexSelectControl({
    value: ex.user_data_file_id || '',
    placeholder: 'local:snippets/cloud-init.yaml',
    noneLabel: 'None',
  });

  const vmSource = h('select', { class: 'input' },
    h('option', { value: 'clone', selected: (ex.vm_source || 'clone') === 'clone' }, 'Clone VM Template'),
    h('option', { value: 'cloud_image', selected: ex.vm_source === 'cloud_image' }, 'Cloud Image (.qcow2 / .img)'));

  const sshUser = input({
    type: 'text',
    value: ex.ssh_user || defaults.default_ssh_user || 'ubuntu',
    autocomplete: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    placeholder: 'ubuntu',
  });
  let sshUserEdited = Boolean(ex.ssh_user);
  sshUser.addEventListener('input', () => { sshUserEdited = true; });

  const diskInterface = h('select', { class: 'input' },
    h('option', { value: 'scsi0', selected: (ex.disk_interface || 'scsi0') === 'scsi0' }, 'scsi0 (VirtIO SCSI)'),
    h('option', { value: 'virtio0', selected: ex.disk_interface === 'virtio0' }, 'virtio0 (VirtIO Block)'),
    h('option', { value: 'sata0', selected: ex.disk_interface === 'sata0' }, 'sata0 (SATA)'));

  // Shared metadata / networking controls
  const onBoot = h('input', { type: 'checkbox', checked: ex.on_boot !== false });
  const tagsInput = input({
    type: 'text',
    value: Array.isArray(ex.tags) && ex.tags.length ? ex.tags.join(', ') : (existing ? '' : (defaults.default_tags || '')),
    autocomplete: 'off',
    spellcheck: 'false',
    placeholder: 'prod, web',
  });
  let tagsEdited = Boolean(ex.tags && ex.tags.length);
  tagsInput.addEventListener('input', () => { tagsEdited = true; });

  const vlanID = input({
    type: 'number',
    value: ex.vlan_id ? String(ex.vlan_id) : '',
    min: '1',
    max: '4094',
    placeholder: 'Untagged',
  });
  const dnsServers = input({
    type: 'text',
    value: Array.isArray(ex.dns_servers) && ex.dns_servers.length ? ex.dns_servers.join(', ') : (existing ? '' : (defaults.default_dns || '')),
    autocomplete: 'off',
    spellcheck: 'false',
    placeholder: '1.1.1.1, 8.8.8.8',
  });
  let dnsEdited = Boolean(ex.dns_servers && ex.dns_servers.length);
  dnsServers.addEventListener('input', () => { dnsEdited = true; });

  // LXC advanced controls
  const swapMB = input({
    type: 'number',
    value: ex.swap_mb !== undefined && ex.swap_mb !== null ? String(ex.swap_mb) : '512',
    min: '0',
    max: '262144',
    step: '64',
  });
  const featNesting = h('input', { type: 'checkbox', checked: !ex.features || ex.features.nesting !== false });
  const featKeyctl = h('input', { type: 'checkbox', checked: Boolean(ex.features && ex.features.keyctl) });
  const featFuse = h('input', { type: 'checkbox', checked: Boolean(ex.features && ex.features.fuse) });
  const initialPassword = input({
    type: 'password',
    autocomplete: 'new-password',
    placeholder: ex.has_initial_password ? 'Saved for first apply — enter to replace' : 'Optional initial root password',
  });
  const mountEditor = mountPointListEditor(ex.mount_points || [], onChange);

  // VM advanced controls
  const agentEnabled = h('input', { type: 'checkbox', checked: ex.agent_enabled !== false });
  const agentTrim = h('input', { type: 'checkbox', checked: Boolean(ex.agent_trim) });
  const serialConsole = h('input', { type: 'checkbox', checked: Boolean(ex.serial_console) });
  const extraDiskEditor = extraDiskListEditor(ex.extra_disks || [], (existing && existing.storage) || defaults.default_vm_storage || 'local-lvm', onChange);
  const cloudInitPackages = input({
    type: 'text',
    value: Array.isArray(ex.cloud_init_packages) ? ex.cloud_init_packages.join(', ') : '',
    autocomplete: 'off',
    spellcheck: 'false',
    placeholder: 'qemu-guest-agent, curl, htop',
  });
  const userData = h('textarea', {
    class: 'input',
    rows: '4',
    spellcheck: 'false',
    placeholder: '#cloud-config\nruncmd:\n  - systemctl enable --now qemu-guest-agent',
  }, ex.user_data || '');

  const extraNICEditor = extraNICListEditor(ex.extra_nics || [], (existing && existing.bridge) || defaults.default_bridge || 'vmbr0', onChange);

  const lxcStorageField = field('Storage (rootdir)', lxcStorageCtrl.node);
  const vmStorageField = field('VM Storage (images)', vmStorageCtrl.node);
  const lxcTemplateField = field(isAdopt ? 'Template (for OS type)' : 'LXC Template', lxcTemplateCtrl.node, 'Debian or Ubuntu LXC template on the chosen node.');
  const vmTemplateField = field('Source VM Template', vmTemplateCtrl.node, 'Proxmox QEMU template (template = 1) with cloud-init enabled.');
  const cloudImageField = field('Cloud Image (.qcow2 / .img)', cloudImageCtrl.node, 'Cloud-init image stored in Proxmox import or iso storage.');
  const passwordField = isAdopt || isApplied
    ? null
    : field('Initial root password (optional)', initialPassword, 'Stored in a 0600 file only until first Apply; never saved in SQLite or exports. SSH key login is always configured.');

  const vmEssentialSection = h('div', { class: 'bp-vm-section' },
    h('div', { class: 'row' },
      field('VM image source', vmSource),
      field('Cloud-init SSH user', sshUser, 'Created via cloud-init and enrolled into Hosts.')),
    vmTemplateField,
    cloudImageField);

  const lxcAdvancedSection = h('div', { class: 'bp-vm-section' },
    field('Swap (MB)', swapMB, 'Default 512 MB (0 disables swap).'),
    h('div', { class: 'field' },
      h('span', {}, 'LXC features'),
      h('div', { class: 'bp-checks-inline' },
        check(featNesting, 'Nesting (Docker / systemd)'),
        check(featKeyctl, 'keyctl'),
        check(featFuse, 'FUSE'))),
    passwordField,
    isAdopt ? null : mountEditor.node);

  const vmAdvancedSection = h('div', { class: 'bp-vm-section' },
    h('div', { class: 'row' },
      field('Boot disk interface', diskInterface),
      field('QEMU Guest Agent & Console',
        h('div', { class: 'bp-checks-inline' },
          check(agentEnabled, 'QEMU Agent'),
          check(agentTrim, 'Trim / discard'),
          check(serialConsole, 'Serial socket')))),
    isAdopt ? null : extraDiskEditor.node,
    isAdopt ? null : h('div', { class: 'bp-vm-section' },
      field('User-data snippet ID (optional)', snippetCtrl.node, 'Proxmox snippet volid from content=snippets storage (applied via API token).'),
      field('Cloud-init packages (optional)', cloudInitPackages, 'Comma-separated packages for generated #cloud-config.'),
      field('Cloud-init user-data YAML (optional)', userData, 'Previewed live and exported under snippets/<name>-user-data.yaml in .zip bundles.')));

  const commonAdvancedSection = h('div', {},
    check(onBoot, 'Start automatically when Proxmox node boots'),
    h('div', { class: 'row three' },
      field('VLAN tag (optional)', vlanID, '1–4094 or empty.'),
      field('DNS servers (optional)', dnsServers, 'Comma-separated IPs.'),
      field('Tags (optional)', tagsInput, 'Comma-separated.')),
    isAdopt ? null : extraNICEditor.node);

  function maybeAutoSSHUser(label) {
    if (!sshUserEdited && !defaults.default_ssh_user && label) {
      sshUser.value = inferDefaultSSHUser(label);
    }
  }

  function syncVisibility() {
    const isVM = currentKind === 'vm';
    lxcStorageField.hidden = isVM;
    vmStorageField.hidden = !isVM;
    lxcTemplateField.hidden = isVM;
    lxcStorageCtrl.setRequired(!isVM);
    vmStorageCtrl.setRequired(isVM);
    lxcTemplateCtrl.setRequired(!isVM);
    vmEssentialSection.hidden = !isVM;
    lxcAdvancedSection.hidden = isVM;
    vmAdvancedSection.hidden = !isVM;
    if (isVM) {
      const isClone = vmSource.value === 'clone';
      vmTemplateField.hidden = !isClone;
      cloudImageField.hidden = isClone;
    }
  }

  function fillNodeLists() {
    const n = nodeCtrl.getValue();
    lxcStorageCtrl.setOptions(
      (disc.storages || []).filter((s) => !n || s.node === n).map((s) => ({ value: s.name, label: formatStorageOptionLabel(s) })),
      existing && currentKind === 'lxc' ? existing.storage : (defaults.default_storage || '')
    );
    vmStorageCtrl.setOptions(
      (disc.vm_storages || []).filter((s) => !n || s.node === n).map((s) => ({ value: s.name, label: formatStorageOptionLabel(s) })),
      existing && currentKind === 'vm' ? existing.storage : (defaults.default_vm_storage || '')
    );
    bridgeCtrl.setOptions(
      (disc.bridges || []).filter((b) => !n || b.node === n).map((b) => ({ value: b.name, label: formatBridgeOptionLabel(b) })),
      existing ? existing.bridge : (defaults.default_bridge || '')
    );
    lxcTemplateCtrl.setOptions(
      (disc.templates || []).filter((t) => !n || t.node === n).map((t) => ({ value: t.volid, label: t.volid })),
      existing && currentKind === 'lxc' ? existing.template : (isAdopt ? 'local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst' : '')
    );
    vmTemplateCtrl.setOptions(
      (disc.vm_templates || []).filter((t) => !n || t.node === n).map((t) => ({
        value: String(t.vmid),
        label: t.vmid + (t.name ? ' — ' + t.name : ''),
      })),
      ex.template_vm_id ? String(ex.template_vm_id) : ''
    );
    cloudImageCtrl.setOptions(
      (disc.cloud_images || []).filter((c) => !n || c.node === n).map((c) => ({ value: c.volid, label: c.volid })),
      ex.cloud_image || ''
    );
    snippetCtrl.setOptions(
      (disc.snippets || []).filter((s) => !n || s.node === n).map((s) => ({ value: s.volid, label: s.volid })),
      ex.user_data_file_id || ''
    );
    if (currentKind === 'vm') {
      if (vmSource.value === 'clone') maybeAutoSSHUser(vmTemplateCtrl.getLabel());
      else maybeAutoSSHUser(cloudImageCtrl.getValue());
    }
    syncVisibility();
  }

  function rebuildAll() {
    nodeCtrl.setOptions(
      (disc.nodes || []).map((n) => ({ value: n.name, label: n.name + (n.status ? ' (' + n.status + ')' : '') })),
      existing ? existing.node : ''
    );
    poolCtrl.setOptions(
      (disc.pools || []).map((p) => ({ value: p.poolid, label: p.poolid + (p.comment ? ' — ' + p.comment : '') })),
      ex.pool_id !== undefined ? ex.pool_id : (defaults.default_pool_id || '')
    );
    fillNodeLists();
  }

  vmSource.addEventListener('change', () => {
    syncVisibility();
    if (vmSource.value === 'cloud_image') maybeAutoSSHUser(cloudImageCtrl.getValue());
    else maybeAutoSSHUser(vmTemplateCtrl.getLabel());
  });

  rebuildAll();

  return {
    nodeWrap: field('Node', nodeCtrl.node),
    poolWrap: field('Resource pool (optional)', poolCtrl.node),
    storageSlot: h('div', {}, lxcStorageField, vmStorageField),
    bridgeWrap: field('Network bridge', bridgeCtrl.node),
    lxcTemplateWrap: lxcTemplateField,
    vmEssentialSection,
    advancedNodes: [commonAdvancedSection, lxcAdvancedSection, vmAdvancedSection],
    setDiscovery(nextDisc, nextDefaults) {
      disc = nextDisc || {};
      defaults = nextDefaults || {};
      if (!sshUserEdited) sshUser.value = defaults.default_ssh_user || 'ubuntu';
      if (!dnsEdited && !existing) dnsServers.value = defaults.default_dns || '';
      if (!tagsEdited && !existing) tagsInput.value = defaults.default_tags || '';
      rebuildAll();
    },
    setKind(kind, presetSSHUser) {
      currentKind = kind === 'vm' ? 'vm' : 'lxc';
      if (!sshUserEdited) {
        if (defaults.default_ssh_user) sshUser.value = defaults.default_ssh_user;
        else if (presetSSHUser) sshUser.value = presetSSHUser;
      }
      syncVisibility();
    },
    applyBlueprintSchema(schema, lockedFields, applyDefaults) {
      const d = (schema && schema.defaults) || {};
      const locked = new Set(lockedFields || []);
      if (applyDefaults) {
        if (d.pool_id !== undefined) poolCtrl.setValue(d.pool_id);
        if (d.storage) {
          if (currentKind === 'vm') vmStorageCtrl.setValue(d.storage);
          else lxcStorageCtrl.setValue(d.storage);
        }
        if (d.bridge) bridgeCtrl.setValue(d.bridge);
        if (d.template) lxcTemplateCtrl.setValue(d.template);
        if (d.vm_source) vmSource.value = d.vm_source;
        if (d.template_vm_id) vmTemplateCtrl.setValue(String(d.template_vm_id));
        if (d.cloud_image) cloudImageCtrl.setValue(d.cloud_image);
        if (d.ssh_user) { sshUser.value = d.ssh_user; sshUserEdited = true; }
        if (d.swap_mb !== undefined && d.swap_mb !== null) swapMB.value = String(d.swap_mb);
        if (d.nesting !== undefined && d.nesting !== null) featNesting.checked = Boolean(d.nesting);
        if (d.on_boot !== undefined && d.on_boot !== null) onBoot.checked = Boolean(d.on_boot);
        if (d.vlan_id) vlanID.value = String(d.vlan_id);
        if (Array.isArray(d.dns_servers) && d.dns_servers.length) { dnsServers.value = d.dns_servers.join(', '); dnsEdited = true; }
        if (Array.isArray(d.tags) && d.tags.length) { tagsInput.value = d.tags.join(', '); tagsEdited = true; }
        if (d.agent_enabled !== undefined && d.agent_enabled !== null) agentEnabled.checked = Boolean(d.agent_enabled);
        if (d.agent_trim !== undefined) agentTrim.checked = Boolean(d.agent_trim);
        if (d.serial_console !== undefined) serialConsole.checked = Boolean(d.serial_console);
      }

      poolCtrl.setDisabled(locked.has('pool_id'));
      lxcStorageCtrl.setDisabled(locked.has('storage'));
      vmStorageCtrl.setDisabled(locked.has('storage'));
      bridgeCtrl.setDisabled(locked.has('bridge'));
      lxcTemplateCtrl.setDisabled(locked.has('template'));
      vmSource.disabled = locked.has('vm_source');
      vmTemplateCtrl.setDisabled(locked.has('template_vm_id'));
      cloudImageCtrl.setDisabled(locked.has('cloud_image'));
      sshUser.disabled = locked.has('ssh_user');
      swapMB.disabled = locked.has('swap_mb');
      featNesting.disabled = locked.has('nesting');
      onBoot.disabled = locked.has('on_boot');
      vlanID.disabled = locked.has('vlan_id');
      dnsServers.disabled = locked.has('dns_servers');
      tagsInput.disabled = locked.has('tags');
      agentEnabled.disabled = locked.has('agent_enabled');
      agentTrim.disabled = locked.has('agent_trim');
      serialConsole.disabled = locked.has('serial_console');
      syncVisibility();
    },
    read(blueprintId) {
      const isVM = currentKind === 'vm';
      const payload = {
        kind: currentKind,
        node: nodeCtrl.getValue(),
        pool_id: poolCtrl.getValue(),
        storage: isVM ? vmStorageCtrl.getValue() : lxcStorageCtrl.getValue(),
        bridge: bridgeCtrl.getValue(),
        vlan_id: vlanID.value.trim() ? Number(vlanID.value) : 0,
        dns_servers: parseCSVList(dnsServers.value),
        tags: parseCSVList(tagsInput.value),
        on_boot: onBoot.checked,
        blueprint: blueprintId || (ex.blueprint || ''),
        extra_nics: isAdopt ? [] : extraNICEditor.read(),
      };
      if (!isVM) {
        return {
          ...payload,
          template: lxcTemplateCtrl.getValue(),
          swap_mb: swapMB.value.trim() === '' ? 512 : Number(swapMB.value),
          features: {
            nesting: featNesting.checked,
            keyctl: featKeyctl.checked,
            fuse: featFuse.checked,
          },
          mount_points: isAdopt ? [] : mountEditor.read(),
          ...(!isAdopt && !isApplied && initialPassword.value ? { initial_password: initialPassword.value } : {}),
        };
      }
      return {
        ...payload,
        vm_source: vmSource.value,
        template_vm_id: vmSource.value === 'clone' ? (Number(vmTemplateCtrl.getValue()) || 0) : 0,
        cloud_image: vmSource.value === 'cloud_image' ? cloudImageCtrl.getValue() : '',
        ssh_user: sshUser.value.trim(),
        disk_interface: diskInterface.value,
        agent_enabled: agentEnabled.checked,
        agent_trim: agentTrim.checked,
        serial_console: serialConsole.checked,
        user_data_file_id: isAdopt ? '' : snippetCtrl.getValue(),
        cloud_init_packages: isAdopt ? [] : parseCSVList(cloudInitPackages.value),
        user_data: isAdopt ? '' : userData.value,
        extra_disks: isAdopt ? [] : extraDiskEditor.read(),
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

function createMachineDialog(initialBlueprintID) {
  return machineFormDialog(null, { initialBlueprintID });
}

function editMachineDialog(machine) {
  return machineFormDialog(machine, {});
}

function requestMachineDialog(initialBlueprintID) {
  return machineFormDialog(null, { requestMode: true, initialBlueprintID });
}

async function machineFormDialog(existing, opts) {
  const isEdit = Boolean(existing);
  const requestMode = Boolean(opts && opts.requestMode);
  const initialBlueprintID = opts && opts.initialBlueprintID;
  const isApplied = Boolean(existing && existing.applied_at > 0);
  const ex = (existing && existing.extra) || {};
  const [px, groupsRes, customRes] = await Promise.all([
    api('GET', '/api/proxmox/targets'),
    api('GET', '/api/groups'),
    api('GET', '/api/blueprints'),
  ]);
  if (!px.ok) {
    infoDialog(isEdit ? 'Edit ' + existing.name : (requestMode ? 'Request machine' : 'Create machine'), notice(px.data.error));
    return;
  }
  const targets = px.data.targets || [];
  const customBPs = customRes && customRes.ok ? (customRes.data.blueprints || []) : [];
  const allBlueprints = [
    ...MACHINE_BLUEPRINTS.map((b) => ({ ...b, isCustom: false })),
    ...customBPs.map((cb) => ({
      id: 'custom:' + cb.name,
      customID: cb.id,
      kind: cb.kind,
      title: cb.title,
      subtitle: cb.description || ('Custom ' + cb.kind.toUpperCase() + ' blueprint' + (cb.schema && cb.schema.locked_fields && cb.schema.locked_fields.length ? ' (' + cb.schema.locked_fields.length + ' locked)' : '')),
      target_id: cb.target_id || 0,
      cores: (cb.schema && cb.schema.defaults && cb.schema.defaults.cores) || (cb.kind === 'vm' ? 2 : 1),
      memory_mb: (cb.schema && cb.schema.defaults && cb.schema.defaults.memory_mb) || (cb.kind === 'vm' ? 2048 : 512),
      disk_gb: (cb.schema && cb.schema.defaults && cb.schema.defaults.disk_gb) || (cb.kind === 'vm' ? 16 : 8),
      ssh_user: (cb.schema && cb.schema.defaults && cb.schema.defaults.ssh_user) || 'ubuntu',
      auto_configure: Boolean(cb.schema && cb.schema.defaults && cb.schema.defaults.auto_configure),
      schema: cb.schema || { defaults: {}, locked_fields: [] },
      isCustom: true,
    })),
  ];

  let selectedTarget = existing && existing.target_id
    ? (targets.find((t) => t.id === existing.target_id) || targets.find((t) => t.is_default) || targets[0] || null)
    : (targets.find((t) => t.is_default) || targets[0] || null);
  const disc = (selectedTarget && selectedTarget.discovery) || {};
  const defaults = (selectedTarget && selectedTarget.defaults) || {};
  const groups = groupsRes.ok ? groupsRes.data.groups : [];

  let activeBP = existing
    ? (allBlueprints.find((b) => b.id === ex.blueprint) || allBlueprints.find((b) => b.kind === existing.kind) || allBlueprints[0])
    : ((initialBlueprintID && allBlueprints.find((b) => b.id === initialBlueprintID)) || allBlueprints[0]);

  let lastPrefix = defaults.naming_prefix || '';
  const name = input({
    type: 'text',
    value: existing ? existing.name : lastPrefix,
    autocomplete: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
    disabled: isApplied,
    placeholder: (lastPrefix || '') + 'web-1',
  });
  let nameEdited = Boolean(existing);
  name.addEventListener('input', () => {
    nameEdited = name.value !== '' && name.value !== lastPrefix;
  });

  const sizeWrap = h('div');
  let size = sizeControls(existing
    ? { cores: existing.cores, memory_mb: existing.memory_mb, disk_gb: existing.disk_gb }
    : { cores: activeBP.cores, memory_mb: activeBP.memory_mb, disk_gb: activeBP.disk_gb });
  sizeWrap.replaceChildren(...size.nodes);

  let previewTimer = null;
  function schedulePreview() {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(runPreview, 180);
  }

  const bp = blueprintMachineControls(disc, {
    kind: activeBP.kind,
    adopt: false,
    defaults,
    machine: existing,
    onChange: schedulePreview,
  });

  const discNoticeWrap = h('div');
  const hintsWrap = h('div');
  function syncTargetMeta() {
    const d = (selectedTarget && selectedTarget.discovery) || {};
    const def = (selectedTarget && selectedTarget.defaults) || {};
    discNoticeWrap.replaceChildren(
      !d.checked_at ? notice('Run "Test / Refresh discovery" under Machines → Targets / Providers for "' + (selectedTarget ? selectedTarget.name : 'target') + '" to fill node, pool, storage, bridge, template and image lists.') : ''
    );
    hintsWrap.replaceChildren(buildTargetHintsNode(selectedTarget) || '');
    if (!existing) {
      const nextPrefix = def.naming_prefix || '';
      if (!nameEdited || name.value === lastPrefix) name.value = nextPrefix;
      lastPrefix = nextPrefix;
      name.placeholder = (nextPrefix || '') + 'web-1';
    }
  }
  syncTargetMeta();

  let targetSel = null;
  let targetField = null;
  if (targets.length > 0) {
    targetSel = h('select', { class: 'input', disabled: isApplied },
      targets.map((t) => h('option', { value: String(t.id), selected: selectedTarget && t.id === selectedTarget.id },
        t.name + (t.is_default ? ' (default)' : '') + ' — ' + t.endpoint)));
    targetSel.addEventListener('change', () => {
      const tid = Number(targetSel.value);
      selectedTarget = targets.find((t) => t.id === tid) || selectedTarget;
      bp.setDiscovery(selectedTarget && selectedTarget.discovery, selectedTarget && selectedTarget.defaults);
      syncTargetMeta();
      schedulePreview();
    });
    targetField = field('Proxmox target', targetSel);
  }

  const initialIPMode = (existing && existing.ip_mode) || 'static';
  const ipMode = h('select', { class: 'input' },
    h('option', { value: 'static', selected: initialIPMode === 'static' }, 'Static IPv4'),
    h('option', { value: 'dhcp', selected: initialIPMode === 'dhcp' }, 'DHCP'));
  const ipCIDR = input({ type: 'text', value: (existing && existing.ip_cidr) || '', autocomplete: 'off', spellcheck: 'false', placeholder: '192.168.1.50/24', required: initialIPMode === 'static' ? '' : null });
  const gateway = input({ type: 'text', value: (existing && existing.gateway) || '', autocomplete: 'off', spellcheck: 'false', placeholder: '192.168.1.1' });
  const staticFields = h('div', { class: 'row', hidden: initialIPMode !== 'static' },
    field('IP address / prefix', ipCIDR),
    field('Gateway (optional)', gateway));
  ipMode.addEventListener('change', () => {
    staticFields.hidden = ipMode.value !== 'static';
    ipCIDR.required = ipMode.value === 'static';
  });

  const existingGroups = new Set((existing && existing.group_ids) || []);
  const groupBoxes = groups.map((g) => ({
    id: g.id,
    box: h('input', { type: 'checkbox', checked: existingGroups.has(g.id) }),
    g,
  }));
  const autoCfg = h('input', { type: 'checkbox', checked: existing ? Boolean(existing.auto_configure) : true });
  const requestNote = requestMode ? input({ type: 'text', placeholder: 'Reason or notes for the admin reviewer', autocomplete: 'off' }) : null;
  const lockNoticeWrap = h('div');

  const bpButtons = new Map();
  function selectBlueprint(def) {
    activeBP = def;
    for (const [id, btn] of bpButtons.entries()) {
      btn.classList.toggle('active', id === def.id);
    }
    if (def.isCustom && def.target_id && targetSel) {
      const pinned = targets.find((t) => t.id === def.target_id);
      if (pinned) {
        selectedTarget = pinned;
        targetSel.value = String(pinned.id);
        bp.setDiscovery(pinned.discovery, pinned.defaults);
        syncTargetMeta();
      }
      targetSel.disabled = true;
    } else if (targetSel) {
      targetSel.disabled = isApplied;
    }

    bp.setKind(def.kind, def.ssh_user);
    const locked = new Set((def.isCustom && def.schema && def.schema.locked_fields) || []);
    if (!existing) {
      size = sizeControls({ cores: def.cores, memory_mb: def.memory_mb, disk_gb: def.disk_gb });
      sizeWrap.replaceChildren(...size.nodes);
      const sizeInputs = sizeWrap.querySelectorAll('select, input');
      if (sizeInputs.length >= 4) {
        sizeInputs[0].disabled = locked.has('cores') || locked.has('memory_mb') || locked.has('disk_gb');
        sizeInputs[1].disabled = locked.has('cores');
        sizeInputs[2].disabled = locked.has('memory_mb');
        sizeInputs[3].disabled = locked.has('disk_gb');
      }
      autoCfg.checked = Boolean(def.auto_configure);
      if (def.isCustom && def.schema && def.schema.defaults) {
        const d = def.schema.defaults;
        if (d.ip_mode) {
          ipMode.value = d.ip_mode;
          staticFields.hidden = ipMode.value !== 'static';
          ipCIDR.required = ipMode.value === 'static';
        }
        if (Array.isArray(d.group_ids)) {
          const wanted = new Set(d.group_ids);
          for (const b of groupBoxes) b.box.checked = wanted.has(b.id);
        }
      } else if (def.matchGroups && def.matchGroups.length > 0) {
        const targetsSet = new Set(def.matchGroups);
        for (const b of groupBoxes) {
          if (targetsSet.has(b.g.name.toLowerCase())) b.box.checked = true;
        }
      }
    }
    ipMode.disabled = locked.has('ip_mode');
    autoCfg.disabled = locked.has('auto_configure');
    for (const b of groupBoxes) b.box.disabled = locked.has('group_ids');
    bp.applyBlueprintSchema(def.isCustom ? def.schema : null, Array.from(locked), !existing);
    lockNoticeWrap.replaceChildren(
      locked.size > 0
        ? h('p', { class: 'hint' }, 'Locked by blueprint "' + def.title + '": ' + Array.from(locked).join(', ') + '.')
        : ''
    );
    schedulePreview();
  }

  let bpSectionBody = null;
  if (isApplied) {
    bpSectionBody = h('div', { class: 'sub me-gap' },
      'Managing existing ', h('strong', {}, existing.kind === 'vm' ? 'QEMU VM' : 'LXC Container'),
      ' ', h('span', { class: 'mono' }, existing.name),
      existing.vm_id ? ' (ID ' + existing.vm_id + ' on ' + existing.node + ')' : '');
  } else {
    bpSectionBody = h('div', { class: 'bp-grid' },
      allBlueprints.map((def) => {
        const btn = h('button', {
          type: 'button',
          class: 'bp-card' + (def.id === activeBP.id ? ' active' : ''),
        },
        h('div', { class: 'bp-card-head' },
          h('span', { class: 'bp-card-title' }, def.title),
          h('span', { class: 'tag' }, (def.isCustom ? 'Custom ' : '') + (def.kind === 'vm' ? 'VM' : 'LXC'))),
        h('div', { class: 'sub bp-card-desc' }, def.subtitle));
        btn.addEventListener('click', () => selectBlueprint(def));
        bpButtons.set(def.id, btn);
        return btn;
      }));
  }

  // Has any non-default advanced setting (so Edit opens Advanced automatically when relevant)?
  const hasAdvancedValues = Boolean(
    ex.pool_id || (ex.tags && ex.tags.length) || ex.on_boot === false || ex.vlan_id ||
    (ex.dns_servers && ex.dns_servers.length) || (ex.swap_mb !== undefined && ex.swap_mb !== 512) ||
    (ex.mount_points && ex.mount_points.length) || (ex.extra_disks && ex.extra_disks.length) ||
    (ex.extra_nics && ex.extra_nics.length) || ex.agent_trim || ex.serial_console ||
    ex.user_data_file_id || (ex.cloud_init_packages && ex.cloud_init_packages.length) || ex.user_data ||
    (ex.features && (ex.features.keyctl || ex.features.fuse || ex.features.nesting === false))
  );

  // Live Terraform Preview & Guardrails pane
  let activePreviewTab = 'hcl';
  let previewData = { hcl: '', tfvars: '', cloud_config: '' };
  const previewGuardWrap = h('div');
  const previewValWrap = h('div');
  const previewCode = h('pre', { class: 'file bp-preview-code' }, 'Loading Terraform preview…');
  const tabHCL = button('HCL', 'btn btn-small active', () => setPreviewTab('hcl'));
  const tabVars = button('tfvars', 'btn btn-small', () => setPreviewTab('tfvars'));
  const tabCloud = button('#cloud-config', 'btn btn-small', () => setPreviewTab('cloud_config'));
  tabCloud.hidden = true;
  const copyHCLBtn = copyButton('Copy', () => previewData[activePreviewTab] || previewData.hcl || '');

  function setPreviewTab(tab) {
    activePreviewTab = tab;
    tabHCL.classList.toggle('active', tab === 'hcl');
    tabVars.classList.toggle('active', tab === 'tfvars');
    tabCloud.classList.toggle('active', tab === 'cloud_config');
    previewCode.textContent = previewData[tab] || '# Fill required fields to preview generated configuration.';
  }

  function buildPayload() {
    const targetID = selectedTarget ? selectedTarget.id : 0;
    return {
      ...(targetID ? { target_id: targetID } : {}),
      ...(activeBP && activeBP.isCustom && activeBP.customID ? { custom_blueprint_id: activeBP.customID } : {}),
      name: name.value.trim(),
      ...size.read(),
      ...bp.read(activeBP.id),
      ip_mode: ipMode.value,
      ip_cidr: ipMode.value === 'static' ? ipCIDR.value.trim() : '',
      gateway: ipMode.value === 'static' ? gateway.value.trim() : '',
      auto_configure: autoCfg.checked,
      group_ids: groupBoxes.filter((b) => b.box.checked).map((b) => b.id),
      ...(requestMode && requestNote ? { note: requestNote.value.trim() } : {}),
    };
  }

  let previewSeq = 0;
  async function runPreview() {
    const seq = ++previewSeq;
    const r = await api('POST', '/api/machines/preview', buildPayload());
    if (seq !== previewSeq) return;
    if (!r.ok) {
      previewValWrap.replaceChildren(notice(r.data.error));
      return;
    }
    previewData = {
      hcl: r.data.hcl || '',
      tfvars: r.data.tfvars || '',
      cloud_config: r.data.cloud_config || '',
    };
    tabCloud.hidden = !previewData.cloud_config;
    if (activePreviewTab === 'cloud_config' && !previewData.cloud_config) {
      activePreviewTab = 'hcl';
    }
    setPreviewTab(activePreviewTab);
    previewGuardWrap.replaceChildren(renderGuardrailsBox(r.data.guardrails) || '');
    previewValWrap.replaceChildren(
      !r.data.valid && r.data.validation_error
        ? h('p', { class: 'hint' }, r.data.validation_error)
        : ''
    );
  }

  const formCol = h('div', { class: 'bp-form' },
    h('div', { class: 'bp-section' },
      h('div', { class: 'bp-section-head' }, '1. Target & Blueprint'),
      targetField,
      discNoticeWrap,
      hintsWrap,
      lockNoticeWrap,
      isApplied ? bpSectionBody : [h('div', { class: 'cmd-label-plain' }, 'Blueprint or stack preset'), bpSectionBody]),
    h('div', { class: 'bp-section' },
      h('div', { class: 'bp-section-head' }, '2. Essential'),
      field('Name', name, isApplied ? 'Existing machine names cannot be changed in-place.' : 'Lowercase letters, digits and hyphens (for example web-1).'),
      sizeWrap,
      h('div', { class: 'row' }, bp.nodeWrap, bp.poolWrap),
      h('div', { class: 'row' }, bp.storageSlot, bp.bridgeWrap),
      field('IP address', ipMode),
      staticFields,
      bp.lxcTemplateWrap,
      bp.vmEssentialSection,
      groups.length
        ? [h('div', { class: 'cmd-label-plain' }, 'Groups'), h('div', { class: 'choices' }, groupBoxes.map((b) => check(b.box, [b.g.name, h('span', { class: 'sub' }, b.g.hosts.length + ' hosts')])))]
        : h('p', { class: 'sub' }, 'No groups yet. You can assign groups later.'),
      check(autoCfg, 'Configure it after creation'),
      h('p', { class: 'hint' }, 'Applies its groups\' template config once the machine is created and online.'),
      requestNote ? field('Request note (optional)', requestNote) : null),
    h('details', { class: 'bp-adv', open: hasAdvancedValues ? '' : null },
      h('summary', {}, '3. Advanced options', h('span', { class: 'sub' }, 'Swap, features, disks, NICs, cloud-init')),
      ...bp.advancedNodes));

  formCol.addEventListener('input', schedulePreview);
  formCol.addEventListener('change', schedulePreview);

  const cloneStackBtn = isAdmin() && !requestMode
    ? button('Clone to Custom Stack…', 'btn btn-small', () => {
      const hclText = previewData.hcl || '';
      const tgtID = selectedTarget ? selectedTarget.id : 0;
      const slug = ((name.value.trim() || 'custom') + '-stack').toLowerCase().replace(/[^a-z0-9-]+/g, '-');
      if (dlg) dlg.close();
      stackEditorDialog({
        prefillHCL: hclText,
        target_id: tgtID,
        suggestedName: slug,
        title: (name.value.trim() || 'Custom') + ' Stack',
      });
    })
    : null;

  const previewCol = h('aside', { class: 'bp-preview' },
    h('div', { class: 'bp-preview-head' },
      h('h3', {}, 'Live Terraform Preview'),
      h('div', { class: 'builder-card-actions' }, cloneStackBtn, copyHCLBtn)),
    previewGuardWrap,
    previewValWrap,
    h('div', { class: 'bp-tabs' }, tabHCL, tabVars, tabCloud),
    previewCode);

  if (!isEdit) selectBlueprint(activeBP);
  else {
    if (activeBP && activeBP.isCustom) selectBlueprint(activeBP);
    else runPreview();
  }

  let dlg = null;
  dlg = openDialog({
    title: isEdit ? 'Edit ' + existing.name : (requestMode ? 'Request machine' : 'Create machine'),
    submitLabel: isEdit ? 'Save changes' : (requestMode ? 'Submit request' : 'Save and review changes'),
    busyLabel: requestMode ? 'Submitting…' : 'Saving…',
    wide: true,
    body: [h('div', { class: 'bp-split' }, formCol, previewCol)],
    onSubmit: async () => {
      const payload = buildPayload();
      if (requestMode) {
        const r = await api('POST', '/api/machine-requests', payload);
        if (!r.ok) return r.data.error;
        route();
        toast('Submitted request for ' + payload.name);
        return null;
      }
      const targetID = selectedTarget ? selectedTarget.id : 0;
      const endpoint = isEdit ? '/api/machines/' + existing.id + '/edit' : '/api/machines';
      const r = await api('POST', endpoint, payload);
      if (!r.ok) return r.data.error;
      route();
      const saved = r.data && r.data.machine;
      const sizeChanged = isEdit && saved && (saved.cores !== existing.cores || saved.memory_mb !== existing.memory_mb || saved.disk_gb !== existing.disk_gb);
      if (!isEdit || (saved && saved.applied_at > 0 && (sizeChanged || (saved.extra && saved.extra.config_pending)))) {
        reviewTerraformDialog(targetID ? { target_id: targetID } : undefined);
      } else if (isEdit) {
        toast('Saved changes to ' + payload.name);
      }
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
      bp.vmEssentialSection,
      h('details', { class: 'bp-adv' },
        h('summary', {}, 'Additional settings to match existing config', h('span', { class: 'sub' }, 'Pool, swap, features, VLAN, agent')),
        bp.poolWrap,
        ...bp.advancedNodes),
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

// Structured Pass / Warning / Blocked guardrails box shared by Terraform Plan, Preview, and Playbook Run.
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

function renderTopologyTree(nodes) {
  if (!nodes || nodes.length === 0) {
    return emptyText('No machines defined yet.');
  }
  return h('div', { class: 'topo-list' }, nodes.map((n) => h('div', { class: 'topo-node' },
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
        m.pool_id ? h('span', { class: 'tag' }, 'pool: ' + m.pool_id) : null,
        m.address ? h('span', { class: 'sub mono' }, m.address) : null,
        Array.isArray(m.tags) && m.tags.length ? h('span', { class: 'sub' }, '#' + m.tags.join(', #')) : null),
      h('div', { class: 'sub topo-m-meta' },
        'Groups: ', m.groups.length ? m.groups.map((g) => g.name + (g.roles.length ? ' (' + g.roles.join(', ') + ')' : '')).join(' · ') : 'none',
        m.roles.length ? ' | Effective roles: ' + m.roles.join(', ') : '')))))));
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
      renderTopologyTree(nodes),
    ],
  });
}

// ------------------------------------------------------------ Stage 8: Mini Foundry, Guardrail Rules, Requests & Policy Campaigns

async function manageBlueprintsDialog() {
  const [bpRes, pxRes] = await Promise.all([api('GET', '/api/blueprints'), api('GET', '/api/proxmox/targets')]);
  if (!bpRes.ok) {
    infoDialog('Custom blueprints', notice(bpRes.data.error));
    return;
  }
  const blueprints = bpRes.data.blueprints || [];
  const targets = pxRes && pxRes.ok ? (pxRes.data.targets || []) : [];
  const targetNames = new Map(targets.map((t) => [t.id, t.name]));

  let dlg = null;
  const tableWrap = h('div');
  function renderList(list) {
    if (!list.length) {
      tableWrap.replaceChildren(h('p', { class: 'sub' }, 'No custom blueprints yet. Create constrained LXC/VM templates with locked defaults and size caps.'));
      return;
    }
    tableWrap.replaceChildren(h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Blueprint'), h('th', {}, 'Kind'), h('th', {}, 'Target'), h('th', {}, 'Locked fields'), h('th', { class: 'col-act' }, ''))),
      h('tbody', {}, list.map((b) => h('tr', {},
        h('td', { class: 'name' }, b.title, h('div', { class: 'sub mono' }, 'custom:' + b.name)),
        h('td', {}, h('span', { class: 'tag' }, b.kind.toUpperCase())),
        h('td', {}, b.target_id ? (targetNames.get(b.target_id) || 'Target #' + b.target_id) : 'Any'),
        h('td', { class: 'sub' }, (b.schema && b.schema.locked_fields && b.schema.locked_fields.length) ? b.schema.locked_fields.join(', ') : '—'),
        h('td', { class: 'col-act' },
          button('Edit', 'btn btn-small', () => {
            dlg.close();
            customBlueprintEditorDialog(b, targets, () => manageBlueprintsDialog());
          }),
          ' ',
          button('Delete', 'btn btn-small danger-text', async () => {
            const dr = await api('POST', '/api/blueprints/' + b.id + '/delete', {});
            if (!dr.ok) { infoDialog('Delete blueprint', notice(dr.data.error)); return; }
            const ref = await api('GET', '/api/blueprints');
            renderList(ref.ok ? (ref.data.blueprints || []) : []);
          })))))));
  }
  renderList(blueprints);

  dlg = openDialog({
    title: 'Custom blueprints (Mini Foundry)',
    submitLabel: '',
    wide: true,
    body: [
      h('div', { class: 'toolbar' },
        button('+ New custom blueprint', 'btn btn-primary', () => {
          dlg.close();
          customBlueprintEditorDialog(null, targets, () => manageBlueprintsDialog());
        })),
      tableWrap,
    ],
  });
}

function customBlueprintEditorDialog(existing, targets, onDone) {
  const isEdit = Boolean(existing);
  const sch = (existing && existing.schema) || {};
  const d = sch.defaults || {};
  const locked = new Set(sch.locked_fields || []);

  const name = input({ type: 'text', value: existing ? existing.name : '', placeholder: 'lab-lxc', required: '', autocapitalize: 'none', spellcheck: 'false' });
  const title = input({ type: 'text', value: existing ? existing.title : '', placeholder: 'Lab Container', required: '' });
  const desc = input({ type: 'text', value: existing ? existing.description : '', placeholder: 'Pre-configured container pinned to homelab pool' });
  const kind = h('select', { class: 'input' },
    h('option', { value: 'lxc', selected: !existing || existing.kind === 'lxc' }, 'LXC Container'),
    h('option', { value: 'vm', selected: existing && existing.kind === 'vm' }, 'QEMU VM (Cloud-Init)'));
  const targetSel = h('select', { class: 'input' },
    h('option', { value: '0', selected: !existing || !existing.target_id }, 'Any target'),
    (targets || []).map((t) => h('option', { value: String(t.id), selected: existing && existing.target_id === t.id }, t.name)));

  const cores = input({ type: 'number', value: String(d.cores || 1), min: '1', max: '64' });
  const memory = input({ type: 'number', value: String(d.memory_mb || 512), min: '128', max: '262144', step: '128' });
  const disk = input({ type: 'number', value: String(d.disk_gb || 8), min: '2', max: '4096' });
  const maxCores = input({ type: 'number', value: sch.max_cores ? String(sch.max_cores) : '', min: '1', max: '64', placeholder: 'Global' });
  const maxMem = input({ type: 'number', value: sch.max_memory_mb ? String(sch.max_memory_mb) : '', min: '128', max: '262144', step: '128', placeholder: 'Global' });
  const maxDisk = input({ type: 'number', value: sch.max_disk_gb ? String(sch.max_disk_gb) : '', min: '2', max: '4096', placeholder: 'Global' });

  const pool = input({ type: 'text', value: d.pool_id || '', placeholder: 'homelab', autocapitalize: 'none' });
  const storage = input({ type: 'text', value: d.storage || '', placeholder: 'local-lvm', autocapitalize: 'none' });
  const bridge = input({ type: 'text', value: d.bridge || '', placeholder: 'vmbr0', autocapitalize: 'none' });
  const template = input({ type: 'text', value: d.template || '', placeholder: 'local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst', autocapitalize: 'none' });
  const cloudImg = input({ type: 'text', value: d.cloud_image || '', placeholder: 'local:import/ubuntu-24.04.qcow2', autocapitalize: 'none' });
  const sshUser = input({ type: 'text', value: d.ssh_user || '', placeholder: 'ubuntu', autocapitalize: 'none' });
  const swapMB = input({ type: 'number', value: d.swap_mb !== undefined && d.swap_mb !== null ? String(d.swap_mb) : '512', min: '0', max: '262144' });
  const tags = input({ type: 'text', value: Array.isArray(d.tags) ? d.tags.join(', ') : '', placeholder: 'lab, managed' });
  const nesting = h('input', { type: 'checkbox', checked: d.nesting !== false });
  const onBoot = h('input', { type: 'checkbox', checked: d.on_boot !== false });
  const autoCfg = h('input', { type: 'checkbox', checked: Boolean(d.auto_configure) });

  const lockFields = ['pool_id', 'storage', 'bridge', 'template', 'cloud_image', 'ssh_user', 'cores', 'memory_mb', 'disk_gb', 'swap_mb', 'nesting', 'on_boot', 'tags', 'auto_configure'];
  const lockBoxes = new Map(lockFields.map((f) => [f, h('input', { type: 'checkbox', checked: locked.has(f) })]));

  const simOut = h('pre', { class: 'file bp-preview-code' }, 'Click "Simulate preview" to preview form defaults and rendered HCL.');
  function readBlueprintBody() {
    const isVM = kind.value === 'vm';
    const swapVal = swapMB.value.trim() === '' ? null : Number(swapMB.value);
    const nVal = nesting.checked;
    const obVal = onBoot.checked;
    return {
      name: name.value.trim(),
      title: title.value.trim(),
      description: desc.value.trim(),
      kind: kind.value,
      target_id: Number(targetSel.value) || 0,
      schema: {
        defaults: {
          cores: Number(cores.value) || 1,
          memory_mb: Number(memory.value) || 512,
          disk_gb: Number(disk.value) || 8,
          pool_id: pool.value.trim(),
          storage: storage.value.trim(),
          bridge: bridge.value.trim(),
          template: !isVM ? template.value.trim() : '',
          vm_source: isVM && cloudImg.value.trim() ? 'cloud_image' : '',
          cloud_image: isVM ? cloudImg.value.trim() : '',
          ssh_user: isVM ? sshUser.value.trim() : '',
          swap_mb: !isVM && swapVal !== null ? swapVal : undefined,
          nesting: !isVM ? nVal : undefined,
          on_boot: obVal,
          tags: parseCSVList(tags.value),
          auto_configure: autoCfg.checked,
        },
        locked_fields: lockFields.filter((f) => lockBoxes.get(f).checked && (isVM ? !['template', 'swap_mb', 'nesting'].includes(f) : !['cloud_image', 'ssh_user'].includes(f))),
        max_cores: Number(maxCores.value) || 0,
        max_memory_mb: Number(maxMem.value) || 0,
        max_disk_gb: Number(maxDisk.value) || 0,
      },
    };
  }

  const simBtn = button('Simulate preview HCL', 'btn btn-small', async () => {
    const body = readBlueprintBody();
    const d0 = body.schema.defaults;
    const pr = await api('POST', '/api/machines/preview', {
      target_id: body.target_id,
      name: 'preview-1',
      kind: body.kind,
      node: 'pve',
      cores: d0.cores,
      memory_mb: d0.memory_mb,
      disk_gb: d0.disk_gb,
      pool_id: d0.pool_id,
      storage: d0.storage || 'local-lvm',
      bridge: d0.bridge || 'vmbr0',
      template: d0.template || 'local:vztmpl/debian-12-standard.tar.zst',
      vm_source: d0.cloud_image ? 'cloud_image' : 'clone',
      cloud_image: d0.cloud_image || '',
      template_vm_id: d0.cloud_image ? 0 : 9000,
      ssh_user: d0.ssh_user || 'ubuntu',
      ip_mode: 'dhcp',
      swap_mb: d0.swap_mb,
      tags: d0.tags,
      on_boot: d0.on_boot,
      features: { nesting: Boolean(d0.nesting), keyctl: false, fuse: false },
    });
    simOut.textContent = pr.ok ? (pr.data.hcl || '') : pr.data.error;
  });

  openDialog({
    title: isEdit ? 'Edit blueprint: ' + existing.title : 'New custom blueprint',
    submitLabel: 'Save blueprint',
    wide: true,
    body: [
      h('div', { class: 'row' },
        field('Slug name', name, 'Lowercase letters, digits, hyphens (for example lab-lxc).'),
        field('Display title', title)),
      field('Description', desc),
      h('div', { class: 'row' }, field('Machine kind', kind), field('Pin Proxmox target', targetSel)),
      h('div', { class: 'row three' }, field('Default CPU', cores), field('Default RAM (MB)', memory), field('Default disk (GB)', disk)),
      h('div', { class: 'row three' }, field('Max CPU cap', maxCores), field('Max RAM cap (MB)', maxMem), field('Max disk cap (GB)', maxDisk)),
      h('div', { class: 'row three' }, field('Default pool_id', pool), field('Default storage', storage), field('Default bridge', bridge)),
      h('div', { class: 'row three' }, field('Default LXC template', template), field('Default VM cloud image', cloudImg), field('Default SSH user', sshUser)),
      h('div', { class: 'row' }, field('Default LXC swap (MB)', swapMB), field('Default tags', tags)),
      h('div', { class: 'bp-checks-inline' }, check(onBoot, 'On boot'), check(nesting, 'LXC nesting'), check(autoCfg, 'Auto-configure after creation')),
      h('div', { class: 'cmd-label-plain' }, 'Lock fields against editing in deployment form'),
      h('div', { class: 'bp-checks-inline' }, lockFields.map((f) => check(lockBoxes.get(f), f))),
      h('div', { class: 'toolbar' }, simBtn),
      simOut,
    ],
    onSubmit: async () => {
      const endpoint = isEdit ? '/api/blueprints/' + existing.id : '/api/blueprints';
      const r = await api('POST', endpoint, readBlueprintBody());
      if (!r.ok) return r.data.error;
      if (onDone) onDone();
      return null;
    },
  });
}

function renderGuardrailRulesSection(rules, onChanged) {
  const addBtn = button('+ Add guardrail rule', 'btn', () => guardrailRuleDialog(null, onChanged));
  const tbl = rules.length === 0
    ? h('p', { class: 'sub' }, 'No custom guardrail rules yet. Add rules such as requiring pool_id or capping cores cleanly.')
    : h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Rule'), h('th', {}, 'Scope'), h('th', {}, 'Condition'), h('th', {}, 'Action'), h('th', { class: 'col-act' }, ''))),
      h('tbody', {}, rules.map((rule) => h('tr', {},
        h('td', { class: 'name' }, rule.name, !rule.enabled ? h('span', { class: 'tag bp-kind' }, 'disabled') : null),
        h('td', {}, rule.kind),
        h('td', { class: 'mono' }, rule.field + ' ' + rule.op + (rule.value ? ' ' + rule.value : '')),
        h('td', {}, h('span', { class: rule.action === 'block' ? 'tag danger-text' : 'tag' }, rule.action)),
        h('td', { class: 'col-act' },
          button('Edit', 'btn btn-small', () => guardrailRuleDialog(rule, onChanged)),
          ' ',
          button('Delete', 'btn btn-small danger-text', async () => {
            const dr = await api('POST', '/api/settings/guardrail-rules/' + rule.id + '/delete', {});
            if (!dr.ok) infoDialog('Delete rule', notice(dr.data.error));
            else if (onChanged) onChanged();
          }))))));
  return h('div', { class: 'me-gap' },
    h('div', { class: 'toolbar' }, h('strong', {}, 'Structured Guardrail Rules'), ' ', addBtn),
    tbl);
}

function guardrailRuleDialog(existing, onSaved) {
  const isEdit = Boolean(existing);
  const name = input({ type: 'text', value: existing ? existing.name : '', placeholder: 'require-pool', required: '' });
  const kind = h('select', { class: 'input' },
    ['all', 'lxc', 'vm'].map((k) => h('option', { value: k, selected: (existing ? existing.kind : 'all') === k }, k)));
  const ruleField = h('select', { class: 'input' },
    ['pool_id', 'name', 'storage', 'bridge', 'node', 'cores', 'memory_mb', 'disk_gb', 'swap_mb', 'vlan_id', 'tags', 'ip_mode', 'on_boot', 'nesting'].map((f) =>
      h('option', { value: f, selected: (existing ? existing.field : 'pool_id') === f }, f)));
  const op = h('select', { class: 'input' },
    [
      ['required', 'required (must be set)'],
      ['starts_with', 'starts_with'],
      ['equals', 'equals'],
      ['lte', '<= (max numeric threshold)'],
      ['in', 'in (comma-separated allowed)'],
    ].map(([v, lbl]) => h('option', { value: v, selected: (existing ? existing.op : 'required') === v }, lbl)));
  const val = input({ type: 'text', value: existing ? existing.value : '', placeholder: 'Optional for required; e.g. lab- or 4 or local-lvm,nvme' });
  const action = h('select', { class: 'input' },
    h('option', { value: 'warn', selected: !existing || existing.action === 'warn' }, 'Warn (require acknowledgement)'),
    h('option', { value: 'block', selected: existing && existing.action === 'block' }, 'Block (prevent preview/create/plan)'));
  const msg = input({ type: 'text', value: existing ? existing.message : '', placeholder: 'Optional custom message shown to users' });
  const enabled = h('input', { type: 'checkbox', checked: existing ? Boolean(existing.enabled) : true });

  openDialog({
    title: isEdit ? 'Edit guardrail rule' : 'New guardrail rule',
    submitLabel: 'Save rule',
    body: [
      field('Rule name', name),
      h('div', { class: 'row three' }, field('Applies to', kind), field('Field', ruleField), field('Requirement', op)),
      field('Expected value / limit', val),
      h('div', { class: 'row' }, field('On violation', action), field('Custom message (optional)', msg)),
      check(enabled, 'Rule enabled'),
    ],
    onSubmit: async () => {
      const endpoint = isEdit ? '/api/settings/guardrail-rules/' + existing.id : '/api/settings/guardrail-rules';
      const r = await api('POST', endpoint, {
        name: name.value.trim(),
        kind: kind.value,
        field: ruleField.value,
        op: op.value,
        value: val.value.trim(),
        action: action.value,
        message: msg.value.trim(),
        enabled: enabled.checked,
      });
      if (!r.ok) return r.data.error;
      if (onSaved) onSaved();
      return null;
    },
  });
}

function renderMachineRequestsSection(requests, adminMode) {
  const list = (requests || []).filter((q) => adminMode ? q.status === 'pending' : true).slice(0, 10);
  if (!list.length) return null;
  return h('div', { class: 'notice me-gap' },
    h('strong', {}, adminMode ? 'Pending operator machine requests' : 'Machine requests'),
    h('table', { class: 'me-gap' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Requested by'), h('th', {}, 'Notes / warnings'), h('th', {}, 'Status'), h('th', { class: 'col-act' }, ''))),
      h('tbody', {}, list.map((q) => h('tr', {},
        h('td', { class: 'name' }, q.name, ' ', h('span', { class: 'tag bp-kind' }, q.kind.toUpperCase())),
        h('td', {}, q.requested_by),
        h('td', { class: 'sub' }, [q.note, q.warnings && q.warnings.length ? q.warnings.join('; ') : ''].filter(Boolean).join(' · ') || '—'),
        h('td', {}, h('span', { class: 'tag' }, q.status), q.decision_note ? h('div', { class: 'sub' }, q.decision_note) : null),
        h('td', { class: 'col-act' }, adminMode && q.status === 'pending'
          ? [
            button('Approve', 'btn btn-small btn-primary', async () => {
              const r = await api('POST', '/api/machine-requests/' + q.id + '/approve', {});
              if (!r.ok) { infoDialog('Approve request', notice(r.data.error)); return; }
              route();
              reviewTerraformDialog(q.target_id ? { target_id: q.target_id } : undefined);
            }),
            ' ',
            button('Reject', 'btn btn-small danger-text', async () => {
              const r = await api('POST', '/api/machine-requests/' + q.id + '/reject', {});
              if (!r.ok) { infoDialog('Reject request', notice(r.data.error)); return; }
              route();
            }),
          ]
          : '—'))))));
}

async function policyCampaignDialog() {
  const r = await api('GET', '/api/machines/policy-scan');
  if (!r.ok) {
    infoDialog('Policy compliance scan', notice(r.data.error));
    return;
  }
  const { scanned, compliant, non_compliant, items = [] } = r.data;
  const boxes = items.filter((it) => it.can_remediate).map((it) => ({
    id: it.machine_id,
    box: h('input', { type: 'checkbox', checked: true }),
  }));
  const boxMap = new Map(boxes.map((b) => [b.id, b.box]));

  let dlg = null;
  const remBtn = boxes.length > 0
    ? button('Apply safe remediations & review plan…', 'btn btn-primary', async () => {
      const selected = boxes.filter((b) => b.box.checked).map((b) => b.id);
      if (!selected.length) return;
      const rr = await api('POST', '/api/machines/policy-remediate', { machine_ids: selected });
      if (!rr.ok) { infoDialog('Policy remediation', notice(rr.data.error)); return; }
      dlg.close();
      route();
      const tids = (rr.data && rr.data.target_ids) || [];
      toast('Updated ' + (rr.data ? rr.data.updated : 0) + ' machine(s). Review Terraform plan to apply.');
      if (tids.length === 1) reviewTerraformDialog({ target_id: tids[0] });
    })
    : null;

  dlg = openDialog({
    title: 'Policy campaign scan',
    submitLabel: '',
    wide: true,
    body: [
      h('p', {}, 'Scanned ', h('strong', {}, String(scanned)), ' machine(s): ',
        h('strong', {}, String(compliant)), ' compliant, ',
        h('strong', {}, String(non_compliant)), ' non-compliant.'),
      items.length === 0
        ? h('div', { class: 'builder-ok' }, 'All managed machines match active guardrail rules and target defaults.')
        : [
          remBtn ? h('div', { class: 'toolbar' }, remBtn) : null,
          h('table', {},
            h('thead', {}, h('tr', {}, h('th', {}, ''), h('th', {}, 'Machine'), h('th', {}, 'Findings'), h('th', {}, 'Safe auto-fix'))),
            h('tbody', {}, items.map((it) => h('tr', {},
              h('td', {}, boxMap.get(it.machine_id) || '—'),
              h('td', { class: 'name' }, it.name, ' ', h('span', { class: 'tag bp-kind' }, it.kind.toUpperCase())),
              h('td', {}, h('ul', {}, (it.findings || []).map((f) => h('li', {}, h('span', { class: f.severity === 'block' ? 'tag danger-text' : 'tag' }, f.severity), ' ', f.message)))),
              h('td', { class: 'sub mono' }, (it.remediable_fields || []).length ? it.remediable_fields.join(', ') : 'Manual edit/resize'))))),
        ],
    ],
  });
}
