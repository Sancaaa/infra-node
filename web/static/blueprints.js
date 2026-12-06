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

function createMachineDialog() {
  return machineFormDialog(null);
}

function editMachineDialog(machine) {
  return machineFormDialog(machine);
}

async function machineFormDialog(existing) {
  const isEdit = Boolean(existing);
  const isApplied = Boolean(existing && existing.applied_at > 0);
  const ex = (existing && existing.extra) || {};
  const [px, groupsRes] = await Promise.all([api('GET', '/api/proxmox/targets'), api('GET', '/api/groups')]);
  if (!px.ok) {
    infoDialog(isEdit ? 'Edit ' + existing.name : 'Create machine', notice(px.data.error));
    return;
  }
  const targets = px.data.targets || [];
  let selectedTarget = existing && existing.target_id
    ? (targets.find((t) => t.id === existing.target_id) || targets.find((t) => t.is_default) || targets[0] || null)
    : (targets.find((t) => t.is_default) || targets[0] || null);
  const disc = (selectedTarget && selectedTarget.discovery) || {};
  const defaults = (selectedTarget && selectedTarget.defaults) || {};
  const groups = groupsRes.ok ? groupsRes.data.groups : [];

  let activeBP = existing
    ? (MACHINE_BLUEPRINTS.find((b) => b.id === ex.blueprint) || MACHINE_BLUEPRINTS.find((b) => b.kind === existing.kind) || MACHINE_BLUEPRINTS[0])
    : MACHINE_BLUEPRINTS[0];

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
      !d.checked_at ? notice('Run "Test / Refresh discovery" in Settings → Proxmox Targets for "' + (selectedTarget ? selectedTarget.name : 'target') + '" to fill node, pool, storage, bridge, template and image lists.') : ''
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

  const bpButtons = new Map();
  function selectBlueprint(def) {
    activeBP = def;
    for (const [id, btn] of bpButtons.entries()) {
      btn.classList.toggle('active', id === def.id);
    }
    bp.setKind(def.kind, def.ssh_user);
    if (!existing) {
      size = sizeControls({ cores: def.cores, memory_mb: def.memory_mb, disk_gb: def.disk_gb });
      sizeWrap.replaceChildren(...size.nodes);
      autoCfg.checked = Boolean(def.auto_configure);
      if (def.matchGroups && def.matchGroups.length > 0) {
        const targetsSet = new Set(def.matchGroups);
        for (const b of groupBoxes) {
          if (targetsSet.has(b.g.name.toLowerCase())) b.box.checked = true;
        }
      }
    }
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
      name: name.value.trim(),
      ...size.read(),
      ...bp.read(activeBP.id),
      ip_mode: ipMode.value,
      ip_cidr: ipMode.value === 'static' ? ipCIDR.value.trim() : '',
      gateway: ipMode.value === 'static' ? gateway.value.trim() : '',
      auto_configure: autoCfg.checked,
      group_ids: groupBoxes.filter((b) => b.box.checked).map((b) => b.id),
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
      h('p', { class: 'hint' }, 'Applies its groups\' template config once the machine is created and online.')),
    h('details', { class: 'bp-adv', open: hasAdvancedValues ? '' : null },
      h('summary', {}, '3. Advanced options', h('span', { class: 'sub' }, 'Swap, features, disks, NICs, cloud-init')),
      ...bp.advancedNodes));

  formCol.addEventListener('input', schedulePreview);
  formCol.addEventListener('change', schedulePreview);

  const previewCol = h('aside', { class: 'bp-preview' },
    h('div', { class: 'bp-preview-head' },
      h('h3', {}, 'Live Terraform Preview'),
      copyHCLBtn),
    previewGuardWrap,
    previewValWrap,
    h('div', { class: 'bp-tabs' }, tabHCL, tabVars, tabCloud),
    previewCode);

  if (!isEdit) selectBlueprint(activeBP);
  else runPreview();

  openDialog({
    title: isEdit ? 'Edit ' + existing.name : 'Create machine',
    submitLabel: isEdit ? 'Save changes' : 'Save and review changes',
    busyLabel: 'Saving…',
    wide: true,
    body: [h('div', { class: 'bp-split' }, formCol, previewCol)],
    onSubmit: async () => {
      const payload = buildPayload();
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
              m.pool_id ? h('span', { class: 'tag' }, 'pool: ' + m.pool_id) : null,
              m.address ? h('span', { class: 'sub mono' }, m.address) : null,
              Array.isArray(m.tags) && m.tags.length ? h('span', { class: 'sub' }, '#' + m.tags.join(', #')) : null),
            h('div', { class: 'sub topo-m-meta' },
              'Groups: ', m.groups.length ? m.groups.map((g) => g.name + (g.roles.length ? ' (' + g.roles.join(', ') + ')' : '')).join(' · ') : 'none',
              m.roles.length ? ' | Effective roles: ' + m.roles.join(', ') : ''))))))),
    ],
  });
}
