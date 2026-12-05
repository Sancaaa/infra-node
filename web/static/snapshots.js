// Proxmox machine snapshots & pre-change snapshot opt-in helpers (OD-43 Stage 4).
// Uses DOM helpers from app.js (h, button, field, input, check, notice,
// emptyText, openDialog, api, when, toast, isAdmin, canOperate, th) under strict CSP.

function renderSnapshotOptIn(policy, targetDesc) {
  if (!targetDesc || !policy || policy.auto_before_risky === 'off') {
    return { node: null, read: () => undefined };
  }
  if (policy.auto_before_risky === 'required') {
    return {
      node: h('div', { class: 'notice snap-optin' },
        h('strong', {}, 'Automatic snapshot required: '),
        'A Proxmox snapshot (im-pre-*) will be taken before applying to ', targetDesc,
        '. If Proxmox storage does not support snapshots, the change will abort safely.'),
      read: () => true,
    };
  }
  const box = h('input', { type: 'checkbox', checked: false });
  return {
    node: h('div', { class: 'snap-optin' },
      check(box, 'Take a Proxmox snapshot first (' + targetDesc + ')'),
      h('div', { class: 'sub' }, 'Creates im-pre-* before applying and keeps up to ' + (policy.max_auto || 5) + ' auto-snapshots. Aborts safely if storage does not support snapshots.')),
    read: () => box.checked,
  };
}

function defaultSnapName() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return 'manual-' + d.getUTCFullYear() + pad(d.getUTCMonth() + 1) + pad(d.getUTCDate()) + '-' + pad(d.getUTCHours()) + pad(d.getUTCMinutes());
}

function machineSnapshotsDialog(m) {
  const body = h('div', {}, h('div', { class: 'sub' }, 'Loading snapshots from Proxmox…'));
  openDialog({ title: 'Snapshots · ' + m.name, submitLabel: '', wide: true, body: [body] });

  async function refresh() {
    const r = await api('GET', '/api/machines/' + m.id + '/snapshots');
    if (!r.ok) {
      body.replaceChildren(notice(r.data.error));
      return;
    }
    const snaps = r.data.snapshots || [];
    const statusBox = h('div');

    let createBlock = null;
    if (canOperate()) {
      const nameBox = input({ type: 'text', value: defaultSnapName(), placeholder: 'pre-upgrade', maxlength: '40', required: '' });
      const descBox = input({ type: 'text', placeholder: 'Optional description' });
      const vmStateBox = m.kind === 'vm' ? h('input', { type: 'checkbox' }) : null;
      const takeBtn = button('Take snapshot', 'btn btn-primary', async () => {
        statusBox.replaceChildren();
        takeBtn.disabled = true;
        takeBtn.textContent = 'Creating…';
        const res = await api('POST', '/api/machines/' + m.id + '/snapshots', {
          name: nameBox.value,
          description: descBox.value,
          vmstate: Boolean(vmStateBox && vmStateBox.checked),
        });
        takeBtn.disabled = false;
        takeBtn.textContent = 'Take snapshot';
        if (!res.ok) {
          statusBox.replaceChildren(notice(res.data.error));
          return;
        }
        const doneToast = toast('Snapshot ' + res.data.name + ' created.');
        setTimeout(doneToast, 2200);
        await refresh();
      });
      createBlock = h('div', { class: 'snap-form' },
        h('div', { class: 'row' },
          field('Snapshot name', nameBox, 'Letters, digits, _ and -, max 40 chars.'),
          field('Description', descBox)),
        vmStateBox ? check(vmStateBox, 'Include RAM state (vmstate, QEMU VM only)') : null,
        h('div', { class: 'toolbar' }, takeBtn));
    }

    const listEl = snaps.length === 0
      ? emptyText('No snapshots yet for this machine.')
      : h('table', { class: 'me-gap' },
        h('thead', {}, h('tr', {}, th('Name'), th('Created'), th('Notes'), isAdmin() ? th('', 'col-act') : null)),
        h('tbody', {}, snaps.map((sn) => {
          const rollbackBtn = isAdmin() ? button('Rollback…', 'btn btn-small', () => confirmRollback(sn)) : null;
          const deleteBtn = isAdmin() ? button('Delete…', 'btn btn-small btn-danger', () => confirmDelete(sn)) : null;
          return h('tr', {},
            h('td', { class: 'name mono' },
              sn.name,
              sn.auto ? h('span', { class: 'tag snap-tag' }, 'auto') : null,
              sn.vmstate ? h('span', { class: 'tag snap-tag' }, 'RAM') : null),
            h('td', { class: 'num' }, sn.snaptime ? when(sn.snaptime) : '—'),
            h('td', {}, sn.description || h('span', { class: 'sub' }, '—')),
            isAdmin() ? h('td', { class: 'col-act snap-actions' }, rollbackBtn, ' ', deleteBtn) : null);
        })));

    function confirmRollback(sn) {
      openDialog({
        title: 'Rollback ' + m.name + ' to ' + sn.name + '?',
        submitLabel: 'Rollback now',
        busyLabel: 'Rolling back…',
        danger: true,
        body: [
          h('div', { class: 'notice danger-box' },
            'Rolling back reverts ', h('strong', {}, m.name), ' to snapshot ', h('span', { class: 'mono' }, sn.name),
            '. Disk changes made after that snapshot will be permanently lost.'),
        ],
        onSubmit: async () => {
          const res = await api('POST', '/api/machines/' + m.id + '/snapshots/' + encodeURIComponent(sn.name) + '/rollback');
          if (!res.ok) return res.data.error;
          const doneToast = toast('Rolled back ' + m.name + ' to ' + sn.name + '.');
          setTimeout(doneToast, 2500);
          await refresh();
          return null;
        },
      });
    }

    function confirmDelete(sn) {
      openDialog({
        title: 'Delete snapshot ' + sn.name + '?',
        submitLabel: 'Delete snapshot',
        busyLabel: 'Deleting…',
        danger: true,
        body: [h('p', {}, 'Delete snapshot ', h('span', { class: 'mono' }, sn.name), ' from ', h('strong', {}, m.name), '?')],
        onSubmit: async () => {
          const res = await api('POST', '/api/machines/' + m.id + '/snapshots/' + encodeURIComponent(sn.name) + '/delete');
          if (!res.ok) return res.data.error;
          await refresh();
          return null;
        },
      });
    }

    body.replaceChildren(...[
      createBlock,
      statusBox,
      listEl,
      h('p', { class: 'sub me-gap' }, 'Proxmox snapshots live inside the guest storage and do not survive machine destroy or Terraform replace.'),
    ].filter(Boolean));
  }

  refresh();
}
