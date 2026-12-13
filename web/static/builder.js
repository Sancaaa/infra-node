'use strict';

// Guided Ansible Task Builder & Portable Export UI (OD-43).
// Loaded after app.js via <script defer> so it reuses h(), button(), field(),
// input(), openDialog(), api(), notice(), copyButton(), and route() with zero
// build step and full strict-CSP compliance.

let playbookCatalogCache = null;

async function getPlaybookCatalog() {
  if (!playbookCatalogCache) {
    const r = await api('GET', '/api/playbooks/catalog');
    if (r.ok && r.data && Array.isArray(r.data.tasks)) {
      playbookCatalogCache = r.data.tasks;
    }
  }
  return playbookCatalogCache || [];
}

// Downloads a .zip export via fetch so auth/server errors surface cleanly in a dialog.
async function downloadExport(url, fallbackName) {
  const done = toast('Preparing export bundle…');
  try {
    const res = await fetch(url, { method: 'GET', credentials: 'same-origin' });
    if (!res.ok) {
      let msg = 'Export failed (HTTP ' + res.status + ').';
      try {
        const data = await res.json();
        if (data && data.error) msg = data.error;
      } catch (e) { /* keep fallback */ }
      infoDialog('Export bundle', notice(msg));
      return;
    }
    const blob = await res.blob();
    const disp = res.headers.get('Content-Disposition') || '';
    const match = disp.match(/filename="([^"]+)"/);
    const filename = (match && match[1]) || fallbackName || 'export.zip';
    const objURL = URL.createObjectURL(blob);
    const a = h('a', { href: objURL, download: filename });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objURL), 1000);
  } catch (err) {
    infoDialog('Export bundle', notice('Could not download export: ' + (err && err.message ? err.message : 'network error')));
  } finally {
    done();
  }
}

function defaultParamsFor(def) {
  const params = {};
  for (const f of def.fields || []) {
    params[f.key] = Array.isArray(f.default) ? [...f.default] : f.default;
  }
  return params;
}

const SNIPPET_DEFAULTS = {
  apt_packages: { packages: ['curl'], state: 'present', update_cache: true },
  copy_file: { dest: '/etc/myapp/config.conf', content: 'key=value\n', owner: 'root', group: 'root', mode: '0644' },
  systemd_service: { name: 'nginx', state: 'started', enabled: true, daemon_reload: false },
  ufw_rule: { port: '443', proto: 'tcp', rule: 'allow', from_ip: 'any' },
  docker_compose: { project_dir: '/opt/app', compose_yaml: 'services:\n  app:\n    image: nginx:alpine\n    restart: unless-stopped\n', pull: true, state: 'up' },
  cron_job: { job_name: 'nightly-job', user: 'root', minute: '0', hour: '2', day: '*', month: '*', weekday: '*', job: '/usr/local/bin/job.sh', state: 'present' },
  controlled_shell: { cmd: 'sysctl --system', changed_when: 'false' },
  http_healthcheck: { url: 'http://127.0.0.1:8080/healthz', method: 'GET', status_code: '200', retries: '10', delay: '3', timeout: '10', validate_certs: true },
  file_path: { path: '/var/lib/myapp', state: 'directory', owner: 'root', group: 'root', mode: '0755' },
  line_in_file: { path: '/etc/hosts', regexp: '^127\\.0\\.1\\.1', line: '127.0.1.1 app.internal', state: 'present', backup: true },
  download_file: { url: 'https://example.com/archive.tar.gz', dest: '/opt/archive.tar.gz', checksum: 'sha256:0000000000000000000000000000000000000000000000000000000000000000', owner: 'root', group: 'root', mode: '0644' },
};

async function buildTaskSnippetYAML(taskType) {
  const catalog = await getPlaybookCatalog();
  const def = catalog.find((t) => t.type === taskType);
  if (!def) return null;
  const params = { ...defaultParamsFor(def), ...(SNIPPET_DEFAULTS[taskType] || {}) };
  const r = await api('POST', '/api/playbooks/render', {
    builder: {
      version: 2,
      hosts: 'all',
      become: true,
      tasks: [{ type: taskType, params }],
    },
  });
  if (!r.ok || !r.data || !r.data.yaml) return null;
  const lines = r.data.yaml.split('\n');
  const start = lines.findIndex((l) => l.trim() === 'tasks:');
  if (start < 0) return r.data.yaml;
  const out = [];
  for (let i = start + 1; i < lines.length; i++) {
    if (/^\s{2}handlers:\s*$/.test(lines[i])) break;
    out.push(lines[i]);
  }
  return out.join('\n').replace(/\s+$/, '') + '\n';
}

function insertAtCursor(textarea, text) {
  const start = textarea.selectionStart ?? textarea.value.length;
  const end = textarea.selectionEnd ?? textarea.value.length;
  textarea.value = textarea.value.slice(0, start) + text + textarea.value.slice(end);
  textarea.selectionStart = textarea.selectionEnd = start + text.length;
  textarea.focus();
  textarea.dispatchEvent(new Event('input'));
}

async function playbookBuilderDialog(name) {
  const reqs = [getPlaybookCatalog(), api('GET', '/api/secrets')];
  if (name) reqs.push(api('GET', '/api/playbooks/' + encodeURIComponent(name)));
  const [catalog, secretsRes, existingRes] = await Promise.all(reqs);

  if (!catalog.length) {
    infoDialog('Task Builder', notice('Could not load the Ansible task catalog from the server.'));
    return;
  }
  if (existingRes && !existingRes.ok) {
    infoDialog('Edit ' + name, notice(existingRes.data.error));
    return;
  }

  const secretNames = secretsRes && secretsRes.ok
    ? (secretsRes.data.secrets || []).map((s) => s.name).sort()
    : [];
  const byType = new Map(catalog.map((t) => [t.type, t]));

  // Initial state: parsed builder_json when editing (supports v1 & v2), or one starter task when creating.
  const state = {
    version: 2,
    description: '',
    hosts: 'all',
    become: true,
    serial: '',
    max_fail_percentage: '',
    gather_facts: true,
    tasks: [],
  };
  let initialContent = '';
  if (existingRes && existingRes.ok) {
    initialContent = existingRes.data.content || '';
    if (existingRes.data.builder_json) {
      try {
        const parsed = JSON.parse(existingRes.data.builder_json);
        state.description = parsed.description || '';
        state.hosts = parsed.hosts || 'all';
        state.become = parsed.become !== false;
        state.serial = parsed.serial || '';
        state.max_fail_percentage = parsed.max_fail_percentage !== undefined && parsed.max_fail_percentage !== null
          ? String(parsed.max_fail_percentage)
          : '';
        state.gather_facts = parsed.gather_facts !== false;
        state.tasks = Array.isArray(parsed.tasks) ? parsed.tasks : [];
      } catch (e) {
        infoDialog('Edit ' + name, notice('Saved builder definition could not be parsed. Opening raw YAML editor instead.'));
        playbookDialog(name, initialContent);
        return;
      }
    }
  }
  if (state.tasks.length === 0) {
    const first = catalog[0];
    state.tasks.push({ type: first.type, name: '', params: defaultParamsFor(first) });
  }

  const nameBox = input({
    type: 'text', value: name || '', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false',
    required: '', placeholder: 'deploy-web', readonly: name ? '' : null,
  });
  const descBox = input({
    type: 'text', value: state.description, placeholder: 'Install packages and configure service',
  });
  const hostsBox = input({
    type: 'text', value: state.hosts, autocapitalize: 'none', spellcheck: 'false', placeholder: 'all',
  });
  const becomeBox = h('input', { type: 'checkbox', checked: state.become });
  const serialBox = input({
    type: 'text', value: state.serial, autocapitalize: 'none', spellcheck: 'false', placeholder: 'e.g. 1 or 25%',
  });
  const maxFailBox = input({
    type: 'number', value: state.max_fail_percentage, min: '0', max: '100', placeholder: 'e.g. 0 (abort on first failure)',
  });
  const gatherFactsBox = h('input', { type: 'checkbox', checked: state.gather_facts });

  const tasksWrap = h('div', { class: 'builder-tasks' });
  const previewStatus = h('div', { class: 'builder-status' });
  const previewPre = h('pre', { class: 'file builder-yaml' }, '');
  const detail = h('pre', { class: 'log log-short', hidden: true });
  let lastRenderedYAML = initialContent;
  let renderSeq = 0;
  let renderTimer = null;

  function buildPayload() {
    const maxFailRaw = maxFailBox.value.trim();
    return {
      version: 2,
      description: descBox.value.trim(),
      hosts: hostsBox.value.trim() || 'all',
      become: becomeBox.checked,
      serial: serialBox.value.trim() || undefined,
      max_fail_percentage: maxFailRaw !== '' ? Number(maxFailRaw) : undefined,
      gather_facts: gatherFactsBox.checked,
      tasks: state.tasks.map((t) => ({
        type: t.type,
        name: (t.name || '').trim(),
        tags: Array.isArray(t.tags) && t.tags.length > 0 ? t.tags : undefined,
        when: (t.when || '').trim() || undefined,
        become_user: (t.become_user || '').trim() || undefined,
        ignore_errors: Boolean(t.ignore_errors) || undefined,
        params: { ...(t.params || {}) },
      })),
    };
  }

  async function refreshPreview() {
    const ticket = ++renderSeq;
    const payload = buildPayload();
    if (payload.tasks.length === 0) {
      previewStatus.replaceChildren(notice('Add at least one task to preview generated YAML.'));
      previewPre.textContent = '';
      lastRenderedYAML = '';
      return;
    }
    const r = await api('POST', '/api/playbooks/render', { builder: payload });
    if (ticket !== renderSeq) return;
    if (!r.ok) {
      previewStatus.replaceChildren(notice(r.data.error || 'Invalid task configuration.'));
      return;
    }
    lastRenderedYAML = r.data.yaml || '';
    previewPre.textContent = lastRenderedYAML;

    const gr = r.data.guardrails;
    const warnings = r.data.warnings || [];
    const secretRefs = r.data.secret_refs || [];
    const badges = [];
    if (gr && gr.status === 'blocked') {
      badges.push(h('div', { class: 'notice danger-box' },
        h('strong', {}, 'Blocked by guardrail policy:'),
        h('ul', {}, (gr.items || []).map((msg) => h('li', {}, msg)))));
    } else if (warnings.length === 0) {
      const secretNote = secretRefs.length
        ? ' · ' + secretRefs.length + ' secret' + (secretRefs.length === 1 ? '' : 's') + ' protected with no_log'
        : '';
      badges.push(h('div', { class: 'builder-ok' }, 'Guardrails passed' + secretNote));
    } else {
      badges.push(h('div', { class: 'builder-warn' },
        h('strong', {}, warnings.length + ' guardrail warning' + (warnings.length === 1 ? '' : 's') + ':'),
        h('ul', {}, warnings.map((w) => h('li', {}, w.message)))));
    }
    previewStatus.replaceChildren(...badges);
  }

  function schedulePreview() {
    clearTimeout(renderTimer);
    renderTimer = setTimeout(refreshPreview, 250);
  }

  descBox.addEventListener('input', schedulePreview);
  hostsBox.addEventListener('input', schedulePreview);
  becomeBox.addEventListener('change', schedulePreview);
  serialBox.addEventListener('input', schedulePreview);
  maxFailBox.addEventListener('input', schedulePreview);
  gatherFactsBox.addEventListener('change', schedulePreview);

  function renderFieldControl(task, f) {
    const val = task.params[f.key] !== undefined ? task.params[f.key] : f.default;
    if (f.type === 'bool') {
      const box = h('input', { type: 'checkbox', checked: Boolean(val) });
      box.addEventListener('change', () => {
        task.params[f.key] = box.checked;
        schedulePreview();
      });
      return check(box, f.label);
    }
    if (f.type === 'choice') {
      const sel = h('select', { class: 'input' },
        (f.choices || []).map((c) => h('option', { value: c, selected: val === c }, c)));
      sel.addEventListener('change', () => {
        task.params[f.key] = sel.value;
        schedulePreview();
      });
      return field(f.label, sel, f.help);
    }
    if (f.type === 'list') {
      const ta = h('textarea', {
        class: 'input', rows: '3', spellcheck: 'false', autocapitalize: 'none',
        placeholder: f.placeholder || '',
      });
      ta.value = Array.isArray(val) ? val.join('\n') : String(val || '');
      ta.addEventListener('input', () => {
        task.params[f.key] = ta.value.split('\n').map((s) => s.trim()).filter(Boolean);
        schedulePreview();
      });
      return field(f.label, ta, f.help);
    }
    if (f.type === 'textarea') {
      const ta = h('textarea', {
        class: 'input builder-code', rows: '5', spellcheck: 'false', autocapitalize: 'none',
        wrap: 'off', placeholder: f.placeholder || '',
      });
      ta.value = String(val || '');
      ta.addEventListener('input', () => {
        task.params[f.key] = ta.value;
        schedulePreview();
      });
      let secretPicker = null;
      if (f.supports_secret && secretNames.length > 0) {
        const sel = h('select', { class: 'input secret-select' },
          h('option', { value: '' }, 'Insert secret…'),
          secretNames.map((s) => h('option', { value: s }, s)));
        sel.addEventListener('change', () => {
          if (!sel.value) return;
          insertAtCursor(ta, '{{ secret_' + sel.value + ' }}');
          sel.value = '';
        });
        secretPicker = h('div', { class: 'secret-insert' }, sel);
      }
      return h('div', { class: 'builder-field-wrap' },
        field(f.label, ta, f.help),
        secretPicker);
    }
    const box = input({
      type: 'text', value: String(val || ''), autocapitalize: 'none', spellcheck: 'false',
      placeholder: f.placeholder || '',
    });
    box.addEventListener('input', () => {
      task.params[f.key] = box.value;
      schedulePreview();
    });
    return field(f.label, box, f.help);
  }

  function renderTasks() {
    if (state.tasks.length === 0) {
      tasksWrap.replaceChildren(emptyText('No tasks yet. Pick a task block below to start building.'));
      schedulePreview();
      return;
    }
    tasksWrap.replaceChildren(...state.tasks.map((task, idx) => {
      const def = byType.get(task.type);
      const title = def ? def.title : task.type;
      const mod = def ? def.module : '';
      const upBtn = button('↑', 'btn btn-small', () => {
        if (idx === 0) return;
        [state.tasks[idx - 1], state.tasks[idx]] = [state.tasks[idx], state.tasks[idx - 1]];
        renderTasks();
      });
      upBtn.disabled = idx === 0;
      const downBtn = button('↓', 'btn btn-small', () => {
        if (idx >= state.tasks.length - 1) return;
        [state.tasks[idx + 1], state.tasks[idx]] = [state.tasks[idx], state.tasks[idx + 1]];
        renderTasks();
      });
      downBtn.disabled = idx >= state.tasks.length - 1;
      const delBtn = button('Remove', 'btn btn-small btn-danger', () => {
        state.tasks.splice(idx, 1);
        renderTasks();
      });

      const taskNameBox = input({
        type: 'text', value: task.name || '', placeholder: 'Optional step description (auto-filled if empty)',
      });
      taskNameBox.addEventListener('input', () => {
        task.name = taskNameBox.value;
        schedulePreview();
      });

      const tagsBox = input({
        type: 'text',
        value: Array.isArray(task.tags) ? task.tags.join(', ') : '',
        autocapitalize: 'none',
        spellcheck: 'false',
        placeholder: 'web, config',
      });
      tagsBox.addEventListener('input', () => {
        task.tags = tagsBox.value.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
        schedulePreview();
      });
      const whenBox = input({
        type: 'text',
        value: task.when || '',
        autocapitalize: 'none',
        spellcheck: 'false',
        placeholder: "ansible_distribution == 'Ubuntu'",
      });
      whenBox.addEventListener('input', () => {
        task.when = whenBox.value;
        schedulePreview();
      });
      const becomeUserBox = input({
        type: 'text',
        value: task.become_user || '',
        autocapitalize: 'none',
        spellcheck: 'false',
        placeholder: 'postgres or www-data',
      });
      becomeUserBox.addEventListener('input', () => {
        task.become_user = becomeUserBox.value;
        schedulePreview();
      });
      const ignoreErrorsBox = h('input', { type: 'checkbox', checked: Boolean(task.ignore_errors) });
      ignoreErrorsBox.addEventListener('change', () => {
        task.ignore_errors = ignoreErrorsBox.checked;
        schedulePreview();
      });

      const hasAdvanced = Boolean(
        (Array.isArray(task.tags) && task.tags.length > 0) ||
        (task.when && task.when.trim()) ||
        (task.become_user && task.become_user.trim()) ||
        task.ignore_errors
      );
      const advancedBox = h('details', { class: 'builder-advanced', open: hasAdvanced ? '' : null },
        h('summary', {}, 'Advanced task options (tags, when, become_user, ignore_errors)'),
        h('div', { class: 'row' },
          field('Tags (comma-separated)', tagsBox),
          field('Run condition (when)', whenBox)),
        h('div', { class: 'row' },
          field('Run as user (become_user)', becomeUserBox),
          check(ignoreErrorsBox, 'Continue playbook on error (ignore_errors: true)')));

      return h('div', { class: 'builder-card' },
        h('div', { class: 'builder-card-head' },
          h('div', {},
            h('strong', {}, '#' + (idx + 1) + ' · ' + title),
            mod ? h('span', { class: 'sub mono' }, ' (' + mod + ')') : null),
          h('div', { class: 'builder-card-actions' }, upBtn, downBtn, delBtn)),
        def && def.description ? h('div', { class: 'sub builder-card-desc' }, def.description) : null,
        field('Step name (optional)', taskNameBox),
        ...(def ? def.fields.map((f) => renderFieldControl(task, f)) : [notice('Unknown task type: ' + task.type)]),
        advancedBox);
    }));
    schedulePreview();
  }

  const addSelect = h('select', { class: 'input' },
    catalog.map((t) => h('option', { value: t.type }, t.title + ' (' + t.module + ')')));
  const addBtn = button('+ Add task', 'btn', () => {
    const def = byType.get(addSelect.value);
    if (!def) return;
    state.tasks.push({ type: def.type, name: '', params: defaultParamsFor(def) });
    renderTasks();
  });

  let dlg = null;
  const detachBtn = name
    ? button('Switch to raw YAML…', 'btn btn-small', () => {
      if (dlg) dlg.close();
      playbookDialog(name, lastRenderedYAML || initialContent);
    })
    : null;

  renderTasks();
  refreshPreview();

  dlg = openDialog({
    title: name ? 'Edit ' + name + ' (Task Builder)' : 'New playbook (Task Builder)',
    submitLabel: 'Check and save',
    busyLabel: 'Checking…',
    wide: true,
    body: [
      h('div', { class: 'row' },
        field('Name', nameBox, 'Lowercase letters, digits, dash and underscore.'),
        field('Target hosts', hostsBox, 'Usually "all" (narrowed to a group or host when run).')),
      field('Playbook description', descBox),
      h('div', { class: 'row' },
        field('Serial batch size (optional)', serialBox, 'Roll out 1 host or percentage at a time (for example 1 or 25%).'),
        field('Max fail percentage (optional)', maxFailBox, 'Abort play if failures exceed this % (0 = abort immediately).')),
      h('div', { class: 'bp-checks-inline' },
        check(becomeBox, 'Run tasks with sudo (become: true)'),
        check(gatherFactsBox, 'Gather host facts (gather_facts)')),
      h('div', { class: 'review-head' },
        h('h3', {}, 'Tasks (executed in order)'),
        detachBtn),
      tasksWrap,
      h('div', { class: 'builder-toolbar' }, addSelect, addBtn),
      h('div', { class: 'review-head builder-preview-head' },
        h('h3', {}, 'Guardrails & live YAML preview'),
        copyButton('Copy YAML', () => lastRenderedYAML)),
      previewStatus,
      previewPre,
      detail,
    ],
    onSubmit: async () => {
      detail.hidden = true;
      const r = await api('POST', '/api/playbooks', {
        name: nameBox.value.trim(),
        builder: buildPayload(),
      });
      if (r.ok) {
        route();
        return null;
      }
      if (r.data.detail) {
        detail.textContent = r.data.detail;
        detail.hidden = false;
      }
      return r.data.error;
    },
  });
}
