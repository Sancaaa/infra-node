'use strict';

// The whole UI in one file, read top to bottom, built the way k3s manager's is:
//   1. helpers        h(), icons, the row menu, dialogs, api()
//   2. login          the page before anybody is known
//   3. pages          Overview, Hosts, Machines, Users, Groups, Access, Secrets, Playbooks, Code, Audit log, Settings, Profile
//   4. shell          the sidebar, the router, start
//
// Nothing here is a security boundary: the server checks the session and the
// role on every request (internal/web). Hiding a button is only politeness.
// Every text from the server goes in as a text node (h() never builds HTML).

// ---------------------------------------------------------------- helpers

// kit:begin dom — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// h("div", {class: "x"}, "text", child) builds a DOM element. Strings become
// text nodes, never HTML: user names, host and pod names, and detail text come
// from people and machines, and anybody who can name a thing can name it
// "<img onerror=...>". So it must show up as plain text: never put such text
// into innerHTML.
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (value != null && value !== false) el.setAttribute(name, value);
  }
  for (const child of children.flat(Infinity)) {
    if (child != null && child !== false) el.append(child);
  }
  return el;
}

// An icon is one SVG path in a 16x16 box, built with createElementNS (SVG needs
// its own namespace) and still without innerHTML.
function icon(pathData) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', pathData);
  svg.append(path);
  return svg;
}

// A button with a text label.
function button(label, className, onClick) {
  const b = h('button', { class: className, type: 'button' }, label);
  b.addEventListener('click', onClick);
  return b;
}

function pageHead(title, description, ...actions) {
  return h('header', { class: 'page-head' },
    h('div', {}, h('h1', {}, title), description ? h('p', { class: 'desc' }, description) : null),
    h('div', { class: 'page-actions' }, actions));
}

function sectionHead(title, description, ...actions) {
  return h('div', { class: 'section-head' },
    h('div', {}, h('h2', {}, title), description ? h('div', { class: 'sub' }, description) : null),
    h('div', { class: 'page-actions' }, actions));
}

function field(label, control, hint) {
  return h('label', { class: 'field' }, h('span', {}, label), control, hint ? h('span', { class: 'hint' }, hint) : null);
}

function input(attrs) {
  return h('input', { class: 'input', ...attrs });
}

function th(text, className) {
  return h('th', { class: className || null }, text);
}

function emptyText(text) {
  return h('div', { class: 'empty small' }, text);
}

// A status dot: green for good, amber for in progress, red for broken.
function dot(kind) {
  return h('span', { class: 'dot' + (kind && kind !== 'ok' ? ' ' + kind : '') });
}
// kit:end dom

// kit:begin icons — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// The icons the kit's own helpers draw (16 by 16, for icon()). A tool's other
// icons are its own.
const ICON_COPY = 'M6 6h7v7.5H6zM3 10V2.5h7';
const ICON_CHECK = 'M3 8.5l3.2 3L13 4.5';
const ICON_MORE = 'M3 8h1.2M7.4 8h1.2M11.8 8h1.2';
// Copied from headnode web/app.js on 2026-12-04 (OD-34).
const ICON_EXTERNAL = 'M9 2.5h4.5V7M13.5 2.5L7.5 8.5M12 9.5v3A1 1 0 0 1 11 13.5H3.5a1 1 0 0 1-1-1V5A1 1 0 0 1 3.5 4h3';
// kit:end icons

const ICON_HOSTS = 'M3 3h10v4H3zM3 9h10v4H3zM5.5 5h.01M5.5 11h.01';
const ICON_HISTORY = 'M3.5 2.5h9v11h-9zM5.5 5.5h5M5.5 8h5M5.5 10.5h3';
const ICON_USERS = 'M6 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM1.5 13.5c0-2.5 2-4 4.5-4s4.5 1.5 4.5 4M11 3a2.3 2.3 0 0 1 0 4.4M12 9.7c1.6.4 2.5 1.6 2.5 3.8';
const ICON_PROFILE = 'M8 7.5a2.7 2.7 0 1 0 0-5.4 2.7 2.7 0 0 0 0 5.4zM2.5 14c0-2.6 2.5-4.2 5.5-4.2s5.5 1.6 5.5 4.2';
const ICON_SETTINGS = 'M2.5 4.5h6M11.5 4.5h2M2.5 11.5h2M7.5 11.5h6M9.5 3v3M5.5 10v3';

// The other dashboards this tool links to, in sidebar order: settings key, label, and badge.
const OTHER_DASHBOARDS = [
  ['headnode_url', 'Headnode', '/headnode-mark.svg'],
  ['orchestra_url', 'Orchestra-node', '/orchestra-node-sole.svg'],
  ['factory_url', 'Workflow-node', '/workflow-node-sole.svg'],
];

// kit:begin links — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// An address goes into an href only when it is https: the server checks the
// same when it is saved, and this keeps a bad value from ever becoming a link.
function safeDashboardURL(url) {
  return typeof url === 'string' && /^https:\/\/[^\s]+$/.test(url) ? url : '';
}

// The links under the nav: other apps, so each opens in a new tab. Nothing
// when none is set. OTHER_DASHBOARDS is the tool's own list ([key, label, logo]).
// The badge is each dashboard's own Special Node (OD-35, headnode's D-94), not a generic icon.
function otherDashboardLinks() {
  const links = (me && me.links) || {};
  const items = OTHER_DASHBOARDS
    .filter(([key]) => safeDashboardURL(links[key]))
    .map(([key, label, logo]) => h('a', { href: links[key], target: '_blank', rel: 'noopener noreferrer' },
      logo ? h('img', { class: 'nav-logo', src: logo, alt: '' }) : icon(ICON_EXTERNAL),
      label + ' ↗'));
  return items.length > 0 ? [h('div', { class: 'nav-label' }, 'Other dashboards'), ...items] : [];
}
// kit:end links

// A path on headnode when an admin set headnode_url in Settings (OD-23, OD-34).
function headnodeLink(path) {
  const base = safeDashboardURL(me && me.links && me.links.headnode_url);
  return base ? base + path : '';
}

// Host names in infra-node are lowercase only (remote.CheckName), so deep-links
// normalize incoming names to lowercase.
function normalizeHostName(name) {
  return String(name || '').trim().toLowerCase();
}

const ICON_CLOSE = 'M4 4l8 8M12 4l-8 8';
const ICON_PLUS = 'M8 3.5v9M3.5 8h9';
const ICON_PLAY = 'M4.5 3.5L12.5 8l-8 4.5z';
const ICON_EDIT = 'M11.2 2.8a1.4 1.4 0 0 1 2 2L5.5 12.5 2.5 13.5l1-3z';
const ICON_CODE = 'M5.5 4.5L2 8l3.5 3.5M10.5 4.5L14 8l-3.5 3.5M9 3l-2 10';
const ICON_FILE = 'M4 2.5h5.5L12.5 5.5v8h-8.5zM9.5 2.5v3h3';
const ICON_LAYERS = 'M8 2.5L2.5 5.5 8 8.5l5.5-3zM2.5 8l5.5 3 5.5-3M2.5 10.5l5.5 3 5.5-3';
const ICON_CLOCK = 'M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM8 5v3l2 1.2';
const ICON_CHEVRON = 'M6 4l4 4-4 4';
const ICON_DOWNLOAD = 'M8 2.5v7.5M5 7.5l3 3 3-3M3 12.5h10';
const ICON_GROUP_HOSTS = 'M3 3.5h10v3.5H3zM3 9.5h5.5v3.5H3zM12 9v4M10 11h4';
const ICON_UPGRADE = 'M8 11.5V4.5M5 7.5l3-3 3 3M3 13h10';
const ICON_MENU = 'M2.5 4h11M2.5 8h11M2.5 12h11';
const ICON_CLOUD = 'M4.5 12h7.5a2.5 2.5 0 0 0 .3-4.98A3.5 3.5 0 0 0 5.5 6.5 2.5 2.5 0 0 0 4.5 12z';
const ICON_PROVIDERS = 'M5.5 2.5v3M10.5 2.5v3M4 5.5h8v2.5a4 4 0 0 1-8 0zM8 12v2';

function shortAgo(unixSeconds) {
  const sec = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
  if (sec < 60) return 'just now';
  if (sec < 3600) return Math.floor(sec / 60) + 'm ago';
  if (sec < 86400) return Math.floor(sec / 3600) + 'h ago';
  return Math.floor(sec / 86400) + 'd ago';
}

function shortPVEVersion(raw) {
  const text = String(raw || '').trim();
  if (!text) return '';
  const m = text.match(/(\d+\.\d+(?:\.\d+)?)/);
  return m ? 'PVE ' + m[1] : text.slice(0, 16);
}

function iconOnly(label, pathData, onClick) {
  const b = h('button', { class: 'icon-button', type: 'button', title: label, 'aria-label': label }, icon(pathData));
  b.addEventListener('click', onClick);
  return b;
}

// "5 minutes ago", for when a host was last seen.
function ago(unixSeconds) {
  const sec = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
  const unit = (n, word) => n + ' ' + word + (n === 1 ? '' : 's') + ' ago';
  if (sec < 60) return 'just now';
  if (sec < 3600) return unit(Math.floor(sec / 60), 'minute');
  if (sec < 86400) return unit(Math.floor(sec / 3600), 'hour');
  return unit(Math.floor(sec / 86400), 'day');
}

function until(unixSeconds) {
  if (!unixSeconds) return '—';
  const sec = Math.round(unixSeconds - Date.now() / 1000);
  if (sec <= 30) return 'soon';
  if (sec < 3600) { const m = Math.ceil(sec / 60); return 'in ' + m + (m === 1 ? ' minute' : ' minutes'); }
  if (sec < 86400) { const hr = Math.round(sec / 3600); return 'in ' + hr + (hr === 1 ? ' hour' : ' hours'); }
  return when(unixSeconds);
}

// A number and a thin bar (design.md §5): warning from 80 %, danger from 95 %.
// The width is set through the element's style object: an inline style
// attribute would be refused by the Content-Security-Policy, this is not.
function usage(percent, text) {
  const fill = h('div', { class: 'bar-fill' });
  fill.style.width = Math.min(100, Math.max(0, percent)) + '%';
  return h('div', { class: 'usage' + (percent >= 95 ? ' danger' : percent >= 80 ? ' warn' : '') },
    h('div', { class: 'usage-text' }, text), h('div', { class: 'bar' }, fill));
}

// One number of the Overview: a figure and what it counts.
function stat(value, label, kind) {
  return h('div', { class: 'stat' },
    h('div', { class: 'stat-number' + (kind ? ' ' + kind : '') }, value),
    h('div', { class: 'stat-label' }, label));
}

// A short note in the corner while something slow runs (a connection to a host
// takes a few seconds). Call the function it returns to remove it.
function toast(text) {
  const el = h('div', { class: 'toast', role: 'status' }, text);
  document.body.append(el);
  return () => el.remove();
}

// kit:begin copy — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// The clipboard API only works on https and localhost, and a dashboard is often
// opened over plain http on a LAN address. So when it refuses, a hidden text box
// is selected and copied the old way. The box goes inside the open dialog if
// there is one: the rest of the page cannot be focused while a dialog is modal.
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (err) { /* not allowed here: use the old way */ }
  const box = h('textarea', { class: 'clipboard-helper', readonly: '' });
  box.value = text;
  (document.querySelector('dialog[open]') || document.body).append(box);
  box.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (err) { /* ok stays false */ }
  box.remove();
  return ok;
}

function copyButton(label, getText) {
  const b = h('button', { class: 'btn btn-small', type: 'button' }, icon(ICON_COPY), label);
  b.addEventListener('click', async () => {
    const ok = await copyText(getText());
    b.replaceChildren(icon(ok ? ICON_CHECK : ICON_COPY), ok ? 'Copied' : 'Could not copy');
    setTimeout(() => b.replaceChildren(icon(ICON_COPY), label), 1500);
  });
  return b;
}

// A line to copy: the text, and a Copy button.
function codeBlock(text) {
  return h('div', { class: 'code-block' }, h('pre', {}, text), copyButton('Copy', () => text));
}
// kit:end copy

// -------------------------------------------------------- show-command mode

// The command behind an action is a helper, not the page: the switch in
// Settings is off by default, and when it is on, confirm and result dialogs
// show the command that will run or ran. A per-browser preference, so localStorage
// (which may be unavailable, hence the try).
const COMMANDS_KEY = 'infra-node-commands';
let showCommands = false;
try { showCommands = localStorage.getItem(COMMANDS_KEY) === 'on'; } catch (err) { /* keep the default */ }

function applyCommandsSwitch() {
  document.body.classList.toggle('hide-commands', !showCommands);
}

function commandsSwitch() {
  const box = h('input', { type: 'checkbox', checked: showCommands });
  box.addEventListener('change', () => {
    showCommands = box.checked;
    try { localStorage.setItem(COMMANDS_KEY, showCommands ? 'on' : 'off'); } catch (err) { /* not saved, still applied */ }
    applyCommandsSwitch();
  });
  return h('label', { class: 'toggle' }, box, 'Show commands');
}

// One command, as a person would type it. A muted part (-o) is only there so the
// dashboard can read the answer: leave it out when you type it yourself.
function cmdBlock(shown) {
  const line = h('div', { class: 'cmd-line' }, '$ ' + shown.command,
    shown.extra ? h('span', { class: 'cmd-extra', title: 'Added by the dashboard so it can read the answer. Leave it out when you type the command.' }, ' ' + shown.extra) : null);
  return h('div', { class: 'code-block' }, line, copyButton('Copy', () => shown.command));
}

// "Ran": under a result, hidden unless Show commands is on.
function ranBlock(commands) {
  const list = (commands || []).filter(Boolean);
  if (list.length === 0) return null;
  return h('div', { class: 'cmd' }, h('div', { class: 'cmd-label' }, 'Ran'), list.map(cmdBlock));
}

// A dialog with only a Close button: for something to read.
function infoDialog(title, ...body) {
  const dlg = h('dialog', { class: 'dialog' },
    h('h2', { class: 'dialog-title' }, title), body,
    h('div', { class: 'dialog-actions end' }, button('Close', 'btn btn-primary', () => dlg.close())));
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}

// Replaces an element's children while flattening nested arrays and skipping null/false,
// matching h() so DOM replaceChildren never stringifies arrays or null.
function setContent(el, ...children) {
  el.replaceChildren(...children.flat(Infinity).filter((c) => c != null && c !== false));
}

// Sizes and times, for the Hosts page. They are numbers from the host's own
// report, so they only ever go through Number() and toFixed().
function gigabytes(bytes) {
  return (bytes / 1024 ** 3).toFixed(bytes < 10 * 1024 ** 3 ? 1 : 0) + ' GB';
}

function duration(seconds) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  if (days > 0) return days + ' d ' + hours + ' h';
  const minutes = Math.floor((seconds % 3600) / 60);
  return hours > 0 ? hours + ' h ' + minutes + ' min' : minutes + ' min';
}

function rootDisk(facts) {
  const disks = (facts && facts.disks) || [];
  return disks.find((d) => d.mount === '/') || disks[0];
}

// kit:begin menu — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// The menu of a "⋯" button. At most one is open at a time.
let openMenu = null;

function closeMenu() {
  if (!openMenu) return;
  openMenu.menu.remove();
  // so the user button does not stay marked as open
  const trigger = openMenu.anchor.querySelector('[aria-expanded="true"]');
  if (trigger) trigger.setAttribute('aria-expanded', 'false');
  openMenu = null;
}

// items: [{label, run, danger}]
function rowMenu(items, label) {
  const anchor = h('div', { class: 'menu-anchor' });
  const trigger = h('button', { class: 'icon-button', type: 'button', title: label || 'More actions', 'aria-label': label || 'More actions' }, icon(ICON_MORE));
  trigger.addEventListener('click', () => {
    const wasOpen = openMenu && openMenu.anchor === anchor;
    closeMenu();
    if (wasOpen) return;
    const menu = h('div', { class: 'menu', role: 'menu' },
      items.filter(Boolean).map((item) => button(item.label, 'menu-item' + (item.danger ? ' danger-text' : ''), () => {
        closeMenu();
        item.run();
      })));
    anchor.append(menu);
    openMenu = { anchor, menu };
  });
  anchor.append(trigger);
  return anchor;
}

document.addEventListener('mousedown', (event) => {
  if (openMenu && !event.target.closest('.menu-anchor')) closeMenu();
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') closeMenu();
});
// kit:end menu

// kit:begin user — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// Copied from headnode web/app.js (renderUserBox) on 2026-12-04, OD-31.
const PICTURE = '/sadaharu.jpg'; // the same picture for every user (headnode's D-69)

function roleLabel(role) {
  return role.charAt(0).toUpperCase() + role.slice(1);
}

// The user block at the bottom of the sidebar: picture, name and role as one
// button. It opens a small menu with Profile and Log out, so a stray click
// cannot log anyone out (headnode's docs/design.md).
function userBlock() {
  const anchor = h('div', { class: 'menu-anchor user-anchor' });
  const trigger = h('button', { class: 'user user-button', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false' },
    h('img', { class: 'avatar', src: PICTURE, alt: '' }),
    h('div', { class: 'user-text' },
      h('div', { class: 'user-name' }, me.username),
      h('div', { class: 'sub' }, roleLabel(me.role))));
  trigger.addEventListener('click', () => {
    const wasOpen = openMenu && openMenu.anchor === anchor;
    closeMenu();
    if (wasOpen) return;
    const profile = h('a', { class: 'menu-item', href: '#/profile', role: 'menuitem' }, 'Profile');
    profile.addEventListener('click', () => closeMenu());
    const logOut = button('Log out', 'menu-item danger-text', async () => {
      closeMenu();
      await api('POST', '/api/logout');
      showLogin();
    });
    const menu = h('div', { class: 'menu user-menu', role: 'menu' }, profile, logOut);
    anchor.append(menu);
    openMenu = { anchor, menu };
    trigger.setAttribute('aria-expanded', 'true');
  });
  anchor.append(trigger);
  return anchor;
}
// kit:end user

// kit:begin api — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// One place for talking to the server. It never throws on an HTTP error: the
// caller looks at ok / status / data. data is always an object, and when ok is
// false data.error always holds a sentence to show, so a caller never has to
// guard against a missing body (OD-32). A 401 anywhere but the login itself
// means the session is over (it expired, or somebody ended it), so it goes
// back to the login page at once.
async function api(method, path, body) {
  const options = { method };
  if (body !== undefined) {
    options.headers = { 'Content-Type': 'application/json' };
    options.body = JSON.stringify(body);
  }
  let resp;
  try {
    resp = await fetch(path, options);
  } catch (err) {
    return { ok: false, status: 0, data: { error: 'Cannot reach the server.' } };
  }
  let data = null;
  try { data = await resp.json(); } catch (err) { /* no body, or not JSON */ }
  if (!data || typeof data !== 'object') data = {};
  if (!resp.ok && !data.error) data.error = 'Request failed (HTTP ' + resp.status + ').';
  if (resp.status === 401 && path !== '/api/login') sessionEnded();
  return { ok: resp.ok, status: resp.status, data };
}

function sessionEnded() {
  if (me) showLogin('Your session ended. Log in again.');
}

// The usual onSubmit of a dialog: send the request, and give back the error
// sentence when it failed, or nothing when it worked.
async function submitting(method, path, body) {
  const r = await api(method, path, body);
  return r.ok ? null : r.data.error;
}
// kit:end api

// kit:begin dialog — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// A pop-up form on the browser's own <dialog>. onSubmit returns an error
// sentence to show (the dialog stays open), KEEP_OPEN when the dialog showed a
// result of its own, or nothing when it worked. With no submitLabel the dialog
// only shows something, and its one button is Close.
const KEEP_OPEN = Symbol('keep the dialog open');

function openDialog({ title, body, submitLabel, danger = false, wide = false, busyLabel = 'Working…', onSubmit }) {
  const error = h('div', { class: 'form-error', role: 'alert' });
  const submit = h('button', { class: danger ? 'btn btn-danger' : 'btn btn-primary', type: 'submit' }, submitLabel);
  const cancel = button(submitLabel ? 'Cancel' : 'Close', 'btn', () => dlg.close());
  const form = h('form', {}, h('h2', { class: 'dialog-title' }, title), body, error,
    h('div', { class: 'dialog-actions' }, cancel, submitLabel ? submit : null));
  const dlg = h('dialog', { class: wide ? 'dialog dialog-wide' : 'dialog' }, form);

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    submit.disabled = true;
    submit.textContent = busyLabel; // some actions take a few seconds
    error.textContent = '';
    const message = await onSubmit();
    if (message === KEEP_OPEN) {
      submit.disabled = false;
      submit.textContent = submitLabel;
      return;
    }
    if (message) {
      error.textContent = message;
      submit.disabled = false;
      submit.textContent = submitLabel;
      return;
    }
    dlg.close();
  });
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}
// kit:end dialog

// ------------------------------------------------------------------- login

const view = document.getElementById('view');
const nav = document.getElementById('nav');
let me = null; // the person who is logged in, from /api/me

// Active runs polling timer (cleared on logout in leaveApp).
let runsTimer = null;
let lastActiveRuns = { max_concurrent: 3, running: 0, waiting: 0, runs: [] };

function leaveApp() {
  if (runsTimer) {
    clearInterval(runsTimer);
    runsTimer = null;
  }
  document.body.classList.remove('nav-open');
  lastActiveRuns = { max_concurrent: 3, running: 0, waiting: 0, runs: [] };
  const bar = document.getElementById('topbar');
  const wrap = document.getElementById('active-runs-wrap');
  if (bar) bar.hidden = true;
  if (wrap) wrap.replaceChildren();
}

function renderActiveRunsPill() {
  const bar = document.getElementById('topbar');
  const wrap = document.getElementById('active-runs-wrap');
  if (!bar || !wrap) return;
  if (!me) {
    bar.hidden = true;
    wrap.replaceChildren();
    return;
  }
  bar.hidden = false;
  const rCount = lastActiveRuns.running || 0;
  const wCount = lastActiveRuns.waiting || 0;
  const maxC = lastActiveRuns.max_concurrent || 3;
  const busy = rCount > 0 || wCount > 0;
  const label = busy
    ? rCount + '/' + maxC + ' running' + (wCount > 0 ? ' · ' + wCount + ' waiting' : '')
    : 'Idle (0/' + maxC + ' runs)';
  const pill = h('button', {
    class: busy ? 'active-runs-pill busy' : 'active-runs-pill',
    type: 'button',
    title: 'Active and queued Ansible / Terraform runs',
  }, dot(busy ? 'warn' : 'ok'), h('span', {}, label));
  pill.addEventListener('click', activeRunsDialog);
  const cmdTrigger = h('button', {
    class: 'cmd-palette-trigger',
    type: 'button',
    title: 'Command Palette — jump to any host, group, stack, playbook, or action',
  }, h('span', {}, 'Jump…'), h('kbd', { class: 'cmd-palette-kbd' }, 'Ctrl+K'));
  cmdTrigger.addEventListener('click', () => openCommandPalette());
  wrap.replaceChildren(cmdTrigger, pill);
}

async function refreshActiveRuns() {
  if (!me) return;
  const r = await api('GET', '/api/runs/active');
  if (!r.ok || !me) return;
  lastActiveRuns = r.data || { max_concurrent: 3, running: 0, waiting: 0, runs: [] };
  renderActiveRunsPill();
}

function activeRunsDialog() {
  const runs = Array.isArray(lastActiveRuns.runs) ? lastActiveRuns.runs : [];
  openDialog({
    title: 'Active & Queued Runs (' + (lastActiveRuns.running || 0) + ' / ' + (lastActiveRuns.max_concurrent || 3) + ' slots)',
    submitLabel: '',
    wide: true,
    body: [
      runs.length === 0
        ? h('p', { class: 'sub' }, 'No Ansible or Terraform runs are currently active or waiting.')
        : h('table', {},
          h('thead', {}, h('tr', {}, th('Kind'), th('Target'), th('User'), th('Status'), th('Started'))),
          h('tbody', {}, runs.map((x) => h('tr', {},
            h('td', { class: 'mono' }, x.kind),
            h('td', { class: 'name' }, x.target || '—'),
            h('td', {}, x.user || '—'),
            h('td', {}, dot(x.status === 'running' ? 'ok' : 'warn'), x.status),
            h('td', { class: 'num sub' }, x.started_at ? ago(x.started_at) : '—'))))),
    ],
  });
}

// kit:begin server-line — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// Copied from headnode web/app.js on 2026-12-04 (OD-33).
// "3d 4h", "3h 12m" or "12m": how long the server has been up.
function formatDuration(sec) {
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const minutes = Math.floor((sec % 3600) / 60);
  if (days > 0) return days + 'd ' + hours + 'h';
  if (hours > 0) return hours + 'h ' + minutes + 'm';
  return minutes + 'm';
}

// The line under the tool's name: the server's version and how long it has
// been up. /api/me and the login answer carry the version and the start time;
// the browser counts the uptime, so no request is needed to keep it current.
function renderServerLine() {
  const line = document.getElementById('server-line');
  if (!line) return;
  if (!me || !me.server_version) {
    line.textContent = '';
    return;
  }
  const sec = Math.max(0, Math.floor((Date.now() - new Date(me.server_started_at)) / 1000));
  line.textContent = me.server_version + ' · up ' + formatDuration(sec);
}

setInterval(renderServerLine, 30000);
// kit:end server-line

// kit:begin login — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// The tool's name and logo, read from the sidebar, so the login screens show
// each tool's own (OD-35) and this code names none.
function toolName() {
  return document.querySelector('.sidebar .org-text').firstElementChild.textContent.trim();
}

function loginHeading() {
  const logo = document.querySelector('.sidebar .org-logo');
  return h('div', { class: 'org' }, h('img', { class: 'org-logo', src: logo.getAttribute('src'), alt: '' }), toolName());
}

function codeInput() {
  return input({ type: 'text', name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '12', placeholder: '123456', required: '' });
}

// The second step of a login: the password again with the one-time code. The
// password is held only in this closure, never stored.
function submitCode(form, username, password, code, error, submit) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    submit.disabled = true;
    error.textContent = '';
    const r = await api('POST', '/api/login', { username, password, code: code.value.trim() });
    if (!r.ok) {
      error.textContent = r.data.error;
      code.value = '';
      code.focus();
      submit.disabled = false;
      return;
    }
    me = r.data;
    showApp();
  });
}

// The login page: the sidebar is hidden (body.logged-out) and the card sits on
// the app background. Every account has two-factor authentication (OD-22), so
// a right password leads to the code step, or to setting it up the first time.
function showLogin(message) {
  me = null;
  closeMenu();
  leaveApp();
  document.title = 'Log in · ' + toolName();
  document.body.classList.add('logged-out');
  document.querySelectorAll('dialog').forEach((d) => d.close());
  document.getElementById('nav').replaceChildren();
  document.getElementById('sidebar-foot').replaceChildren();
  document.getElementById('server-line').textContent = '';

  const name = input({ type: 'text', name: 'username', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: '' });
  const password = input({ type: 'password', name: 'password', autocomplete: 'current-password', required: '' });
  const error = h('div', { class: 'form-error', role: 'alert' }, message || '');
  const submit = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Log in');
  const form = h('form', { class: 'login' },
    loginHeading(),
    field('Username', name),
    field('Password', password),
    error, submit);

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    submit.disabled = true;
    error.textContent = '';
    const username = name.value;
    const pass = password.value;
    const r = await api('POST', '/api/login', { username, password: pass });
    if (!r.ok) {
      error.textContent = r.data.error;
      password.value = '';
      submit.disabled = false;
      return;
    }
    if (r.data.totp_setup) {
      showTOTPSetup(username, pass, r.data.secret, r.data.otpauth_uri);
      return;
    }
    if (r.data.totp_required) {
      showTOTPCode(username, pass);
      return;
    }
    me = r.data;
    showApp();
  });

  view.replaceChildren(form);
  name.focus();
}

function showTOTPSetup(username, password, secret, otpauthURI) {
  const code = codeInput();
  const error = h('div', { class: 'form-error', role: 'alert' });
  const submit = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Verify and log in');
  const back = button('Back', 'btn', () => showLogin());
  const form = h('form', { class: 'login login-wide' },
    loginHeading(),
    h('p', { class: 'sub' }, 'Two-factor authentication is required for every account. Add this key to your authenticator app (Google Authenticator, 1Password, Authy, etc.), then enter the 6-digit code.'),
    h('div', { class: 'login-label' }, 'Secret key (Base32)'),
    codeBlock(secret),
    h('div', { class: 'login-label' }, 'Authenticator URI'),
    codeBlock(otpauthURI),
    field('One-time code', code),
    h('div', { class: 'login-back' }, back),
    error, submit);
  submitCode(form, username, password, code, error, submit);

  view.replaceChildren(form);
  code.focus();
}

function showTOTPCode(username, password) {
  const code = codeInput();
  const error = h('div', { class: 'form-error', role: 'alert' });
  const submit = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Verify');
  const back = button('Back', 'btn', () => showLogin());
  const form = h('form', { class: 'login' },
    loginHeading(),
    h('p', { class: 'sub' }, 'Enter the 6-digit code from your authenticator app for ' + username + '.'),
    field('One-time code', code),
    h('div', { class: 'login-back' }, back),
    error, submit);
  submitCode(form, username, password, code, error, submit);

  view.replaceChildren(form);
  code.focus();
}
// kit:end login

// ------------------------------------------------------------------- pages

function check(control, label) {
  return h('label', { class: 'check' }, control, label);
}

function isAdmin() { return me.role === 'admin'; }
function hasGroupScopes() { return Array.isArray(me.group_roles) && me.group_roles.length > 0; }
function canOperate() {
  if (isAdmin()) return true;
  if (hasGroupScopes()) return me.group_roles.some((r) => r.role === 'operator');
  return me.role === 'operator';
}
function canOperateGroup(groupID) {
  if (isAdmin()) return true;
  if (hasGroupScopes()) return me.group_roles.some((r) => r.group_id === groupID && r.role === 'operator');
  return me.role === 'operator';
}
function canOperateHost(host) {
  if (isAdmin()) return true;
  if (hasGroupScopes()) {
    const names = host.groups || [];
    return me.group_roles.some((r) => r.role === 'operator' && names.includes(r.group_name));
  }
  return me.role === 'operator';
}

function envBadge(env) {
  const e = env === 'dev' || env === 'staging' || env === 'prod' ? env : 'prod';
  return h('span', { class: 'env-badge env-' + e, title: 'Environment: ' + e }, e.toUpperCase());
}

function envSelect(value) {
  const cur = value === 'dev' || value === 'staging' || value === 'prod' ? value : 'prod';
  return h('select', { class: 'input' },
    ['dev', 'staging', 'prod'].map((e) => h('option', { value: e, selected: cur === e }, e)));
}

function typedConfirmControl(targetName, badgeText, onChange) {
  const expected = String(targetName || '').trim();
  const boxInput = input({
    type: 'text',
    autocapitalize: 'none',
    spellcheck: 'false',
    autocomplete: 'off',
    placeholder: expected,
  });
  const isValid = () => boxInput.value.trim() === expected;
  if (onChange) boxInput.addEventListener('input', () => onChange(isValid()));
  const node = h('div', { class: 'confirm-box' },
    h('div', { class: 'confirm-badge' }, badgeText || 'PRODUCTION GUARDRAIL'),
    h('p', {}, 'Type ', h('strong', { class: 'mono' }, expected), ' to confirm this change.'),
    field('Confirm target name', boxInput));
  return { node, input: boxInput, isValid, value: () => boxInput.value.trim() };
}

const STATUS = {
  online: { dot: 'ok', text: 'Online' },
  offline: { dot: 'bad', text: 'Offline' },
  auth_failed: { dot: 'warn', text: 'Key refused' },
  key_changed: { dot: 'bad', text: 'Host key changed' },
  rebooting: { dot: 'warn', text: 'Rebooting' },
  unknown: { dot: 'off', text: 'Not checked' },
};

// The command that puts the dashboard's key on a host, for a person to run by
// hand. The key has no quote in it (base64, spaces, a fixed comment), so it can
// sit in single quotes. printf starts with a newline so that a file whose last
// line has none does not get the key glued to it; grep makes a second run
// harmless.
function authorizeCommand(publicKey) {
  const quoted = "'" + publicKey + "'";
  return 'umask 077; mkdir -p ~/.ssh; grep -qxF ' + quoted + ' ~/.ssh/authorized_keys 2>/dev/null || printf \'\\n%s\\n\' ' +
    quoted + ' >> ~/.ssh/authorized_keys';
}

// Optional command for "I added the key myself" when the SSH user is not root
// and still needs passwordless sudo for Ansible and quick actions.
function sudoersCommand(user) {
  const clean = (user || '').trim();
  const valid = /^[A-Za-z_][A-Za-z0-9._-]*$/.test(clean);
  const rule = valid ? "'" + clean + " ALL=(ALL) NOPASSWD:ALL'" : '"$USER ALL=(ALL) NOPASSWD:ALL"';
  const file = valid
    ? "'/etc/sudoers.d/infra-node-" + clean.replaceAll('.', '_') + "'"
    : '"/etc/sudoers.d/infra-node-$(printf \'%s\' "$USER" | tr . _)"';
  return 't=$(mktemp) && printf \'%s\\n\' ' + rule + ' > "$t" && sudo visudo -cf "$t" && sudo install -m 0440 -o root -g root "$t" ' + file + '; rm -f "$t"';
}

function filterHosts(hosts, query) {
  const needle = query.trim().toLowerCase();
  if (!needle) return hosts;
  return hosts.filter((host) =>
    host.name.toLowerCase().includes(needle) ||
    host.address.toLowerCase().includes(needle) ||
    (host.groups || []).some((g) => g.toLowerCase().includes(needle)));
}

async function hostsPage(container, parsed) {
  const r = await api('GET', '/api/hosts');
  if (!r.ok) {
    container.replaceChildren(pageHead('Hosts'), notice(r.data.error));
    return;
  }
  const hosts = r.data.hosts;
  const checkComp = canOperate() && hosts.some((x) => x.config && (x.config.state === 'applied' || x.config.state === 'drifted'))
    ? button('Check compliance', 'btn', runComplianceCheck) : null;
  const add = isAdmin() ? button('Add host', 'btn btn-primary', () => addHostDialog()) : null;

  let query = (parsed && parsed.params.get('q')) || '';
  const searchInput = h('input', {
    class: 'input input-small hosts-search', type: 'search', value: query,
    placeholder: 'Filter hosts…', 'aria-label': 'Filter hosts', 'data-keep-focus': '1',
  });
  const filterStatus = h('span', { class: 'sub' });
  const clearBtn = button('Clear', 'link-button', () => {
    searchInput.value = '';
    applyFilter('');
    searchInput.focus();
  });
  const filterBar = h('div', { class: 'hosts-filters' }, searchInput, filterStatus, clearBtn);
  const tableWrap = h('div');

  function applyFilter(raw, syncHash = true) {
    query = raw;
    const trimmed = raw.trim();
    if (syncHash) {
      history.replaceState(null, '', trimmed ? '#/hosts?q=' + encodeURIComponent(trimmed) : '#/hosts');
    }
    const filtered = filterHosts(hosts, trimmed);
    filterBar.hidden = hosts.length === 0 && !trimmed;
    clearBtn.hidden = !trimmed;
    filterStatus.textContent = trimmed ? filtered.length + ' of ' + hosts.length + ' hosts' : '';

    if (hosts.length === 0 && !trimmed) {
      tableWrap.replaceChildren(h('div', { class: 'empty' },
        h('div', { class: 'name' }, 'No hosts yet'),
        h('div', {}, isAdmin() ? 'Add the first one: its address, a user and a password.' : 'Hosts that an admin adds will show up here, with their status.'),
        add));
      return;
    }
    if (filtered.length === 0) {
      const normalized = normalizeHostName(trimmed);
      tableWrap.replaceChildren(h('div', { class: 'empty' },
        h('div', { class: 'name' }, 'No host matches "' + trimmed + '"'),
        h('div', {}, isAdmin()
          ? 'This machine is not registered in infra-node yet.'
          : 'No matching host is registered in infra-node yet.'),
        h('div', { class: 'empty-actions' },
          button('Show all hosts', 'btn', () => {
            searchInput.value = '';
            applyFilter('');
          }),
          isAdmin() ? button(normalized ? 'Add "' + normalized + '"…' : 'Add host', 'btn btn-primary',
            () => addHostDialog(normalized ? { name: normalized } : {})) : null)));
      return;
    }
    tableWrap.replaceChildren(h('table', {},
      h('thead', {}, h('tr', {}, th('Name'), th('Address'), th('Groups', 'col-hide'), th('Status'), th('Configuration', 'col-hide'), th('OS', 'col-hide'), th('Load', 'col-hide'), th('RAM', 'col-hide'), th('Disk', 'col-hide'), th('', 'col-act'))),
      h('tbody', {}, filtered.map(hostRow))));
  }

  searchInput.addEventListener('input', () => applyFilter(searchInput.value, true));
  applyFilter(query, false);

  container.replaceChildren(...[
    pageHead('Hosts', 'Managed Linux and Proxmox hosts.', checkComp, add),
    parsed && parsed.sub === 'add' && !isAdmin() ? notice('Only administrators can add hosts.') : null,
    ...hosts.filter((host) => host.status === 'key_changed').map(keyChangedNotice),
    filterBar,
    tableWrap,
  ].filter(Boolean));
}

// A host whose key changed is the one thing on this page that may be an
// attack, so it is said above the table, not only in a cell.
function keyChangedNotice(host) {
  return h('div', { class: 'notice danger-box' },
    h('strong', {}, host.name),
    ' showed a different SSH key than the one the dashboard saved, so every connection to it is refused. ' +
    'That is expected if the machine was reinstalled, and not if somebody is pretending to be it. ',
    isAdmin() ? button('Review the new key…', 'btn btn-small', () => trustKeyDialog(host)) : 'An admin has to review it.');
}

function hostRow(host) {
  const status = STATUS[host.status] || STATUS.unknown;
  const facts = host.facts;
  const health = host.health;
  // What a host last reported is shown while it answers; when it does not, a
  // number from an hour ago would look like a fact.
  const live = host.status === 'online' && health;
  const memUsed = live ? health.mem_total_kb - health.mem_avail_kb : 0;

  // What needs a look, as small tags under the status.
  const tags = [];
  if (live) {
    if (health.failed.length) tags.push(h('span', { class: 'tag tag-warn', title: health.failed.join(', ') }, health.failed.length + ' failed'));
    if (health.reboot_required) tags.push(h('span', { class: 'tag tag-warn' }, 'reboot needed'));
    if (health.updates > 0) tags.push(h('span', { class: 'tag' }, health.updates + ' updates'));
  }

  const headnodeURL = headnodeLink('/#/hosts?q=' + encodeURIComponent(host.name));
  const opHost = canOperateHost(host);
  const hostBadges = [
    facts && facts.pve_version ? h('span', { class: 'tag', title: facts.pve_version }, shortPVEVersion(facts.pve_version)) : null,
    host.machine_id ? h('span', { class: 'tag', title: 'Managed by Proxmox machine ' + host.machine_name }, 'proxmox') : null,
    host.jump_host ? h('span', { class: 'tag', title: 'Jump host: ' + host.jump_host }, 'via ' + host.jump_host) : null,
    host.sudo_ok ? null : h('span', { class: 'tag tag-warn', title: 'sudo asks for a password, so this host can be looked at but not configured' }, 'no sudo'),
  ].filter(Boolean);

  return h('tr', {},
    h('td', { class: 'name' },
      h('div', { class: 'host-cell-head' },
        button(host.name, 'link-button host-name-btn', () => detailsDialog(host)),
        envBadge(host.environment)),
      hostBadges.length ? h('div', { class: 'host-tags' }, hostBadges) : null),
    h('td', {}, host.address + (host.port === 22 ? '' : ':' + host.port), h('div', { class: 'sub' }, 'as ' + host.user)),
    h('td', { class: 'col-hide' }, (host.groups || []).length ? host.groups.map((g) => h('span', { class: 'tag' }, g)) : h('span', { class: 'sub' }, '—')),
    h('td', { title: host.status_detail || null }, dot(status.dot), status.text,
      host.status !== 'online' && host.last_seen ? h('div', { class: 'sub nowrap', title: 'Last seen ' + when(host.last_seen) }, shortAgo(host.last_seen)) : null,
      tags.length ? h('div', { class: 'host-tags' }, tags) : null),
    h('td', { class: 'col-hide' }, configCell(host)),
    h('td', { class: 'col-hide' }, (facts && facts.os) || '—'),
    h('td', { class: 'col-hide num' }, live ? [health.load1.toFixed(2), facts && facts.cpus ? h('div', { class: 'sub' }, facts.cpus + ' CPU') : null] : '—'),
    h('td', { class: 'col-hide' }, live && health.mem_total_kb
      ? usage(100 * memUsed / health.mem_total_kb, gigabytes(memUsed * 1024) + ' / ' + gigabytes(health.mem_total_kb * 1024)) : '—'),
    h('td', { class: 'col-hide' }, live && health.disk_size_kb
      ? usage(100 * health.disk_used_kb / health.disk_size_kb, gigabytes(health.disk_used_kb * 1024) + ' / ' + gigabytes(health.disk_size_kb * 1024)) : '—'),
    h('td', { class: 'col-act' }, groupedMenu([
      { label: 'Details', run: () => detailsDialog(host) },
      isAdmin() && host.status === 'key_changed' && { label: 'Trust the new key…', run: () => trustKeyDialog(host) },
      opHost && { label: 'Check now', run: () => checkNow(host) },
      opHost && { label: 'Update packages…', run: () => patchDialog('host ' + host.name, { host_id: host.id }) },
      {
        group: 'Host & Service',
        items: [
          opHost && { label: 'Restart a service…', run: () => restartDialog(host) },
          opHost && { label: 'Service logs…', run: () => logsDialog(host) },
          opHost && { label: 'Reboot…', danger: true, run: () => rebootDialog(host) },
          isAdmin() && { label: 'Run a command…', run: () => runDialog(host) },
        ],
      },
      {
        group: 'Ansible',
        items: [
          opHost && { label: isAdmin() ? 'Template Config…' : 'See template config…', run: () => profileDialog({ title: 'Template Config of ' + host.name, url: '/api/hosts/' + host.id + '/profile', intro: 'The roles this host is configured with, on top of those of its groups.', isPVE: Boolean(host.facts && host.facts.pve_version) }) },
          opHost && { label: 'Variables…', run: () => varsDialog({ title: 'Variables of ' + host.name, url: '/api/hosts/' + host.id + '/vars' }) },
          opHost && { label: 'Dry Run (--check --diff)…', run: () => previewDialog(host.name, { host_id: host.id }) },
          opHost && { label: 'Apply…', run: () => applyDialog(host.name, { host_id: host.id }) },
        ],
      },
      {
        group: 'Manage',
        items: [
          isAdmin() && { label: 'Edit…', run: () => editHostDialog(host) },
          isAdmin() && { label: 'Remove…', danger: true, run: () => removeHostDialog(host) },
        ],
      },
    ])));
}

// Collapsible kebab menu (outside kit's flat rowMenu) for rows with many actions.
// Top-level items sit above a divider; groups expand one at a time in place.
function groupedMenu(entries, label) {
  const anchor = h('div', { class: 'menu-anchor' });
  const trigger = h('button', {
    class: 'icon-button', type: 'button',
    title: label || 'More actions', 'aria-label': label || 'More actions', 'aria-expanded': 'false',
  }, icon(ICON_MORE));

  trigger.addEventListener('click', () => {
    const wasOpen = openMenu && openMenu.anchor === anchor;
    closeMenu();
    if (wasOpen) return;

    const clean = entries
      .filter(Boolean)
      .map((e) => (e.group ? { group: e.group, count: e.count, items: (e.items || []).filter(Boolean) } : e))
      .filter((e) => !e.group || e.items.length > 0);

    const topItems = clean.filter((e) => !e.group);
    const groups = clean.filter((e) => e.group);

    const itemBtn = (item) => (item.muted
      ? h('div', { class: 'menu-note' }, item.label)
      : button(item.label, 'menu-item' + (item.danger ? ' danger-text' : ''), () => {
        closeMenu();
        item.run();
      }));

    const groupNodes = groups.map((g) => {
      const list = h('div', { class: 'menu-group-list', hidden: true }, g.items.map(itemBtn));
      const countText = g.count !== undefined ? String(g.count) : String(g.items.length);
      const toggle = h('button', { class: 'menu-group-toggle', type: 'button', 'aria-expanded': 'false' },
        h('span', { class: 'menu-group-left' }, h('span', { class: 'menu-caret', 'aria-hidden': 'true' }, '▸'), g.group),
        h('span', { class: 'menu-group-count' }, countText));
      toggle.addEventListener('click', () => {
        const opening = list.hidden;
        // Accordion: keep at most one group expanded so the dropdown stays compact.
        for (const other of groupNodes) {
          other.list.hidden = true;
          other.toggle.setAttribute('aria-expanded', 'false');
        }
        if (opening) {
          list.hidden = false;
          toggle.setAttribute('aria-expanded', 'true');
        }
      });
      return { node: h('div', { class: 'menu-group' }, toggle, list), toggle, list };
    });

    const menu = h('div', { class: 'menu', role: 'menu' },
      topItems.map(itemBtn),
      topItems.length && groupNodes.length ? h('div', { class: 'menu-sep', role: 'separator' }) : null,
      groupNodes.map((g) => g.node));

    anchor.append(menu);
    trigger.setAttribute('aria-expanded', 'true');
    openMenu = { anchor, menu };
  });

  anchor.append(trigger);
  return anchor;
}

async function checkNow(host) {
  const done = toast('Checking ' + host.name + '…');
  const r = await api('POST', '/api/hosts/' + host.id + '/check');
  done();
  if (!r.ok) infoDialog('The check failed', h('p', {}, r.data.error));
  route();
}

// The four fields every host has. Names are checked again on the server, which
// is the one that decides; the page only saves a round trip.
function hostFields(host) {
  const name = input({ type: 'text', value: host.name || '', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'web-1' });
  const address = input({ type: 'text', value: host.address || '', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: '192.168.1.20 or web-1.lab' });
  const port = input({ type: 'number', value: String(host.port || 22), min: '1', max: '65535', required: '' });
  const user = input({ type: 'text', value: host.user || '', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'root or deploy' });
  const environment = envSelect(host.environment || 'prod');
  const notes = h('textarea', { class: 'input', rows: '2', placeholder: 'Role, rack, owner, or maintenance notes' }, host.notes || '');
  const jumpHost = input({ type: 'text', value: host.jump_host || '', autocapitalize: 'none', spellcheck: 'false', placeholder: 'bastion.example.com' });
  const jumpUser = input({ type: 'text', value: host.jump_user || '', autocapitalize: 'none', spellcheck: 'false', placeholder: 'deploy' });
  const jumpPort = input({ type: 'number', value: String(host.jump_port || 22), min: '1', max: '65535' });
  const jumpDetails = h('details', { class: 'host-jump-box', ...(host.jump_host ? { open: '' } : {}) },
    h('summary', {}, 'SSH Jump / Bastion Host (optional)'),
    field('Jump host', jumpHost),
    h('div', { class: 'row' }, field('Jump user', jumpUser), field('Jump port', jumpPort)));
  return {
    name, address, port, user, environment, notes, jumpHost, jumpUser, jumpPort,
    nodes: [
      h('div', { class: 'row' },
        field('Name', name, 'What the dashboard calls it: lowercase letters, digits, dot, dash or underscore.'),
        field('Environment', environment, 'Prod hosts require typed confirmation for mutating runs.')),
      h('div', { class: 'row' }, field('Address', address), field('SSH port', port)),
      field('SSH user', user, 'The account the dashboard logs in as.'),
      field('Notes (optional)', notes),
      jumpDetails,
    ],
  };
}

function sudoOption() {
  const box = h('input', { type: 'checkbox', checked: true });
  return {
    box,
    node: [
      check(box, 'Let the dashboard use sudo without a password'),
      h('p', { class: 'hint' }, 'Needed to configure the host later. Only done when sudo asks for a password: the dashboard writes ' +
        '/etc/sudoers.d/infra-node-<user>, checked with visudo before it is put in place.'),
    ],
  };
}

function showWarnings(title, warnings) {
  if (warnings && warnings.length) infoDialog(title, warnings.map((w) => h('p', {}, w)));
}

function addHostDialog(prefill = {}) {
  const f = hostFields({
    name: prefill.name || '',
    address: prefill.address || '',
    port: prefill.port || 22,
    user: prefill.user || '',
  });
  const method = h('select', { class: 'input' },
    h('option', { value: 'password' }, 'Password (used once)'),
    h('option', { value: 'key' }, 'I added the key myself'));
  const password = input({ type: 'password', autocomplete: 'off', required: '' });
  const sudo = sudoOption();

  const passwordBlock = h('div', {},
    field('Password', password, 'Used once to put the dashboard\'s key on the host, then forgotten. It is never stored.'),
    sudo.node);
  const commandBox = h('div', {}, h('div', { class: 'sub' }, 'Loading the key…'));
  const sudoCommandBox = h('div');
  const sudoKeyBlock = h('div', {},
    h('p', { class: 'note' }, 'Optional: if this user still needs passwordless sudo (required for Ansible and quick actions), run this too:'),
    sudoCommandBox);
  const updateSudoCommand = () => {
    const u = f.user.value.trim();
    sudoKeyBlock.hidden = u === 'root';
    if (!sudoKeyBlock.hidden) sudoCommandBox.replaceChildren(codeBlock(sudoersCommand(u)));
  };
  updateSudoCommand();
  f.user.addEventListener('input', updateSudoCommand);

  const keyBlock = h('div', { hidden: true },
    h('p', {}, 'Run this on the host, logged in as that user. Then press Add host: the dashboard tests the login.'),
    commandBox,
    sudoKeyBlock);
  api('GET', '/api/ssh-key').then((r) =>
    commandBox.replaceChildren(r.ok ? codeBlock(authorizeCommand(r.data.public_key)) : notice(r.data.error)));

  method.addEventListener('change', () => {
    passwordBlock.hidden = method.value !== 'password';
    keyBlock.hidden = method.value !== 'key';
    password.required = method.value === 'password';
  });

  openDialog({
    title: 'Add host',
    submitLabel: 'Add host',
    busyLabel: 'Connecting…',
    body: [f.nodes, field('How does the dashboard get in?', method), passwordBlock, keyBlock],
    onSubmit: async () => {
      const body = {
        name: f.name.value, address: f.address.value, port: Number(f.port.value), user: f.user.value, method: method.value,
        environment: f.environment.value, notes: f.notes.value.trim(),
        jump_host: f.jumpHost.value.trim(), jump_user: f.jumpUser.value.trim(), jump_port: Number(f.jumpPort.value || 22),
      };
      if (method.value === 'password') {
        body.password = password.value;
        body.sudo_nopasswd = sudo.box.checked;
      }
      const r = await api('POST', '/api/hosts', body);
      password.value = '';
      if (!r.ok) return r.data.error;
      route();
      showWarnings('Host added, with a note', r.data.warnings);
      return null;
    },
  });
}

function editHostDialog(host) {
  const f = hostFields(host);
  const owned = Boolean(host.machine_id);
  if (owned) {
    f.address.disabled = true;
    f.address.title = 'Owned by Proxmox machine ' + host.machine_name;
  }
  const password = input({ type: 'password', autocomplete: 'off' });
  const sudo = sudoOption();
  openDialog({
    title: 'Edit ' + host.name,
    submitLabel: 'Save',
    busyLabel: 'Connecting…',
    body: [
      f.nodes,
      owned ? h('p', { class: 'sub' }, 'The address is owned by the Proxmox machine ' + host.machine_name + ' and cannot be edited here.') : null,
      h('div', { class: 'dialog-group' },
        h('h3', {}, 'Install the dashboard\'s key again'),
        h('p', { class: 'sub' }, 'Only if the host lost the key (it was reinstalled, or its authorized_keys was changed). ' +
          'Enter its password: it is used once and forgotten. Leave it empty otherwise.'),
        field('Password', password),
        sudo.node),
    ],
    onSubmit: async () => {
      const r = await api('POST', '/api/hosts/' + host.id + '/edit', {
        name: f.name.value, address: owned ? host.address : f.address.value, port: Number(f.port.value), user: f.user.value,
        environment: f.environment.value, notes: f.notes.value.trim(),
        jump_host: f.jumpHost.value.trim(), jump_user: f.jumpUser.value.trim(), jump_port: Number(f.jumpPort.value || 22),
        password: password.value, sudo_nopasswd: sudo.box.checked,
      });
      password.value = '';
      if (!r.ok) return r.data.error;
      route();
      showWarnings('Saved, with a note', r.data.warnings);
      return null;
    },
  });
}

function factRows(rows) {
  return h('dl', { class: 'facts' }, rows.map(([label, value]) => [h('dt', {}, label), h('dd', {}, value)]));
}

// What the Details dialog shows about a host's insides: from a fresh reading
// (facts, health, ports) or, when the host cannot be reached, the last stored
// one (ports are never stored: they are null then).
function insideSections(f, health, ports) {
  const rows = [];
  if (f) {
    rows.push(['Host name', f.hostname || '—'], ['Operating system', f.os || '—'],
      ...(f.pve_version ? [['Proxmox VE', f.pve_version]] : []),
      ['Kernel', f.kernel || '—'], ['Architecture', f.arch || '—'], ['CPUs', f.cpus ? String(f.cpus) : '—']);
  }
  if (health && (health.mem_total_kb || typeof health.load1 === 'number' || health.uptime_s)) {
    const total = health.mem_total_kb;
    const loads = [health.load1, health.load5, health.load15].map((n) => (typeof n === 'number' ? n.toFixed(2) : '—')).join('   ');
    const failed = Array.isArray(health.failed) ? health.failed : [];
    rows.push(
      ['Memory', total ? gigabytes((total - (health.mem_avail_kb || 0)) * 1024) + ' used of ' + gigabytes(total * 1024) : '—'],
      ['Load', loads + '   (1, 5, 15 minutes)'],
      ['Uptime', health.uptime_s ? duration(health.uptime_s) : '—'],
      ['Reboot', health.reboot_required ? 'Needed: a newer kernel is installed, or the system asks for it' : 'Not needed'],
      ['Updates', typeof health.updates === 'number' && health.updates >= 0 ? health.updates + ' waiting (from the host\'s own package list)' : 'Not known'],
      ['Failed services', failed.length ? failed.map((u) => h('div', { class: 'mono' }, u)) : 'None']);
  }
  if (f) {
    const ips = Array.isArray(f.ips) ? f.ips : [];
    rows.push(['Addresses', ips.length ? ips.map((ip) => h('div', { class: 'mono' }, ip.interface + '   ' + ip.cidr)) : '—']);
  }

  const disks = f && Array.isArray(f.disks) ? f.disks : [];
  return [
    factRows(rows),
    disks.length
      ? [h('h3', {}, 'Disks'),
        h('table', {},
          h('thead', {}, h('tr', {}, th('Mounted on'), th('Used'), th('Size'))),
          h('tbody', {}, disks.map((d) => h('tr', {}, h('td', { class: 'mono' }, d.mount), h('td', { class: 'num' }, gigabytes(d.used)), h('td', { class: 'num' }, gigabytes(d.size))))))]
      : null,
    ports
      ? [h('h3', {}, 'Listening ports'),
        ports.length
          ? h('table', {},
            h('thead', {}, h('tr', {}, th('Address'), th('Program'))),
            h('tbody', {}, ports.map((p) => h('tr', {}, h('td', { class: 'mono' }, p.local), h('td', {}, p.process || '—')))))
          : emptyText('None found, or the host has no ss.')]
      : null,
  ];
}

function sshCommandForHost(host) {
  const parts = ['ssh'];
  if (host.port && Number(host.port) !== 22) parts.push('-p', String(host.port));
  if (host.jump_host) {
    const jUser = host.jump_user || host.user;
    const jPort = host.jump_port && Number(host.jump_port) !== 22 ? ':' + host.jump_port : '';
    parts.push('-J', (jUser ? jUser + '@' : '') + host.jump_host + jPort);
  }
  parts.push((host.user ? host.user + '@' : '') + host.address);
  return parts.join(' ');
}

function renderNotesValue(notes) {
  const text = (notes || '').trim();
  if (!text) return h('span', { class: 'sub' }, '—');
  const out = [];
  const re = /(https?:\/\/[^\s<>"]+)/g;
  let last = 0;
  let m = null;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const url = m[1];
    out.push(h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, url + ' ↗'));
    last = m.index + url.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function editHostNotesDialog(host, onSaved) {
  const notesEl = h('textarea', { class: 'input', rows: '3', placeholder: 'Owner notes, rack, or runbook URL (https://...)' }, host.notes || '');
  openDialog({
    title: 'Notes / Runbook URL · ' + host.name,
    submitLabel: 'Save',
    body: [field('Notes / Runbook URL', notesEl, 'URLs starting with http:// or https:// become clickable links in Host Details.')],
    onSubmit: async () => {
      const val = notesEl.value.trim();
      const message = await submitting('POST', '/api/hosts/' + host.id + '/edit', {
        name: host.name,
        address: host.address,
        port: host.port,
        user: host.user,
        environment: host.environment || 'prod',
        notes: val,
      });
      if (!message) {
        host.notes = val;
        if (onSaved) onSaved(val);
        route();
      }
      return message;
    },
  });
}

function detailsDialog(host) {
  const status = STATUS[host.status] || STATUS.unknown;
  const headnodeURL = headnodeLink('/#/hosts?q=' + encodeURIComponent(host.name));
  const live = h('div', {}, h('div', { class: 'sub' }, 'Reading the host…'));
  const sshCmd = sshCommandForHost(host);
  const notesBody = h('span', {}, renderNotesValue(host.notes));
  let dlg = null;
  const actions = [
    button('Copy SSH Command', 'btn', () => {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(sshCmd).then(() => toast('Copied: ' + sshCmd)()).catch(() => infoDialog('SSH Command', codeBlock(sshCmd)));
      } else {
        infoDialog('SSH Command', codeBlock(sshCmd));
      }
    }),
    headnodeURL ? h('a', { class: 'btn', href: headnodeURL, target: '_blank', rel: 'noopener noreferrer' }, 'Open in headnode ↗') : null,
    canOperateHost(host) ? button('Ping with Ansible', 'btn', () => { dlg.close(); pingDialog(host.name, { host_id: host.id }); }) : null,
    canOperateHost(host) ? button('Ansible facts…', 'btn', () => { dlg.close(); factsDialog(host); }) : null,
  ].filter(Boolean);
  dlg = openDialog({
    title: host.name,
    submitLabel: '',
    wide: true,
    body: [
      h('div', { class: 'dialog-scroll' },
        factRows([
          ['Environment', envBadge(host.environment)],
          ['Address', host.address + ':' + host.port + ' as ' + host.user],
          ...(host.jump_host ? [['Jump host', (host.jump_user ? host.jump_user + '@' : '') + host.jump_host + ':' + (host.jump_port || 22)]] : []),
          ['SSH command', h('span', { class: 'mono' }, sshCmd)],
          ['Notes / Runbook', h('div', { class: 'notes-inline' },
            notesBody,
            isAdmin() ? button('Edit…', 'btn btn-small', () => editHostNotesDialog(host, (v) => notesBody.replaceChildren(...[].concat(renderNotesValue(v))))) : null)],
          ...(host.machine_id ? [['Machine', host.machine_name + ' (Proxmox / Terraform)']] : []),
          ['Status', [dot(status.dot), status.text, host.status_detail ? h('div', { class: 'sub' }, host.status_detail) : null]],
          ['Last seen', host.last_seen ? when(host.last_seen) + ' (' + ago(host.last_seen) + ')' : 'never'],
          ['Host key', h('span', { class: 'mono' }, host.host_key_fp || '—')],
          ['sudo', host.sudo_ok ? 'Passwordless sudo available'
            : 'Unavailable (read-only; enable passwordless sudo to configure).'],
        ]),
        actions.length ? h('div', { class: 'toolbar' }, actions) : null,
        live),
    ],
  });
  // Read from the host now, not from the database: this is the one place a
  // person wants the real state, and it costs one connection.
  api('GET', '/api/hosts/' + host.id + '/details').then((r) => {
    // h() flattens the nested lists and skips what is null; replaceChildren would not.
    if (r.ok) {
      live.replaceChildren(h('div', {}, insideSections(r.data.facts, r.data.health, r.data.ports)));
    } else {
      live.replaceChildren(
        notice('The host cannot be read now: ' + r.data.error + ' What follows is from the last check.'),
        h('div', {}, insideSections(host.facts, host.health, null)));
    }
  });
}

// ---------------------------------------------------------- quick actions

// The host's own list of services, to pick from. Failed ones come first: that
// is usually what a person is here for.
function servicePicker(host) {
  const select = h('select', { class: 'input' }, h('option', { value: '' }, 'Reading the host\'s services…'));
  const status = h('div');
  api('GET', '/api/hosts/' + host.id + '/services').then((r) => {
    if (!r.ok) {
      select.replaceChildren(h('option', { value: '' }, 'The services could not be listed'));
      status.replaceChildren(notice(r.data.error));
      return;
    }
    const services = r.data.services.slice().sort((a, b) =>
      (b.active === 'failed') - (a.active === 'failed') || a.unit.localeCompare(b.unit));
    select.replaceChildren(...services.map((s) =>
      h('option', { value: s.unit }, s.unit + ' — ' + s.active + (s.sub && s.sub !== s.active ? ' (' + s.sub + ')' : ''))));
  });
  return { select, status };
}

function restartDialog(host) {
  const picker = servicePicker(host);
  const needsConfirm = (host.environment || 'prod') === 'prod';
  let submitBtn = null;
  const confirmCtrl = needsConfirm ? typedConfirmControl(host.name, 'PROD GUARDRAIL · Host ' + host.name, () => {
    if (submitBtn) submitBtn.disabled = !confirmCtrl.isValid();
  }) : null;
  const dlg = openDialog({
    title: 'Restart a service on ' + host.name,
    submitLabel: 'Restart',
    busyLabel: 'Restarting…',
    body: [field('Service', picker.select), picker.status, confirmCtrl ? confirmCtrl.node : null],
    onSubmit: async () => {
      if (!picker.select.value) return 'Pick a service.';
      if (confirmCtrl && !confirmCtrl.isValid()) return 'Type ' + host.name + ' to confirm.';
      const r = await api('POST', '/api/hosts/' + host.id + '/restart', {
        unit: picker.select.value,
        ...(confirmCtrl ? { confirm_target: confirmCtrl.value() } : {}),
      });
      if (!r.ok) return r.data.error;
      route();
      infoDialog(r.data.exit === 0 ? 'Restarted ' + r.data.unit : 'The restart failed',
        h('p', {}, r.data.unit + ' is now ' + r.data.state + '.'),
        r.data.output ? h('pre', { class: 'log log-short' }, r.data.output) : null);
      return null;
    },
  });
  submitBtn = dlg.querySelector('button[type="submit"]');
  if (submitBtn && confirmCtrl) submitBtn.disabled = true;
}

function logsDialog(host) {
  const picker = servicePicker(host);
  const logs = h('pre', { class: 'log' }, 'Pick a service and press Show logs. The last 200 lines are shown.');
  openDialog({
    title: 'Service logs of ' + host.name,
    submitLabel: 'Show logs',
    busyLabel: 'Reading…',
    wide: true,
    body: [field('Service', picker.select), picker.status, logs],
    onSubmit: async () => {
      if (!picker.select.value) return 'Pick a service.';
      const r = await api('GET', '/api/hosts/' + host.id + '/logs?unit=' + encodeURIComponent(picker.select.value));
      if (!r.ok) return r.data.error;
      logs.textContent = r.data.logs || '(the log is empty)';
      logs.scrollTop = logs.scrollHeight;
      return KEEP_OPEN;
    },
  });
}

function rebootDialog(host) {
  const needsConfirm = (host.environment || 'prod') === 'prod';
  let submitBtn = null;
  const confirmCtrl = needsConfirm ? typedConfirmControl(host.name, 'PROD GUARDRAIL · Host ' + host.name, () => {
    if (submitBtn) submitBtn.disabled = !confirmCtrl.isValid();
  }) : null;
  const dlg = openDialog({
    title: 'Reboot ' + host.name + '?',
    submitLabel: 'Reboot',
    danger: true,
    busyLabel: 'Sending…',
    body: [
      h('p', {}, 'The host restarts now. Everything running on it stops, and it is unreachable for a minute or more. ' +
        'The dashboard waits for it, and shows it as Rebooting until it answers again.'),
      confirmCtrl ? confirmCtrl.node : null,
    ],
    onSubmit: async () => {
      if (confirmCtrl && !confirmCtrl.isValid()) return 'Type ' + host.name + ' to confirm.';
      const r = await api('POST', '/api/hosts/' + host.id + '/reboot', confirmCtrl ? { confirm_target: confirmCtrl.value() } : undefined);
      if (!r.ok) return r.data.error;
      route();
      return null;
    },
  });
  submitBtn = dlg.querySelector('button[type="submit"]');
  if (submitBtn && confirmCtrl) submitBtn.disabled = true;
}

function runDialog(host) {
  const command = h('textarea', { class: 'input', rows: '3', spellcheck: 'false', autocapitalize: 'none', required: '', placeholder: 'uptime' });
  const root = h('input', { type: 'checkbox' });
  const timeout = h('select', { class: 'input input-small' },
    [10, 30, 60, 120].map((s) => h('option', { value: String(s), selected: s === 30 }, s + ' seconds')));
  const result = h('div');
  const canRoot = host.user !== 'root' && host.sudo_ok;
  const needsConfirm = (host.environment || 'prod') === 'prod';
  let submitBtn = null;
  const confirmCtrl = needsConfirm ? typedConfirmControl(host.name, 'PROD GUARDRAIL · Host ' + host.name, () => {
    if (submitBtn) submitBtn.disabled = !confirmCtrl.isValid();
  }) : null;

  const dlg = openDialog({
    title: 'Run a command on ' + host.name,
    submitLabel: 'Run',
    busyLabel: 'Running…',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'It runs in the host\'s shell as ' + host.user + ', exactly as typed. ' +
        'The command is written to History in full, so do not put a password in it.'),
      field('Command', command),
      canRoot ? check(root, 'Run it as root (sudo)') : null,
      field('Stop it after', timeout),
      confirmCtrl ? confirmCtrl.node : null,
      result,
    ],
    onSubmit: async () => {
      if (confirmCtrl && !confirmCtrl.isValid()) return 'Type ' + host.name + ' to confirm.';
      const r = await api('POST', '/api/hosts/' + host.id + '/run', {
        command: command.value, root: canRoot && root.checked, timeout: Number(timeout.value),
        ...(confirmCtrl ? { confirm_target: confirmCtrl.value() } : {}),
      });
      if (!r.ok) return r.data.error;
      const d = r.data;
      setContent(result,
        d.timed_out ? notice('Stopped: it did not finish in ' + d.timeout + ' seconds.') : h('p', { class: 'sub' }, 'Exit code ' + d.exit),
        d.stdout ? [h('div', { class: 'cmd-label' }, 'Output'), h('pre', { class: 'log log-short' }, d.stdout)] : null,
        d.stderr ? [h('div', { class: 'cmd-label' }, 'Error output'), h('pre', { class: 'log log-short' }, d.stderr)] : null,
        d.truncated ? h('p', { class: 'sub' }, 'The output was cut short.') : null);
      return KEEP_OPEN;
    },
  });
  submitBtn = dlg.querySelector('button[type="submit"]');
  if (submitBtn && confirmCtrl) submitBtn.disabled = true;
}

// ------------------------------------------------------- groups and Ansible

// Compact collapsible banner when Ansible is missing so it doesn't dominate 3 pages.
async function ansibleNotice() {
  const r = await api('GET', '/api/ansible');
  if (!r.ok || r.data.installed) return null;
  const cmdMatch = String(r.data.hint || '').match(/(sudo\s+apt[^\n]+)/);
  const installCmd = cmdMatch ? cmdMatch[1].trim() : 'sudo apt install -y ansible openssh-client';
  return h('details', { class: 'notice compact env-notice' },
    h('summary', {}, 'Ansible not installed on server — click for install command'),
    h('p', { class: 'sub' }, r.data.hint),
    codeBlock(installCmd));
}

async function groupsPage(container) {
  const [r, missing] = await Promise.all([api('GET', '/api/groups'), ansibleNotice()]);
  if (!r.ok) {
    container.replaceChildren(pageHead('Groups'), notice(r.data.error));
    return;
  }
  const groups = r.data.groups;
  const add = isAdmin() ? button('Create group', 'btn btn-primary', createGroupDialog) : null;

  setContent(container,
    pageHead('Groups', 'Host groups for template configs and Ansible runs.', add),
    missing,
    groups.length === 0
      ? h('div', { class: 'empty' },
        h('div', { class: 'name' }, 'No groups yet'),
        h('div', {}, isAdmin() ? 'Create one, such as web, then put hosts in it.' : 'Groups that an admin creates show up here.'),
        add)
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Group'), th('Hosts'), th('', 'col-act'))),
        h('tbody', {}, groups.map((g) => {
          const opGroup = canOperateGroup(g.id);
          const openTemplate = () => profileDialog({ title: 'Template Config of ' + g.name, url: '/api/groups/' + g.id + '/profile', intro: 'The roles every host of this group is configured with.' });
          const membersBtn = isAdmin() ? iconOnly('Hosts in it…', ICON_GROUP_HOSTS, () => membersDialog(g)) : null;
          const templateBtn = opGroup ? iconOnly(isAdmin() ? 'Template Config…' : 'See template config…', ICON_LAYERS, openTemplate) : null;
          const applyBtn = opGroup ? iconOnly('Apply…', ICON_PLAY, () => applyDialog('group ' + g.name, { group_id: g.id })) : null;
          if (applyBtn) applyBtn.classList.add('pb-run');
          const upgradeBtn = opGroup ? iconOnly('Update packages…', ICON_UPGRADE, () => patchDialog('group ' + g.name, { group_id: g.id })) : null;
          const menuBtn = groupedMenu([
            opGroup && { label: 'Dry-run preview…', run: () => previewDialog('group ' + g.name, { group_id: g.id }) },
            {
              group: 'Hosts',
              count: g.hosts.length,
              items: g.hosts.length
                ? g.hosts.map((x) => ({ label: x.name, run: () => { location.hash = '#/hosts?q=' + encodeURIComponent(x.name); } }))
                : [{ label: 'No hosts in group', muted: true }],
            },
            {
              group: 'Config & Check',
              items: [
                opGroup && { label: isAdmin() ? 'Variables…' : 'See variables…', run: () => varsDialog({ title: 'Variables of ' + g.name, url: '/api/groups/' + g.id + '/vars' }) },
                opGroup && { label: 'Ping with Ansible', run: () => pingDialog(g.name, { group_id: g.id }) },
              ],
            },
            {
              group: 'Manage',
              items: [
                isAdmin() && { label: 'Environment & notes…', run: () => editGroupDialog(g) },
                isAdmin() && { label: 'Rename…', run: () => renameGroupDialog(g) },
                isAdmin() && { label: 'Delete…', danger: true, run: () => deleteGroupDialog(g) },
              ],
            },
          ]);
          return h('tr', {},
            h('td', { class: 'name' },
              opGroup ? button(g.name, 'link-button host-name-btn', openTemplate) : g.name,
              envBadge(g.environment),
              g.notes ? h('div', { class: 'sub' }, g.notes) : null),
            h('td', { class: 'num', title: g.hosts.length ? g.hosts.map((x) => x.name).join(', ') : 'No hosts' },
              g.hosts.length ? String(g.hosts.length) : h('span', { class: 'sub' }, '0')),
            h('td', { class: 'col-act' }, h('div', { class: 'col-act-group' }, membersBtn, templateBtn, applyBtn, upgradeBtn, menuBtn)));
        }))));
}

function createGroupDialog() {
  const name = input({ type: 'text', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'web' });
  const env = envSelect('prod');
  const notes = h('textarea', { class: 'input', rows: '2', placeholder: 'Optional description or owner notes' });
  openDialog({
    title: 'Create group',
    submitLabel: 'Create',
    body: [
      field('Name', name, 'Lowercase letters, digits and underscore, starting with a letter. A group and a host cannot have the same name.'),
      field('Environment', env, 'Prod groups require typed confirmation for mutating runs.'),
      field('Notes (optional)', notes),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/groups', { name: name.value, environment: env.value, notes: notes.value.trim() });
      if (!message) route();
      return message;
    },
  });
}

function editGroupDialog(g) {
  const env = envSelect(g.environment || 'prod');
  const notes = h('textarea', { class: 'input', rows: '2', placeholder: 'Optional description or owner notes' }, g.notes || '');
  openDialog({
    title: 'Edit ' + g.name + ' settings',
    submitLabel: 'Save',
    body: [
      field('Environment', env),
      field('Notes (optional)', notes),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/groups/' + g.id, { environment: env.value, notes: notes.value.trim() });
      if (!message) route();
      return message;
    },
  });
}

function renameGroupDialog(g) {
  const name = input({ type: 'text', value: g.name, autocapitalize: 'none', spellcheck: 'false', required: '' });
  openDialog({
    title: 'Rename ' + g.name,
    submitLabel: 'Rename',
    body: [field('New name', name)],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/groups/' + g.id + '/rename', { name: name.value });
      if (!message) route();
      return message;
    },
  });
}

function deleteGroupDialog(g) {
  openDialog({
    title: 'Delete ' + g.name + '?',
    submitLabel: 'Delete',
    danger: true,
    body: [h('p', {}, 'The group and its variables are removed. The ' + g.hosts.length + ' hosts in it are not touched.')],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/groups/' + g.id + '/delete');
      if (!message) route();
      return message;
    },
  });
}

// Who is in a group: tick the hosts. Several at once, saved together.
function membersDialog(g) {
  const list = h('div', { class: 'choices' }, h('div', { class: 'sub' }, 'Loading the hosts…'));
  let boxes = null; // [{id, box}] once the hosts are loaded
  const members = new Set(g.hosts.map((x) => x.id));

  api('GET', '/api/hosts').then((r) => {
    if (!r.ok) { list.replaceChildren(notice(r.data.error)); return; }
    if (r.data.hosts.length === 0) { list.replaceChildren(emptyText('There are no hosts yet.')); return; }
    boxes = r.data.hosts.map((host) => ({ id: host.id, box: h('input', { type: 'checkbox', checked: members.has(host.id) }) }));
    list.replaceChildren(...r.data.hosts.map((host, i) =>
      check(boxes[i].box, [host.name, h('span', { class: 'sub' }, host.address)])));
  });

  openDialog({
    title: 'Hosts in ' + g.name,
    submitLabel: 'Save',
    body: [list],
    onSubmit: async () => {
      if (!boxes) return 'The hosts are still loading.';
      const add = boxes.filter((b) => b.box.checked && !members.has(b.id)).map((b) => b.id);
      const remove = boxes.filter((b) => !b.box.checked && members.has(b.id)).map((b) => b.id);
      const message = await submitting('POST', '/api/groups/' + g.id + '/hosts', { add, remove });
      if (!message) route();
      return message;
    },
  });
}

// The variables of a group or a host: own overrides + inherited globals/group vars.
// An operator can read them, an admin can change them. Encrypted values are write-only.
async function varsDialog({ title, url }) {
  const rows = h('div', { class: 'vars-own-list' });
  const emptyOwn = emptyText('No local overrides or variables.');
  const inheritedBox = h('div', { class: 'vars-inherited' });
  const editable = isAdmin();

  const r = await api('GET', url);
  if (!r.ok) {
    infoDialog(title, notice(r.data.error));
    return;
  }
  const ownVars = r.data.vars || [];
  const inheritedVars = r.data.inherited || [];
  const inheritedMap = new Map(inheritedVars.map((x) => [x.key, x]));

  const currentOwnKeys = () => new Set(
    [...rows.querySelectorAll('.var-row')]
      .map((row) => row.querySelector('input[data-role="key"]').value.trim())
      .filter(Boolean)
  );

  const renderInherited = () => {
    if (inheritedVars.length === 0) {
      inheritedBox.replaceChildren();
      return;
    }
    const ownKeys = currentOwnKeys();
    inheritedBox.replaceChildren(
      h('div', { class: 'vars-section-head' }, h('h3', {}, 'Inherited')),
      h('table', { class: 'vars-inherited-table' },
        h('thead', {}, h('tr', {}, th('Key'), th('Value'), th('From'), editable ? th('', 'col-act') : null)),
        h('tbody', {}, inheritedVars.map((item) => {
          const isOverridden = ownKeys.has(item.key);
          const sourceLabel = item.source === 'global' ? 'Global' : (item.source_name || item.source);
          return h('tr', { class: isOverridden ? 'static var-overridden' : 'static' },
            h('td', { class: 'mono name' }, item.key, isOverridden ? h('span', { class: 'tag' }, 'Overridden') : null),
            h('td', { class: 'wrap' }, item.is_secret
              ? h('span', { class: 'tag tag-secret' }, icon(ICON_SECRETS), 'Encrypted')
              : h('span', { class: 'mono' }, item.value === '' ? h('span', { class: 'sub' }, '—') : item.value)),
            h('td', {}, h('span', { class: 'tag' }, sourceLabel)),
            editable ? h('td', { class: 'col-act' },
              isOverridden
                ? h('span', { class: 'sub' }, 'Active')
                : button('Override', 'btn btn-small', () => {
                    const row = addRow(item.key, item.is_secret ? '' : item.value, !!item.is_secret, false, !!item.is_secret);
                    const valEl = row.querySelector('input[data-role="value"]');
                    if (valEl) valEl.focus();
                  })) : null);
        }))));
  };

  const updateRowBadges = () => {
    for (const row of rows.querySelectorAll('.var-row')) {
      const kEl = row.querySelector('input[data-role="key"]');
      const ov = row.querySelector('.var-override-tag');
      if (ov) ov.hidden = !inheritedMap.has(kEl.value.trim());
    }
    if (emptyOwn.parentNode) emptyOwn.hidden = rows.querySelectorAll('.var-row').length > 0;
  };

  const addRow = (key, value, isSecret = false, keepSecret = false, lockedSecret = false) => {
    const parentItem = inheritedMap.get(key.trim());
    const forceSecret = lockedSecret || !!keepSecret || (parentItem && parentItem.is_secret);
    const effectiveSecret = isSecret || forceSecret;

    const keyInput = input({
      type: 'text', value: key, placeholder: 'name', autocapitalize: 'none', spellcheck: 'false',
      disabled: editable ? null : '', 'data-role': 'key',
    });
    const valInput = input({
      type: effectiveSecret ? 'password' : 'text',
      value: effectiveSecret ? '' : value,
      placeholder: effectiveSecret ? (keepSecret ? 'Encrypted (leave blank to keep)' : 'Enter new secret value') : 'value',
      autocomplete: effectiveSecret ? 'new-password' : 'off',
      spellcheck: 'false',
      disabled: editable ? null : '',
      'data-role': 'value',
    });
    const overrideTag = h('span', { class: 'tag var-override-tag', hidden: !parentItem }, 'Override');
    const row = h('div', {
      class: 'var-row' + (effectiveSecret ? ' is-secret' : ''),
      'data-secret': effectiveSecret ? '1' : '0',
      'data-keep': keepSecret ? '1' : '0',
      'data-locked': forceSecret ? '1' : '0',
    });

    const lockBtn = h('button', {
      type: 'button',
      class: 'btn-icon var-lock-btn' + (effectiveSecret ? ' active' : ''),
      title: forceSecret
        ? 'Encrypted (one-way: replace value or remove row)'
        : (effectiveSecret ? 'Encrypted with ansible-vault (click to make plain)' : 'Plain text (click to encrypt with ansible-vault)'),
      'aria-pressed': effectiveSecret ? 'true' : 'false',
      disabled: (!editable || forceSecret) ? '' : null,
    }, icon(ICON_SECRETS));

    const applySecretState = (next, locked) => {
      row.dataset.secret = next ? '1' : '0';
      row.dataset.locked = locked ? '1' : '0';
      row.classList.toggle('is-secret', next);
      lockBtn.classList.toggle('active', next);
      lockBtn.setAttribute('aria-pressed', next ? 'true' : 'false');
      lockBtn.disabled = !editable || locked;
      lockBtn.title = locked
        ? 'Encrypted (one-way: replace value or remove row)'
        : (next ? 'Encrypted with ansible-vault (click to make plain)' : 'Plain text (click to encrypt with ansible-vault)');
      if (next) {
        valInput.type = 'password';
        valInput.autocomplete = 'new-password';
        valInput.placeholder = row.dataset.keep === '1' ? 'Encrypted (leave blank to keep)' : 'Enter new secret value';
      } else {
        valInput.type = 'text';
        valInput.autocomplete = 'off';
        valInput.placeholder = 'value';
        row.dataset.keep = '0';
      }
    };

    lockBtn.addEventListener('click', () => {
      if (!editable || row.dataset.locked === '1') return;
      row.dataset.keep = '0';
      applySecretState(row.dataset.secret !== '1', false);
    });

    valInput.addEventListener('input', () => {
      if (row.dataset.keep === '1' && valInput.value !== '') {
        row.dataset.keep = '0';
      } else if (keepSecret && effectiveSecret && valInput.value === '' && row.dataset.secret === '1') {
        row.dataset.keep = '1';
      }
    });

    keyInput.addEventListener('input', () => {
      const parent = inheritedMap.get(keyInput.value.trim());
      if (parent && parent.is_secret) {
        applySecretState(true, true);
      } else if (!keepSecret) {
        applySecretState(row.dataset.secret === '1', false);
      }
      updateRowBadges();
      renderInherited();
    });

    const rmBtn = editable ? iconOnly('Remove this variable', ICON_CLOSE, () => {
      row.remove();
      updateRowBadges();
      renderInherited();
    }) : null;

    row.append(
      h('div', { class: 'var-key-wrap' }, keyInput, overrideTag),
      valInput,
      lockBtn,
      rmBtn || h('span'));
    rows.append(row);
    updateRowBadges();
    renderInherited();
    return row;
  };

  ownVars.forEach((v) => addRow(v.key, v.value, !!v.is_secret, !!v.is_secret, !!v.is_secret));
  if (ownVars.length === 0 && !editable) rows.append(emptyOwn);
  renderInherited();

  openDialog({
    title,
    submitLabel: editable ? 'Save' : '',
    wide: true,
    body: [
      rows,
      editable ? button([icon(ICON_PLUS), 'Add a variable'], 'btn btn-small add-var', () => addRow('', '', false, false)) : null,
      inheritedBox,
    ],
    onSubmit: async () => {
      const vars = [...rows.querySelectorAll('.var-row')]
        .map((row) => {
          const k = row.querySelector('input[data-role="key"]').value.trim();
          const vEl = row.querySelector('input[data-role="value"]');
          const isSecret = row.dataset.secret === '1';
          const keepSecret = isSecret && row.dataset.keep === '1' && vEl.value === '';
          return { key: k, value: vEl.value, is_secret: isSecret, keep_secret: keepSecret };
        })
        .filter((v) => v.key !== '' || v.value !== '' || v.keep_secret);
      const message = await submitting('POST', url, { vars });
      if (!message) route();
      return message;
    },
  });
}

// Ping with Ansible: the dashboard's own SSH check proves that it can log in;
// this proves that Ansible can, which is what configuring a host needs.
function pingDialog(label, target) {
  const result = h('div', {}, h('div', { class: 'sub' }, 'Running ansible…'));
  openDialog({ title: 'Ping with Ansible: ' + label, submitLabel: '', wide: true, body: [result] });
  api('POST', '/api/ansible/ping', target).then((r) => {
    if (!r.ok) {
      setContent(result, problem(r.data), ranBlock(r.data.commands));
      return;
    }
    setContent(result,
      r.data.results.length === 0
        ? emptyText('Nothing answered: the group has no hosts.')
        : h('table', {},
          h('thead', {}, h('tr', {}, th('Host'), th('Result'), th('Message'))),
          h('tbody', {}, r.data.results.map((x) => h('tr', {},
            h('td', { class: 'name' }, x.host),
            h('td', {}, h('span', { class: STATUS_CLASS[x.status] || '' }, x.status === 'ok' ? 'pong' : x.status)),
            h('td', { class: 'wrap' }, x.hint || x.message, x.hint ? h('details', { class: 'raw' }, h('summary', {}, 'What Ansible said'), h('pre', { class: 'log log-short' }, x.message)) : null))))),
      ranBlock(r.data.commands));
  });
}

const STATUS_CLASS = { ok: 'st-ok', changed: 'st-changed', failed: 'st-failed', unreachable: 'st-unreachable' };

// A problem from the server: the sentence, and the tool's own text folded under it.
function problem(data) {
  return h('div', { class: 'notice' },
    h('div', {}, data.error),
    data.detail ? h('details', { class: 'raw' }, h('summary', {}, 'What the tool said'), h('pre', { class: 'log log-short' }, data.detail)) : null);
}

// Facts: everything Ansible knows about a host, with a search box.
function factsDialog(host) {
  const body = h('div', {}, h('div', { class: 'sub' }, 'Asking ansible…'));
  openDialog({ title: 'Ansible facts of ' + host.name, submitLabel: '', wide: true, body: [body] });
  api('POST', '/api/ansible/facts', { host_id: host.id }).then((r) => {
    if (!r.ok) {
      setContent(body, problem(r.data), ranBlock(r.data.commands));
      return;
    }
    const useful = Object.entries(r.data.useful);
    const search = input({ type: 'search', placeholder: 'Search the facts, such as ipv4 or kernel', spellcheck: 'false' });
    const table = h('tbody');
    const count = h('div', { class: 'sub' });
    const draw = () => {
      const q = search.value.trim().toLowerCase();
      const hits = r.data.facts.filter(([k, v]) => !q || k.toLowerCase().includes(q) || v.toLowerCase().includes(q));
      table.replaceChildren(...hits.slice(0, 200).map(([k, v]) => h('tr', {}, h('td', { class: 'mono' }, k), h('td', { class: 'mono wrap' }, v))));
      count.textContent = hits.length > 200 ? 'Showing 200 of ' + hits.length + '. Search to narrow it down.' : hits.length + ' facts';
    };
    search.addEventListener('input', draw);
    draw();
    setContent(body,
      useful.length ? h('dl', { class: 'facts' }, useful.map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])) : null,
      h('h3', {}, 'All facts'), search, count,
      h('table', {}, h('thead', {}, h('tr', {}, th('Fact'), th('Value'))), table),
      ranBlock(r.data.commands));
  });
}

// Generated Ansible and Terraform code page (admin-only, OD-43).
// Read-only: files are regenerated from the database before every run.
async function codePage(container) {
  const r = await api('GET', '/api/code');
  if (!r.ok) {
    container.replaceChildren(pageHead('Code'), notice(r.data.error));
    return;
  }
  const files = (r.data.files || []).slice().sort((a, b) => a.path.localeCompare(b.path));
  const tfFiles = (r.data.terraform || []).slice().sort((a, b) => a.path.localeCompare(b.path));
  const tfTargets = (r.data.terraform_targets || []).slice();
  const tfStacks = (r.data.terraform_stacks || []).slice();
  const tfDNS = (r.data.terraform_dns || []).slice();
  const tfAWS = (r.data.terraform_aws || []).slice();

  const sections = [];
  const makeSection = (title, items, defaultOpen) => {
    const caret = icon(ICON_CHEVRON);
    caret.classList.add('code-section-caret');
    const details = h('details', { class: 'code-section', open: defaultOpen ? '' : null },
      h('summary', {},
        h('span', { class: 'code-section-title' }, caret, title),
        h('span', { class: 'code-section-meta' },
          h('span', { class: 'pill' }, items.length + (items.length === 1 ? ' file' : ' files')))),
      h('div', { class: 'code-section-body' },
        items.map((f) => h('div', { class: 'code-file' },
          h('div', { class: 'code-file-head' },
            h('h4', { class: 'mono' }, f.displayPath || f.path),
            copyButton('Copy', () => f.content)),
          h('pre', { class: 'file' }, f.content)))));
    sections.push(details);
    return details;
  };

  const core = files.filter((f) => f.path === 'ansible.cfg' || f.path === 'inventory.ini');
  const custom = files.filter((f) => f.path.startsWith('custom/'));
  const vars = files.filter((f) => f.path.startsWith('group_vars/') || f.path.startsWith('host_vars/'));
  const builtin = files.filter((f) => f.path === 'site.yml' || f.path === 'patch.yml' || f.path === 'access.yml');
  const roles = files.filter((f) => f.path.startsWith('roles/'));
  const other = files.filter((f) =>
    f.path !== 'ansible.cfg' && f.path !== 'inventory.ini' &&
    !f.path.startsWith('custom/') && !f.path.startsWith('group_vars/') && !f.path.startsWith('host_vars/') &&
    f.path !== 'site.yml' && f.path !== 'patch.yml' && f.path !== 'access.yml' && !f.path.startsWith('roles/'));

  const ansibleSections = [
    core.length && makeSection('Inventory & Config', core, true),
    custom.length && makeSection('Custom Playbooks', custom, true),
    vars.length && makeSection('Variables (group_vars & host_vars)', vars, false),
    builtin.length && makeSection('Built-in Playbooks', builtin, false),
    roles.length && makeSection('Library Roles', roles, false),
    other.length && makeSection('Other Ansible Files', other, false),
  ].filter(Boolean);

  const tfTargetSections = tfTargets.length
    ? tfTargets.map((tgt) => makeSection(
      'Terraform — ' + tgt.target_name,
      (tgt.files || []).slice().sort((a, b) => a.path.localeCompare(b.path)).map((f) => ({
        ...f,
        displayPath: 'terraform/targets/' + tgt.target_id + '/' + f.path,
      })),
      true,
    ))
    : [];
  const tfStackSections = tfStacks.length
    ? tfStacks.map((st) => makeSection(
      'Stack — ' + st.target_name,
      (st.files || []).slice().sort((a, b) => a.path.localeCompare(b.path)).map((f) => ({
        ...f,
        displayPath: 'terraform/stacks/' + st.target_id + '/' + f.path,
      })),
      false,
    ))
    : [];
  const tfDNSSections = tfDNS.length
    ? tfDNS.map((dt) => makeSection(
      'Cloudflare DNS — ' + dt.target_name,
      (dt.files || []).slice().sort((a, b) => a.path.localeCompare(b.path)).map((f) => ({
        ...f,
        displayPath: 'terraform/cloudflare/' + dt.target_id + '/' + f.path,
      })),
      false,
    ))
    : [];
  const tfAWSSections = tfAWS.length
    ? tfAWS.map((at) => makeSection(
      'AWS EC2 — ' + at.target_name,
      (at.files || []).slice().sort((a, b) => a.path.localeCompare(b.path)).map((f) => ({
        ...f,
        displayPath: 'terraform/aws/' + at.target_id + '/' + f.path,
      })),
      false,
    ))
    : [];
  const tfSection = (tfTargetSections.length || tfStackSections.length || tfDNSSections.length || tfAWSSections.length)
    ? [...tfTargetSections, ...tfStackSections, ...tfDNSSections, ...tfAWSSections]
    : (tfFiles.length
      ? [makeSection('Terraform Configuration', tfFiles.map((f) => ({ ...f, displayPath: 'terraform/' + f.path })), true)]
      : []);

  const allExpanded = () => sections.length > 0 && sections.every((s) => s.open);
  const toggleAllBtn = sections.length
    ? button('', 'btn', () => {
      const next = !allExpanded();
      sections.forEach((s) => { s.open = next; });
      syncToggleLabel();
    })
    : null;
  function syncToggleLabel() {
    if (!toggleAllBtn) return;
    toggleAllBtn.textContent = allExpanded() ? 'Collapse all' : 'Expand all';
  }
  syncToggleLabel();
  sections.forEach((s) => s.addEventListener('toggle', syncToggleLabel));

  const head = pageHead(
    'Code',
    'Generated read-only Ansible and Terraform configuration.',
    toggleAllBtn,
  );

  const ansibleDomain = h('section', { class: 'code-domain' },
    sectionHead(
      'Ansible',
      'Inventory, variables, playbooks, and roles.',
      button([icon(ICON_DOWNLOAD), 'Export Ansible (.zip)'], 'btn btn-small', () => downloadExport('/api/ansible/export', 'infra-node-ansible.zip')),
    ),
    ansibleSections.length
      ? h('div', { class: 'code-sections' }, ansibleSections)
      : emptyText('No Ansible files generated yet.'));

  const tfExportBtns = tfTargets.length > 1
    ? h('div', { class: 'toolbar' }, tfTargets.map((tgt) =>
      button([icon(ICON_DOWNLOAD), 'Export ' + tgt.target_name + ' (.zip)'], 'btn btn-small', () =>
        downloadExport('/api/terraform/export?target_id=' + tgt.target_id, 'infra-node-terraform-' + tgt.target_name + '.zip'))))
    : (tfSection.length
      ? button([icon(ICON_DOWNLOAD), 'Export Terraform (.zip)'], 'btn btn-small', () => downloadExport('/api/terraform/export', 'infra-node-terraform.zip'))
      : null);

  const tfDomain = h('section', { class: 'code-domain' },
    sectionHead(
      'Terraform',
      'Generated provider, stack, and resource HCL per target.',
      tfExportBtns,
    ),
    tfSection.length
      ? h('div', { class: 'code-sections' }, tfSection)
      : emptyText('No Terraform files generated yet. Configure a provider under Providers first.'));

  setContent(container, head, ansibleDomain, tfDomain);
}

// ----------------------------------------------------------------- profiles

// A profile is a list of roles with settings, given to a group or to a host. The
// form is drawn from the library's description of each role; the server checks
// every value again.

let libraryCache = null;

async function getLibrary() {
  if (!libraryCache) {
    const r = await api('GET', '/api/library');
    if (r.ok) libraryCache = r.data.roles;
  }
  return libraryCache || [];
}

// One setting as a form control, and how to read it back.
function paramControl(param, value, editable, secrets) {
  const disabled = editable ? null : '';
  let control;
  // A setting that holds a secret is never typed: it is chosen from the secrets on
  // the Secrets page, and what is kept is only the name (secret:name).
  if (param.secret) {
    const names = new Set(secrets || []);
    if (value && value.startsWith('secret:')) names.add(value.slice(7)); // one that was deleted since still shows
    control = h('select', { class: 'input', disabled },
      h('option', { value: '' }, 'None'),
      [...names].sort().map((n) => h('option', { value: 'secret:' + n, selected: value === 'secret:' + n }, n)));
    const hint = param.help || (names.size === 0 ? 'There are no encrypted vault entries yet: add one on the Vault page.' : 'Chosen from encrypted entries on the Vault page.');
    return { control, read: () => control.value, node: field(param.label, control, hint) };
  }
  switch (param.type) {
    case 'bool':
      control = h('input', { type: 'checkbox', checked: value === true, disabled });
      return { control, read: () => control.checked, node: check(control, param.label) };
    case 'choice':
      control = h('select', { class: 'input', disabled },
        param.choices.map((c) => h('option', { value: c, selected: c === value }, c)));
      return { control, read: () => control.value, node: field(param.label, control, param.help) };
    case 'list':
      control = h('textarea', { class: 'input', rows: '3', spellcheck: 'false', disabled });
      control.value = (value || []).join('\n');
      return { control, read: () => control.value.split('\n').map((s) => s.trim()).filter(Boolean), node: field(param.label, control, param.help) };
    default:
      control = input({ type: 'text', value: value == null ? '' : String(value), spellcheck: 'false', autocapitalize: 'none', disabled });
      return { control, read: () => control.value.trim(), node: field(param.label, control, param.help) };
  }
}

async function profileDialog({ title, url, intro, isPVE = null }) {
  const [library, current, secretList] = await Promise.all([getLibrary(), api('GET', url), isAdmin() ? api('GET', '/api/secrets') : null]);
  if (!current.ok) {
    infoDialog(title, notice(current.data.error));
    return;
  }
  const editable = isAdmin();
  const secrets = secretList && secretList.ok ? secretList.data.secrets.map((s) => s.name) : [];
  const given = new Map(current.data.roles.map((r) => [r.role, r.params || {}]));

  const sections = library.map((role) => {
    const params = given.get(role.name) || {};
    const controls = role.params.map((p) => ({ param: p, ...paramControl(p, p.key in params ? params[p.key] : p.default, editable, secrets) }));
    const box = h('input', { type: 'checkbox', checked: given.has(role.name), disabled: editable ? null : '' });
    const body = h('div', { class: 'role-params', hidden: !given.has(role.name) }, controls.map((c) => c.node));
    box.addEventListener('change', () => { body.hidden = !box.checked; });
    const node = h('div', { class: 'role-box' },
      check(box, [h('strong', {}, role.title)]),
      h('div', { class: 'sub role-desc' }, role.description),
      body);
    return { role, box, controls, node };
  });

  const generalNodes = sections.filter((s) => s.role.category !== 'proxmox').map((s) => s.node);
  const pveSections = sections.filter((s) => s.role.category === 'proxmox');
  const pveNodes = pveSections.map((s) => s.node);
  const showPVE = pveNodes.length > 0 && (isPVE !== false || pveSections.some((s) => s.box.checked));
  const pveNoteText = isPVE === true
    ? 'Proxmox VE hypervisor detected — pve_* roles are enabled. Watch guardrails before enabling ufw or docker directly on the host.'
    : isPVE === false
      ? 'Only assignable to hosts detected as Proxmox VE nodes (run Check now first if this host runs Proxmox VE).'
      : 'Proxmox VE roles apply only to groups whose members are detected as Proxmox VE nodes.';

  const inherited = current.data.inherited || [];
  openDialog({
    title,
    submitLabel: editable ? 'Save template config' : '',
    wide: true,
    body: [
      intro ? h('p', { class: 'sub' }, intro) : null,
      inherited.length
        ? notice('It also gets the roles of its groups: ' + inherited.map((g) => g.group + ' (' + g.roles.join(', ') + ')').join('; ') +
          '. What is set here is added to them, and wins where both set the same thing.')
        : null,
      generalNodes,
      showPVE
        ? [h('div', { class: 'profile-section-head' }, h('h3', {}, 'Proxmox VE'), h('div', { class: 'sub' }, pveNoteText)), pveNodes]
        : null,
    ],
    onSubmit: async () => {
      const roles = sections.filter((s) => s.box.checked).map((s) => {
        // Only what differs from the role's default is kept: a setting left alone follows the default.
        const params = {};
        for (const c of s.controls) {
          const value = c.read();
          if (JSON.stringify(value) !== JSON.stringify(c.param.default)) params[c.param.key] = value;
        }
        return { role: s.role.name, params };
      });
      const message = await submitting('POST', url, { roles });
      if (!message) route();
      return message;
    },
  });
}

const CONFIG_TEXT = {
  none: 'No template config',
  never_applied: 'Never applied',
  applied: 'Applied',
  drifted: 'Drifted',
  failed: 'Failed',
  changes_waiting: 'Changes waiting',
  invalid: 'Template config invalid',
};
const CONFIG_CLASS = { applied: 'st-ok', drifted: 'st-changed', failed: 'st-failed', invalid: 'st-failed', changes_waiting: 'st-changed', never_applied: 'sub', none: 'sub' };

// How a host's configuration is, for the Hosts table.
function configCell(host) {
  const c = host.config;
  if (!c || c.state === 'none') return h('span', { class: 'sub' }, '—');
  return h('div', { title: c.detail || null },
    h('span', { class: CONFIG_CLASS[c.state] || '' }, CONFIG_TEXT[c.state] || c.state),
    c.state === 'applied' && c.idempotent === true ? h('span', { class: 'st-ok', title: 'A second run changed nothing' }, ' ✓') : null,
    c.state === 'drifted' ? [' ', button(canOperate() ? 'Fix…' : 'Diff…', 'btn btn-small', () => profileDriftDialog(host.id, host.name, c.drift))] : null,
    h('div', { class: 'sub' }, c.roles.join(', ')));
}

function driftChangesBlock(changes) {
  const byRole = new Map();
  for (const c of (changes || [])) {
    const key = c.role || 'other';
    if (!byRole.has(key)) byRole.set(key, []);
    byRole.get(key).push(c);
  }
  return [...byRole.entries()].map(([role, list]) => h('div', { class: 'preview-role' },
    h('div', { class: 'cmd-label-plain' }, role),
    h('ul', {}, list.map((c) => h('li', {}, c.title,
      c.diff ? h('details', { class: 'raw' }, h('summary', {}, 'Show the file changes'), renderUnifiedDiff(c.diff)) : null)))));
}

function profileDriftDialog(hostID, hostName, changes) {
  let dlg = null;
  const fixBtn = canOperate()
    ? button('Fix ' + hostName + '…', 'btn btn-primary', () => { dlg.close(); applyDialog(hostName, { host_id: hostID }); })
    : null;
  dlg = openDialog({
    title: 'Template config drift on ' + hostName,
    submitLabel: '',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Files or settings on ' + hostName + ' were changed outside the dashboard. Applying its template config will put them back.'),
      driftChangesBlock(changes),
      fixBtn ? h('div', { class: 'toolbar' }, fixBtn) : null,
    ],
  });
}

async function runComplianceCheck() {
  const done = toast('Checking host compliance…');
  const r = await api('POST', '/api/compliance/check');
  done();
  if (!r.ok) {
    infoDialog('Compliance check failed', r.data.missing ? notice(r.data.error) : problem(r.data), ranBlock(r.data.commands));
    return;
  }
  const c = r.data.compliance;
  if (c.drifted.length === 0 && (!c.errors || c.errors.length === 0)) {
    infoDialog('Compliance check', h('p', {}, c.checked === 0
      ? 'No hosts with an applied template config to check.'
      : 'All ' + c.checked + ' checked host(s) match their template configs.'), ranBlock(r.data.commands));
  }
  route();
}

// Preview: what would change, host by host, in plain words. The same for the
// profiles, for updating packages, for access and for a custom playbook; opts says
// which: path (what to ask, /api/configure by default), request (more fields of
// the question) and onApply (what the "Apply these changes" button does).
function previewDialog(label, target, role, opts = {}) {
  const path = opts.path || '/api/configure';
  const result = h('div', {}, h('div', { class: 'sub' }, opts.loadingText || 'Asking Ansible for a dry run. This takes a moment: it logs in to each host and checks every task…'));
  const dlg = openDialog({ title: 'Preview: ' + label, submitLabel: '', wide: true, body: [result] });
  api('POST', path, { mode: 'preview', ...(role ? { role } : {}), ...target, ...(opts.request || {}) }).then((r) => {
    if (!r.ok) {
      setContent(result,
        r.data.missing ? notice(r.data.error) : problem(r.data),
        leftOut(r.data.skipped, r.data.notes),
        ranBlock(r.data.commands));
      return;
    }
    const withChanges = r.data.hosts.filter((x) => x.changes.length > 0).length;
    const anyReady = r.data.hosts.some((x) => !x.down && x.errors.length === 0);
    const canApply = canOperate() && (withChanges > 0 || (opts.allowApplyWhenEmpty && anyReady));
    const applyButton = canApply
      ? button(opts.applyLabel || 'Apply these changes…', 'btn btn-primary', () => { dlg.close(); (opts.onApply || (() => applyDialog(label, target, role)))(); })
      : null;
    const permalinkBtn = r.data.run_id
      ? button('View saved dry-run…', 'btn', () => openRunPermalink(r.data.run_id))
      : null;
    setContent(result,
      h('p', { class: 'sub' }, opts.note || 'Nothing was changed. This is what applying would do right now.'),
      r.data.hosts.map((host) => hostPreviewBlock(host, opts)),
      leftOut(r.data.skipped, r.data.notes),
      ranBlock(r.data.commands),
      applyButton || permalinkBtn ? h('div', { class: 'toolbar' }, applyButton, permalinkBtn) : null);
  });
}

// Hosts and roles that were left out, and why.
function leftOut(skipped, notes) {
  const items = [...(skipped || []).map((s) => s.host + ': ' + s.reason), ...(notes || []).map((n) => n.host + ': ' + n.reason)];
  return items.length ? h('div', { class: 'notice' }, h('div', {}, 'Left out:'), h('ul', {}, items.map((i) => h('li', {}, i)))) : null;
}

function hostPreviewBlock(host, opts = {}) {
  const byRole = new Map();
  for (const c of host.changes) {
    const key = c.role || 'other';
    if (!byRole.has(key)) byRole.set(key, []);
    byRole.get(key).push(c);
  }
  return h('div', { class: 'preview-host' },
    h('h3', {}, host.name, ' ', h('span', { class: 'sub' }, host.roles.join(', '))),
    host.down ? h('div', { class: 'notice' }, 'It could not be reached: ' + host.down) : null,
    host.errors.map((e) => h('div', { class: 'notice danger-box' },
      h('strong', {}, e.task), ': ', e.hint || e.message, e.hint && e.message ? h('details', { class: 'raw' }, h('summary', {}, 'What Ansible said'), h('pre', { class: 'log log-short' }, e.message)) : null)),
    host.changes.length === 0 && !host.down && host.errors.length === 0
      ? h('p', {}, h('span', { class: 'st-ok' }, '✓ '), opts.emptyText || 'Nothing to change: it is already as configured.')
      : [...byRole.entries()].map(([role, changes]) => h('div', { class: 'preview-role' },
        h('div', { class: 'cmd-label-plain' }, role),
        h('ul', {}, changes.map((c) => h('li', {}, c.title,
          c.diff ? h('details', { class: 'raw' }, h('summary', {}, c.diff_label || 'Show the file changes'), renderUnifiedDiff(c.diff)) : null))))));
}

// Rolling: how many hosts are done at a time. A run that is rolling stops at the
// first host that fails, and the hosts after it are left exactly as they were.
// allowAll: offer "All at once" (updating packages does not).
const ROLLING_CHOICES = [[0, 'All at once'], [1, 'One at a time'], [2, '2 at a time'], [3, '3 at a time'], [5, '5 at a time'], [10, '10 at a time']];

function rollingSelect(initial, allowAll) {
  const control = h('select', { class: 'input' },
    ROLLING_CHOICES.filter(([n]) => allowAll || n > 0).map(([n, text]) => h('option', { value: String(n), selected: n === initial }, text)));
  return {
    read: () => Number(control.value),
    node: field('Rolling', control, 'Hosts are done this many at a time. It stops at the first host that fails and leaves the rest untouched.'),
  };
}

// Apply: confirm, then a live log, then a recap. opts, as for previewDialog, and:
// title, blurb, submitLabel, runTitle (words for the dialogs), serial (the choice
// to start from) and allowAll (whether "All at once" is offered).
async function applyDialog(label, target, role, opts = {}) {
  const path = opts.path || '/api/configure';
  const base = { ...(role ? { role } : {}), ...target, ...(opts.request || {}) };
  const r = await api('POST', path, { mode: 'plan', ...base });
  if (!r.ok) {
    infoDialog('Apply: ' + label, notice(r.data.error));
    return;
  }
  const hosts = r.data.hosts;
  const gr = r.data.guardrails;
  const needsAck = Boolean(gr && gr.status === 'warning');
  const blocked = Boolean(gr && gr.status === 'blocked');
  const needsConfirm = hosts.length > 0 && Boolean(r.data.requires_confirm);
  const confirmTargetName = r.data.target_name || '';
  let acked = false;
  let submitBtn = null;
  const syncSubmit = () => {
    if (!submitBtn) return;
    submitBtn.disabled = blocked || (needsAck && !acked) || (confirmCtrl && !confirmCtrl.isValid());
  };
  const confirmCtrl = needsConfirm ? typedConfirmControl(
    confirmTargetName,
    'PROD GUARDRAIL · ' + (r.data.environment || 'prod').toUpperCase() + ' (' + confirmTargetName + ')',
    syncSubmit
  ) : null;
  const tagsInput = input({ placeholder: 'e.g. nginx,ssl (optional)', value: target.tags_expr || (Array.isArray(target.tags) ? target.tags.join(',') : '') });
  const limitInput = input({ placeholder: 'e.g. web-1,web-2 (optional)', value: Array.isArray(target.limit_hosts) ? target.limit_hosts.join(',') : '' });
  const readFilters = () => {
    const out = {};
    const t = tagsInput.value.trim();
    if (t) out.tags_expr = t;
    const lim = limitInput.value.split(',').map((s) => s.trim()).filter(Boolean);
    if (lim.length) out.limit_hosts = lim;
    return out;
  };
  const snapOpt = renderSnapshotOptIn(r.data.snapshot_policy, (r.data.proxmox_hosts || []).join(', '));
  const rolling = rollingSelect(opts.serial || 0, opts.allowAll !== false);
  let dlg = null;
  dlg = openDialog({
    title: opts.title || 'Apply to ' + label + '?',
    submitLabel: hosts.length && !blocked ? (opts.submitLabel || 'Apply') : '',
    wide: true,
    body: [
      hosts.length
        ? [h('p', {}, opts.blurb || 'This configures ' + hosts.length + (hosts.length === 1 ? ' host' : ' hosts') + ' now. Every task is safe to run again: a second run changes nothing.'),
          h('table', {}, h('thead', {}, h('tr', {}, th('Host'), th(opts.rolesHead || 'Roles'))),
            h('tbody', {}, hosts.map((x) => h('tr', {}, h('td', { class: 'name' }, x.name), h('td', {}, x.roles.join(', '))))))]
        : emptyText('There is nothing to configure.'),
      gr ? renderGuardrailsBox(gr, needsAck ? (v) => { acked = v; syncSubmit(); } : null) : null,
      confirmCtrl ? confirmCtrl.node : null,
      hosts.length ? snapOpt.node : null,
      hosts.length && opts.rolling !== false && hosts.length > 1 ? rolling.node : null,
      hosts.length ? h('details', { class: 'raw' },
        h('summary', {}, 'Targeted execution (--tags & --limit)'),
        h('div', { class: 'grid-2' },
          field('Tags (--tags)', tagsInput, 'Comma-separated Ansible tags.'),
          field('Host limit (--limit)', limitInput, 'Comma-separated subset of hosts.')),
        h('div', { class: 'bar' },
          button('Dry Run (--check --diff)', () => {
            const filters = readFilters();
            dlg.close();
            previewDialog(label, { ...target, ...filters }, role, opts);
          }))) : null,
      leftOut(r.data.skipped, r.data.notes),
      r.data.commands ? h('div', { class: 'cmd' }, h('div', { class: 'cmd-label' }, 'Will run'), cmdBlock(r.data.commands[1])) : null,
      opts.extra ? opts.extra(() => dlg.close()) : null,
    ],
    onSubmit: async () => {
      if (blocked) return 'Blocked by guardrails.';
      if (needsAck && !acked) return 'Tick the acknowledgement box to proceed with guardrail warnings.';
      if (confirmCtrl && !confirmCtrl.isValid()) return 'Type ' + confirmTargetName + ' to confirm.';
      const snapVal = snapOpt.read();
      logDialog(opts.runTitle || 'Applying to ' + label, {
        mode: 'apply',
        ...base,
        ...readFilters(),
        ...(confirmCtrl ? { confirm_target: confirmCtrl.value() } : {}),
        ...(opts.rolling === false ? {} : { serial: hosts.length > 1 ? rolling.read() : 0 }),
        ...(snapVal !== undefined ? { take_snapshot: snapVal } : {}),
        ...(needsAck ? { acknowledged_warnings: gr.items || [] } : {}),
      }, { path });
      return null;
    },
  });
  submitBtn = dlg.querySelector('button[type="submit"]');
  syncSubmit();
}

// Update packages: always rolling, one host at a time unless a bigger number is
// chosen. It refreshes the package list and installs the pending upgrades safely
// (nothing is removed). Afterwards the hosts that need a reboot are listed, with
// the button for rebooting them one by one.
function patchDialog(label, target) {
  applyDialog(label, target, '', {
    path: '/api/patch',
    serial: 1,
    allowAll: false,
    title: 'Update the packages of ' + label + '?',
    blurb: 'This refreshes the package list and installs the pending upgrades, one host at a time by default. ' +
      'If a host fails, the hosts after it are not touched.',
    rolesHead: 'What',
    submitLabel: 'Update packages',
    runTitle: 'Updating the packages of ' + label,
    // The dry run is one click away from the confirmation, as for the profiles.
    extra: (close) => h('div', { class: 'toolbar' },
      button('Preview first…', 'btn', () => {
        close();
        previewDialog(label, target, '', {
          path: '/api/patch',
          loadingText: 'Checking pending package upgrades on each host (read-only)…',
          note: 'Simulated from each host\'s current package list (Update packages runs apt update first, so newer upgrades may appear).',
          emptyText: 'No pending package upgrades in the host\'s current package list.',
          applyLabel: 'Update packages…',
          allowApplyWhenEmpty: true,
          onApply: () => patchDialog(label, target),
        });
      })),
  });
}

// Reads a task's progress from a POST. The answer is Server-Sent Events, read by
// hand because EventSource can only GET, and a GET must never start a task.
// Events: plain lines of output, one "result" with the parsed outcome, then
// "done" or "error".
async function streamTask(path, body, onLine, onResult) {
  let resp;
  try {
    resp = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
  } catch (err) {
    return { ok: false, error: 'Cannot reach the server.' };
  }
  if (!resp.ok || !resp.body) {
    let data = null;
    try { data = await resp.json(); } catch (err) { /* not JSON */ }
    if (resp.status === 401) sessionEnded();
    return { ok: false, error: (data && data.error) || 'Request failed (HTTP ' + resp.status + ').' };
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let outcome = { ok: false, error: 'The connection closed before the task finished.' };
  for (;;) {
    let chunk;
    try { chunk = await reader.read(); } catch (err) { break; }
    if (chunk.done) break;
    buffer += decoder.decode(chunk.value, { stream: true });
    let end;
    while ((end = buffer.indexOf('\n\n')) >= 0) {
      const frame = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      let event = 'message';
      const data = [];
      for (const line of frame.split('\n')) {
        if (line.startsWith('event: ')) event = line.slice(7);
        else if (line.startsWith('data: ')) data.push(line.slice(6));
      }
      const text = data.join('\n');
      if (event === 'done') outcome = { ok: true };
      else if (event === 'error') outcome = { ok: false, error: text };
      else if (event === 'result') {
        try { onResult(JSON.parse(text)); } catch (err) { /* a broken result is not worth stopping for */ }
      } else onLine(text);
    }
  }
  return outcome;
}

// Convenience wrapper over streamTask for callers that pass only (path, body, onLine)
// and read { result, error } from the returned promise (dns.js, stacks.js).
async function apiStream(path, body, onLine) {
  let result = null;
  const outcome = await streamTask(path, body,
    (line) => { if (onLine) onLine(line + '\n'); },
    (data) => { result = data; });
  return outcome.ok ? { result } : { result, error: outcome.error };
}

// The window of a run: the live log, and under it the recap. Closing it does not
// stop the run on the server.
// opts: path (what to post to, /api/configure by default), recap (draws the
// result; runRecap by default) and failed (says whether the result has a failure).
function logDialog(title, request, opts = {}) {
  const path = opts.path || '/api/configure';
  const recap = opts.recap || runRecap;
  const hadFailures = opts.failed || ((a) => a.hosts.some((x) => !x.ok && !x.not_reached));
  const status = h('div', { class: 'log-status' }, h('span', { class: 'sub' }, 'Running…'));
  const log = h('pre', { class: 'log' });
  const result = h('div');
  openDialog({ title, submitLabel: '', wide: true, body: [status, log, result] });

  (async () => {
    let answer = null;
    const outcome = await streamTask(path, request,
      (line) => {
        const atBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
        log.append(line + '\n');
        if (atBottom) log.scrollTop = log.scrollHeight;
      },
      (data) => { answer = data; });

    if (answer) setContent(result, recap(answer, request, path));
    const failed = answer && hadFailures(answer);
    if (!outcome.ok) status.replaceChildren(h('span', { class: 'st-failed' }, outcome.error));
    else status.replaceChildren(h('span', { class: failed ? 'st-failed' : 'st-ok' }, failed ? 'Finished, with failures.' : 'Finished.'));
    route();
  })();
}

// "Reboot one by one" for hosts that need it (the names come from the answer of an
// update): the hosts are found by name, and the order is the order of the list.
async function rebootOneByOneDialog(names) {
  const r = await api('GET', '/api/hosts');
  if (!r.ok) {
    infoDialog('Reboot one by one', notice(r.data.error));
    return;
  }
  const byName = new Map(r.data.hosts.map((x) => [x.name, x]));
  const hosts = names.map((n) => byName.get(n)).filter(Boolean);
  const hasProd = hosts.some((x) => (x.environment || 'prod') === 'prod');
  const expectedConfirm = hosts.length === 1 ? hosts[0].name : 'reboot';
  let submitBtn = null;
  const confirmCtrl = hosts.length && hasProd ? typedConfirmControl(
    expectedConfirm,
    'PROD GUARDRAIL · Rebooting ' + hosts.length + (hosts.length === 1 ? ' host' : ' hosts'),
    () => { if (submitBtn) submitBtn.disabled = !confirmCtrl.isValid(); }
  ) : null;
  const dlg = openDialog({
    title: 'Reboot ' + hosts.length + (hosts.length === 1 ? ' host' : ' hosts') + ' one by one?',
    submitLabel: hosts.length ? 'Reboot one by one' : '',
    danger: true,
    wide: true,
    body: [
      h('p', {}, 'They are rebooted in this order, and each one must answer again before the next is touched. ' +
        'If a host does not come back, it stops there and the others are left alone.'),
      h('ol', {}, hosts.map((x) => h('li', {}, x.name, ' ', envBadge(x.environment)))),
      confirmCtrl ? confirmCtrl.node : null,
    ],
    onSubmit: async () => {
      if (confirmCtrl && !confirmCtrl.isValid()) return 'Type ' + expectedConfirm + ' to confirm.';
      logDialog('Rebooting one by one', {
        host_ids: hosts.map((x) => x.id),
        ...(confirmCtrl ? { confirm_target: confirmCtrl.value() } : {}),
      }, { path: '/api/patch/reboot', recap: rebootRecap, failed: (a) => a.steps.some((s) => !s.ok) });
      return null;
    },
  });
  submitBtn = dlg.querySelector('button[type="submit"]');
  if (submitBtn && confirmCtrl) submitBtn.disabled = true;
}

function rebootRecap(answer) {
  const left = answer.not_rebooted || [];
  return [
    h('table', {}, h('thead', {}, h('tr', {}, th('Host'), th('Result'), th('What'))),
      h('tbody', {}, answer.steps.map((s) => h('tr', {},
        h('td', { class: 'name' }, s.name),
        h('td', {}, h('span', { class: s.ok ? 'st-ok' : 'st-failed' }, s.ok ? 'Back' : 'Failed')),
        h('td', { class: 'wrap' }, s.detail))))),
    left.length ? notice('Left alone, not rebooted: ' + left.join(', ')) : null,
  ];
}

// After an update: the hosts that now need a reboot, and the way to do it.
function rebootNeeded(answer) {
  const names = answer.reboot_needed || [];
  if (names.length === 0) return null;
  return h('div', { class: 'notice' },
    h('div', {}, names.length + (names.length === 1 ? ' host needs' : ' hosts need') + ' a reboot now: ' + names.join(', ') + '.'),
    canOperate() ? h('div', { class: 'toolbar' }, button('Reboot one by one…', 'btn btn-primary', () => rebootOneByOneDialog(names))) : null);
}

// The recap of a run, as a table, with the verdict of Check again, and the button for it.
function runRecap(answer, request, path) {
  const rows = answer.hosts.map((x) => h('tr', {},
    h('td', { class: 'name' }, x.name),
    h('td', {}, x.not_reached
      ? h('span', { class: 'sub' }, 'Not reached')
      : h('span', { class: x.ok ? 'st-ok' : 'st-failed' }, x.ok ? 'OK' : 'Failed')),
    h('td', {}, x.recap ? String(x.recap.changed) : '—'),
    h('td', { class: 'wrap' }, x.not_reached
      ? 'Left as it was: the run stopped at an earlier host.'
      : x.failure ? x.failure : (x.changed.length ? x.changed.join(', ') : 'Nothing changed'))));

  let verdict = null;
  if (answer.mode === 'check_again') {
    verdict = answer.idempotent
      ? h('div', { class: 'verdict pass' }, h('h3', {}, 'Idempotent ✓'), h('div', {}, 'A second run changed nothing.'))
      : h('div', { class: 'verdict fail' }, h('h3', {}, 'Not idempotent'),
        h('div', {}, 'These tasks changed something again:'), h('ul', {}, (answer.changed_again || []).map((t) => h('li', {}, t))));
  }
  // Check again is for the profiles: a second run of a role must change nothing.
  // Updating packages and access are not meant to be run twice for a verdict.
  const again = answer.mode === 'apply' && answer.hosts.every((x) => x.ok) && (!path || path === '/api/configure')
    ? h('div', { class: 'toolbar' }, button('Check again', 'btn', () => logDialog('Checking again', { ...request, mode: 'check_again' })),
      h('span', { class: 'sub' }, 'Runs it a second time: nothing should change.'))
    : null;
  const failedNames = (answer.hosts || []).filter((x) => !x.ok && !x.not_reached).map((x) => x.name);
  const runActions = (answer.run_id || (failedNames.length > 0 && answer.run_id))
    ? h('div', { class: 'toolbar me-gap' },
      answer.run_id ? button('Open permalink log', 'btn btn-small', () => openRunPermalink(answer.run_id)) : null,
      failedNames.length > 0 && answer.run_id
        ? button('Retry ' + failedNames.length + ' failed host(s)…', 'btn btn-small btn-primary', () => retryRunByID(answer.run_id))
        : null)
    : null;
  return [
    h('table', {}, h('thead', {}, h('tr', {}, th('Host'), th('Result'), th('Changed'), th('What'))), h('tbody', {}, rows)),
    answer.not_reached > 0
      ? notice('The run stopped at a failure. ' + answer.not_reached + (answer.not_reached === 1 ? ' host was' : ' hosts were') + ' not touched.')
      : null,
    verdict, leftOut(answer.skipped, answer.notes), rebootNeeded(answer), again, runActions,
  ];
}

// ---------------------------------------------------------------- overview

function scheduleTable(sched) {
  const jobs = (sched && sched.jobs) || [];
  return h('table', {},
    h('thead', {}, h('tr', {}, th('Check'), th('Schedule'), th('Last run'), th('Next run'), th('Status', 'col-hide'), th('', 'col-act'))),
    h('tbody', {}, jobs.map((j) => {
      const act = j.id === 'drift' && canOperate() ? button('Check now', 'btn btn-small', runDriftCheck)
        : j.id === 'compliance' && canOperate() ? button('Check now', 'btn btn-small', runComplianceCheck) : null;
      const stCls = j.status === 'ok' ? 'st-ok' : (j.status === 'failed' ? 'st-failed' : 'sub');
      return h('tr', {},
        h('td', { class: 'name' }, j.label),
        h('td', {}, j.enabled ? j.cadence : h('span', { class: 'sub' }, 'Off')),
        h('td', { class: 'num', title: j.last_run ? when(j.last_run) : null }, j.running ? 'Running…' : (j.last_run ? ago(j.last_run) : 'Never')),
        h('td', { class: 'num', title: j.next_run ? when(j.next_run) : null }, j.enabled ? until(j.next_run) : '—'),
        h('td', { class: 'col-hide' }, h('span', { class: stCls }, j.detail || j.status || '—')),
        h('td', { class: 'col-act' }, act));
    })));
}

function nextStepCard(step) {
  let btn = null;
  if (step.action) {
    if (step.fix_host && canOperate()) {
      const name = step.action.replace(/^Fix /, '');
      btn = button(step.action + '…', 'btn btn-primary', () => applyDialog(name, { host_id: step.fix_host }));
    } else if (step.page) {
      btn = h('a', { class: 'btn btn-primary', href: '#/' + step.page }, step.action);
    }
  }
  return h('div', { class: 'next-step' + (step.good ? ' good' : '') },
    h('div', { class: 'next-label' }, step.good ? 'All clear' : 'Next step'),
    h('h2', {}, step.title),
    h('p', {}, step.body),
    step.details && step.details.length
      ? h('ul', { class: 'next-details' }, step.details.map((d) => h('li', {}, d)))
      : null,
    h('div', { class: 'next-actions' }, btn));
}

async function overviewPage(container) {
  const r = await api('GET', '/api/overview');
  if (!r.ok) {
    container.replaceChildren(pageHead('Overview'), notice(r.data.error));
    return;
  }
  const o = r.data;
  const actions = [
    canOperate() && o.hosts > 0 ? button('Check compliance', 'btn', runComplianceCheck) : null,
    canOperate() && o.proxmox_configured ? button('Check Proxmox drift', 'btn', runDriftCheck) : null,
  ];

  const snoozeMap = new Map((o.snoozes || []).map((sn) => [sn.kind + ':' + sn.target_key, sn]));
  const snoozeBadge = (sn) => sn ? h('div', { class: 'sub' },
    h('span', { class: 'tag', title: 'Alert snoozed until ' + when(sn.expires_at) }, 'Snoozed until ' + when(sn.expires_at) + ' (' + sn.snoozed_by + ')'),
    ' Reason: ', sn.reason) : null;
  const snoozeBtn = (kind, key, tid, sn) => sn
    ? button('Unsnooze', 'btn btn-small', async () => {
      const dr = await api('DELETE', '/api/drift/snooze?id=' + sn.id);
      if (!dr.ok) infoDialog('Unsnooze drift', notice(dr.data.error));
      else route();
    })
    : button('Snooze…', 'btn btn-small', () => snoozeDriftDialog(kind, key, tid));

  const driftRows = [
    ...(o.profile_drift || []).map((d) => {
      const sn = snoozeMap.get('ansible:' + d.host_name);
      return h('tr', {},
        h('td', { class: 'name' }, h('a', { href: '#/hosts' }, d.host_name), ' ', h('span', { class: 'tag tag-warn' }, 'template config'), snoozeBadge(sn)),
        h('td', {}, driftChangesBlock(d.changes)),
        h('td', { class: 'col-act' }, h('div', { class: 'col-act-group' },
          canOperate() ? snoozeBtn('ansible', d.host_name, d.host_id, sn) : null,
          canOperate()
            ? button('Fix…', 'btn btn-primary btn-small', () => applyDialog(d.host_name, { host_id: d.host_id }))
            : button('Diff…', 'btn btn-small', () => profileDriftDialog(d.host_id, d.host_name, d.changes)))));
    }),
    ...(o.machine_drift || []).map((d) => {
      const sn = snoozeMap.get('terraform:' + d.machine);
      return h('tr', {},
        h('td', { class: 'name' }, h('a', { href: '#/machines' }, d.machine), ' ', h('span', { class: 'tag tag-warn' }, 'proxmox'), snoozeBadge(sn)),
        h('td', {}, d.sentence),
        h('td', { class: 'col-act' }, h('div', { class: 'col-act-group' },
          canOperate() ? snoozeBtn('terraform', d.machine, d.target_id || 0, sn) : null,
          isAdmin()
            ? button('Put it back…', 'btn btn-small', () => reviewTerraformDialog())
            : h('a', { class: 'btn btn-small', href: '#/machines' }, 'Machines'))));
    }),
  ];

  container.replaceChildren(...[
    pageHead('Overview', 'Fleet health, drift, and scheduled checks.', ...actions),
    h('div', { class: 'stats' },
      stat(o.hosts ? (o.online + ' / ' + o.hosts) : '0', 'Hosts online', o.hosts === 0 ? '' : (o.online === o.hosts ? 'ok' : 'bad')),
      stat(String(o.config_failed), 'Failing', o.config_failed ? 'bad' : 'ok'),
      stat(String(o.config_drifted), 'Template drift', o.config_drifted ? 'warn' : 'ok'),
      stat(String(o.machines_drifted), 'Proxmox drift', o.machines_drifted ? 'warn' : 'ok'),
      stat(String(o.with_updates), 'Updates', o.with_updates ? 'warn' : 'ok'),
      stat(String(o.need_reboot), 'Reboot needed', o.need_reboot ? 'warn' : 'ok')),
    nextStepCard(o.next_step),
    driftRows.length > 0 ? sectionHead('Drift', 'Changes detected outside the dashboard.') : null,
    driftRows.length > 0 ? h('table', {},
      h('thead', {}, h('tr', {}, th('Target'), th('What changed'), th('', 'col-act'))),
      h('tbody', {}, driftRows)) : null,
    o.attention.length > 0 ? sectionHead('Needs attention') : null,
    o.attention.length > 0 ? h('table', {},
      h('thead', {}, h('tr', {}, th('Host'), th('What'))),
      h('tbody', {}, o.attention.map((a) => h('tr', {},
        h('td', { class: 'name' }, h('a', { href: '#/hosts' }, a.name)),
        h('td', {}, a.issues.map((issue) => h('div', {}, issue))))))) : null,
    sectionHead('Scheduled checks', 'Background health, drift, and compliance jobs' + (isAdmin() ? '.' : ' (fleet-wide).'),
      isAdmin() ? h('a', { class: 'btn btn-small', href: '#/settings' }, 'Settings') : null),
    scheduleTable(o.schedule),
    ...(isAdmin()
      ? [
        sectionHead('Recent activity', 'Latest configuration, Terraform, and compliance runs.',
          h('a', { href: '#/audit' }, 'Audit log →')),
        o.last_runs.length === 0
          ? emptyText('No runs recorded yet.')
          : h('table', {},
            h('thead', {}, h('tr', {}, th('When'), th('What'), th('Target'), th('Result'), th('Detail', 'col-hide'))),
            h('tbody', {}, o.last_runs.map((ev) => h('tr', {},
              h('td', { class: 'num sub', title: when(ev.at) }, ago(ev.at)),
              h('td', {}, ACTION_TEXT[ev.action] || ev.action),
              h('td', { class: 'name' }, ev.target || '—'),
              h('td', {}, h('span', { class: RESULT_CLASS[ev.result] || '' }, ev.result)),
              h('td', { class: 'col-hide sub wrap' }, ev.detail || '—'))))),
      ]
      : []),
  ].filter(Boolean));
}

function snoozeDriftDialog(kind, targetKey, targetID) {
  const duration = h('select', { class: 'input' },
    h('option', { value: '24', selected: '' }, '24 hours'),
    h('option', { value: '168' }, '7 days'));
  const reason = h('textarea', {
    class: 'input',
    rows: '2',
    required: '',
    placeholder: 'Why is this drift expected or intentionally deferred?',
  });
  openDialog({
    title: 'Snooze ' + kind + ' drift alerts for ' + targetKey,
    submitLabel: 'Snooze alerts',
    body: [
      h('p', { class: 'sub' }, 'Suppresses repeat Telegram alerts for this target while keeping it visible on Overview.'),
      field('Snooze duration', duration),
      field('Reason (required)', reason),
    ],
    onSubmit: async () => {
      if (!reason.value.trim()) return 'Enter a reason for snoozing this drift.';
      const message = await submitting('POST', '/api/drift/snooze', {
        kind,
        target_key: targetKey,
        target_id: targetID || 0,
        hours: Number(duration.value),
        reason: reason.value.trim(),
      });
      if (!message) route();
      return message;
    },
  });
}

function trustKeyDialog(host) {
  openDialog({
    title: 'Trust the new key of ' + host.name + '?',
    submitLabel: 'Trust the new key',
    danger: true,
    body: [
      h('p', {}, 'The host shows a different SSH key than the one the dashboard saved. If you reinstalled the machine, that is expected. ' +
        'If you did not, somebody may be pretending to be it: do not trust it.'),
      h('dl', { class: 'facts' },
        h('dt', {}, 'Saved key'), h('dd', { class: 'mono' }, host.host_key_fp || '—'),
        h('dt', {}, 'Key it shows now'), h('dd', { class: 'mono' }, host.presented_fp)),
      h('p', { class: 'sub' }, 'A reinstalled machine has also lost the dashboard\'s login key. After trusting, use Edit and give its password to install the key again.'),
    ],
    onSubmit: async () => {
      const r = await api('POST', '/api/hosts/' + host.id + '/trust-key', { fingerprint: host.presented_fp });
      if (!r.ok) return r.data.error;
      route();
      return null;
    },
  });
}

function removeHostDialog(host) {
  const takeKey = h('input', { type: 'checkbox', checked: true });
  openDialog({
    title: 'Remove ' + host.name + '?',
    submitLabel: 'Remove',
    danger: true,
    busyLabel: 'Removing…',
    body: [
      h('p', {}, 'The dashboard forgets this host. The machine itself is not touched.'),
      check(takeKey, 'Also take the key off the host'),
      h('p', { class: 'hint' }, 'Removes the dashboard\'s key from its authorized_keys' +
        (host.sudo_ok ? ', and the sudo rule the dashboard wrote, if it wrote one' : '') +
        '. If the host cannot be reached, untick this to remove it from the dashboard only.'),
    ],
    onSubmit: async () => {
      const r = await api('POST', '/api/hosts/' + host.id + '/remove', { remove_key: takeKey.checked });
      if (!r.ok) return r.data.error;
      route();
      return null;
    },
  });
}

function formatStorageLine(s) {
  const caps = [s.type];
  if (s.thin) caps.push('thin');
  if (s.snapshottable) caps.push('snapshots');
  if (s.shared) caps.push('shared');
  if (s.content && s.content.length) caps.push(s.content.join(','));
  const detail = caps.filter(Boolean).join(' · ');
  return s.node + ': ' + s.name + (detail ? ' (' + detail + ')' : '');
}

function renderDiscovery(d) {
  if (!d || !d.checked_at) return null;
  const nodes = (d.nodes || []).map((n) => n.name + (n.status ? ' (' + n.status + ')' : ''));
  const pools = (d.pools || []).map((p) => p.poolid + (p.comment ? ' — ' + p.comment : ''));
  const storages = (d.storages || []).map(formatStorageLine);
  const vmStorages = (d.vm_storages || []).map(formatStorageLine);
  const bridges = (d.bridges || []).map((b) => {
    const hints = [];
    if (b.cidr) hints.push(b.cidr);
    if (b.vlan_aware) hints.push('VLAN-aware');
    if (b.ports) hints.push('ports: ' + b.ports);
    return b.node + ': ' + b.name + (hints.length ? ' — ' + hints.join(' · ') : '');
  });
  const templates = (d.templates || []).map((t) => t.node + ': ' + t.volid);
  const vmTemplates = (d.vm_templates || []).map((t) => t.node + ': ' + t.vmid + (t.name ? ' (' + t.name + ')' : ''));
  const cloudImages = (d.cloud_images || []).map((c) => c.node + ': ' + c.volid);
  const snippets = (d.snippets || []).map((s) => s.node + ': ' + s.volid);
  return h('div', { class: 'me-gap' },
    factRows([
      ['Proxmox VE', d.version || '—'],
      ['Checked', when(d.checked_at)],
      ['Next available VMID', d.next_vmid ? String(d.next_vmid) : '—'],
      ['Nodes', nodes.length ? nodes.join(', ') : 'None found'],
      ['Resource pools', pools.length ? pools.join(', ') : 'None found'],
      ['LXC storages (rootdir)', storages.length ? storages.map((s) => h('div', {}, s)) : 'None with rootdir content'],
      ['VM storages (images)', vmStorages.length ? vmStorages.map((s) => h('div', {}, s)) : 'None with images content'],
      ['Network bridges', bridges.length ? bridges.map((b) => h('div', {}, b)) : 'None found'],
      ['LXC templates', templates.length ? templates.map((t) => h('div', { class: 'mono' }, t)) : 'None found (download a container template in Proxmox)'],
      ['VM templates (QEMU)', vmTemplates.length ? vmTemplates.map((t) => h('div', { class: 'mono' }, t)) : 'None found (convert a VM to template in Proxmox)'],
      ['Cloud images', cloudImages.length ? cloudImages.map((c) => h('div', { class: 'mono' }, c)) : 'None found in import/iso storage'],
      ['Cloud-init snippets', snippets.length ? snippets.map((s) => h('div', { class: 'mono' }, s)) : 'None found in snippets storage'],
    ]));
}

function summarizeDefaults(def) {
  if (!def) return [];
  const parts = [];
  if (def.naming_prefix) parts.push('prefix ' + def.naming_prefix);
  if (def.default_pool_id) parts.push('pool ' + def.default_pool_id);
  if (def.default_storage) parts.push('LXC ' + def.default_storage);
  if (def.default_vm_storage) parts.push('VM ' + def.default_vm_storage);
  if (def.default_bridge) parts.push('bridge ' + def.default_bridge);
  if (def.default_ssh_user) parts.push('ssh ' + def.default_ssh_user);
  if (def.default_dns) parts.push('DNS ' + def.default_dns);
  if (def.default_tags) parts.push('tags ' + def.default_tags);
  return parts;
}

function proxmoxTargetDialog(existing, onSaved) {
  const isEdit = Boolean(existing);
  const name = input({ type: 'text', value: existing ? existing.name : '', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'homelab-pve' });
  const endpoint = input({ type: 'url', value: existing ? existing.endpoint : '', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'https://192.168.1.10:8006' });
  const tokenID = input({ type: 'text', value: existing ? existing.token_id : '', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'terraform@pve!infra' });
  const tokenSecret = input({ type: 'password', autocomplete: 'new-password', placeholder: existing && existing.has_secret ? 'Saved — leave empty to keep it' : 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' });
  const insecure = h('input', { type: 'checkbox', checked: Boolean(existing && existing.insecure) });
  const isDefault = h('input', { type: 'checkbox', checked: existing ? Boolean(existing.is_default) : true });
  const testOut = h('div');

  const testBtn = button('Test connection', 'btn', async () => {
    testBtn.disabled = true;
    testBtn.textContent = 'Testing…';
    testOut.replaceChildren();
    const url = isEdit ? '/api/proxmox/targets/' + existing.id + '/test' : '/api/proxmox/test';
    const res = await api('POST', url, {
      endpoint: endpoint.value, token_id: tokenID.value, token_secret: tokenSecret.value, insecure: insecure.checked,
    });
    testBtn.disabled = false;
    testBtn.textContent = 'Test connection';
    if (!res.ok) {
      testOut.replaceChildren(notice(res.data.error));
      return;
    }
    const d = res.data.discovery || {};
    testOut.replaceChildren(h('div', { class: 'notice ok-box' },
      'Connected to Proxmox VE ' + (d.version || '') + ': ' +
      (d.nodes || []).length + ' node(s), ' +
      (d.pools || []).length + ' pool(s), ' +
      (d.templates || []).length + ' LXC template(s).'));
  });

  openDialog({
    title: isEdit ? 'Edit Proxmox target: ' + existing.name : 'Add Proxmox target',
    submitLabel: isEdit ? 'Save target' : 'Add target',
    busyLabel: 'Saving…',
    wide: true,
    body: [
      field('Target name', name, 'Short lowercase identifier (for example homelab-pve or lab-kampus).'),
      field('Endpoint', endpoint, 'The URL of the Proxmox web/API server, usually port 8006.'),
      field('API token ID', tokenID, 'Format: user@realm!tokenname (with permissions to manage containers, VMs, pools, and storage).'),
      field('API token secret', tokenSecret, 'Write-only: stored in secrets/proxmox-<id>.tfvars.json (mode 0600) and never shown again.'),
      check(insecure, 'Allow self-signed TLS certificate'),
      check(isDefault, 'Default Proxmox target for new machines'),
      h('div', { class: 'toolbar' }, testBtn),
      testOut,
    ],
    onSubmit: async () => {
      const payload = {
        name: name.value.trim(),
        endpoint: endpoint.value.trim(),
        token_id: tokenID.value.trim(),
        token_secret: tokenSecret.value.trim(),
        insecure: insecure.checked,
        is_default: isDefault.checked,
      };
      const url = isEdit ? '/api/proxmox/targets/' + existing.id : '/api/proxmox/targets';
      const msg = await submitting('POST', url, payload);
      if (msg) return msg;
      if (onSaved) onSaved();
      return null;
    },
  });
}

function proxmoxTargetDefaultsDialog(target, onSaved) {
  const def = target.defaults || {};
  const d = target.discovery || {};

  const poolNames = [...new Set((d.pools || []).map((p) => p.poolid))];
  const lxcStorageNames = [...new Set((d.storages || []).map((s) => s.name))];
  const vmStorageNames = [...new Set((d.vm_storages || []).map((s) => s.name))];
  const bridgeNames = [...new Set((d.bridges || []).map((b) => b.name))];

  const comboInput = (val, placeholder, listId, options) => {
    const el = input({ type: 'text', value: val || '', placeholder, autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
    if (options.length > 0) {
      el.setAttribute('list', listId);
      const dl = h('datalist', { id: listId }, options.map((o) => h('option', { value: o })));
      return { el, wrap: h('div', {}, el, dl) };
    }
    return { el, wrap: el };
  };

  const pool = comboInput(def.default_pool_id, 'e.g. lab-pool', 'dl-pool-' + target.id, poolNames);
  const lxcStorage = comboInput(def.default_storage, 'e.g. local-lvm', 'dl-lxc-st-' + target.id, lxcStorageNames);
  const vmStorage = comboInput(def.default_vm_storage, 'e.g. local-lvm', 'dl-vm-st-' + target.id, vmStorageNames);
  const bridge = comboInput(def.default_bridge, 'e.g. vmbr0', 'dl-br-' + target.id, bridgeNames);
  const namingPrefix = input({ type: 'text', value: def.naming_prefix || '', placeholder: 'e.g. lab-', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const sshUser = input({ type: 'text', value: def.default_ssh_user || '', placeholder: 'e.g. ubuntu', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const dns = input({ type: 'text', value: def.default_dns || '', placeholder: 'e.g. 1.1.1.1, 8.8.8.8', autocomplete: 'off', spellcheck: 'false' });
  const tags = input({ type: 'text', value: def.default_tags || '', placeholder: 'e.g. lab, managed', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });

  openDialog({
    title: 'Global defaults — ' + target.name,
    submitLabel: 'Save defaults',
    busyLabel: 'Saving…',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Pre-populate new machine forms on this Proxmox target and establish naming/resource conventions.'),
      h('div', { class: 'row' },
        field('Naming prefix', namingPrefix, 'Prefills machine names (for example lab-).'),
        field('Default resource pool', pool.wrap, poolNames.length ? 'Discovered pools: ' + poolNames.join(', ') : 'Optional Proxmox pool_id.')),
      h('div', { class: 'row' },
        field('Default LXC storage (rootdir)', lxcStorage.wrap),
        field('Default VM storage (images)', vmStorage.wrap)),
      h('div', { class: 'row' },
        field('Default network bridge', bridge.wrap),
        field('Default VM SSH user', sshUser, 'Cloud-init user for VMs (for example ubuntu or debian).')),
      h('div', { class: 'row' },
        field('Default DNS servers', dns, 'Comma-separated IPv4/IPv6 addresses.'),
        field('Default tags', tags, 'Comma-separated Proxmox tags (for example lab, dev).')),
    ],
    onSubmit: async () => {
      const msg = await submitting('POST', '/api/proxmox/targets/' + target.id + '/defaults', {
        default_pool_id: pool.el.value.trim(),
        default_storage: lxcStorage.el.value.trim(),
        default_vm_storage: vmStorage.el.value.trim(),
        default_bridge: bridge.el.value.trim(),
        default_dns: dns.value.trim(),
        default_ssh_user: sshUser.value.trim(),
        naming_prefix: namingPrefix.value.trim(),
        default_tags: tags.value.trim(),
      });
      if (msg) return msg;
      if (onSaved) onSaved();
      return null;
    },
  });
}

function formatBytes(n) {
  const num = Number(n || 0);
  if (num < 1024) return num + ' B';
  if (num < 1024 * 1024) return (num / 1024).toFixed(1) + ' KB';
  return (num / (1024 * 1024)).toFixed(2) + ' MB';
}

function renderR2AndBackupsSection(r2Set, backupData, reload) {
  const r2 = r2Set || { enabled: false, endpoint: '', bucket: '', region: 'auto', prefix: 'infra-node', use_lockfile: true, has_credentials: false, backup_auto_hours: 0 };
  const backups = (backupData && backupData.backups) || [];

  const badge = h('span', { class: r2.enabled ? 'tag' : 'sub' },
    r2.enabled ? ('R2 active (' + (r2.bucket || 'bucket') + ')') : (r2.has_credentials ? 'Credentials saved (local state)' : 'Local state'));

  const enabledChk = h('input', { type: 'checkbox', checked: Boolean(r2.enabled) });
  const endpointEl = input({ type: 'url', value: r2.endpoint || '', placeholder: 'https://<account-id>.r2.cloudflarestorage.com', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const bucketEl = input({ type: 'text', value: r2.bucket || '', placeholder: 'infra-node-state', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const prefixEl = input({ type: 'text', value: r2.prefix || 'infra-node', placeholder: 'infra-node', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const regionEl = input({ type: 'text', value: r2.region || 'auto', placeholder: 'auto', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const lockfileChk = h('input', { type: 'checkbox', checked: r2.use_lockfile !== false });
  const akEl = input({ type: 'password', autocomplete: 'off', placeholder: r2.has_credentials ? '(stored write-only — paste new key pair to replace)' : 'R2 Access Key ID' });
  const skEl = input({ type: 'password', autocomplete: 'off', placeholder: r2.has_credentials ? '(stored write-only — paste new key pair to replace)' : 'R2 Secret Access Key' });
  const recipEl = input({ type: 'text', value: r2.backup_age_recipient || '', placeholder: 'age1... (optional public key for scheduled/UI off-site backups)', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const autoHoursEl = input({ type: 'number', value: String(r2.backup_auto_hours || 0), min: '0', max: '720' });

  const statusBox = h('div');

  const saveBtn = button('Save R2 & Backup settings', 'btn btn-primary', async () => {
    saveBtn.disabled = true;
    statusBox.replaceChildren();
    const payload = {
      enabled: enabledChk.checked,
      endpoint: endpointEl.value.trim(),
      bucket: bucketEl.value.trim(),
      region: regionEl.value.trim() || 'auto',
      prefix: prefixEl.value.trim() || 'infra-node',
      use_lockfile: lockfileChk.checked,
      backup_age_recipient: recipEl.value.trim(),
      backup_auto_hours: Number(autoHoursEl.value || 0),
    };
    if (akEl.value.trim() || skEl.value.trim()) {
      payload.access_key_id = akEl.value.trim();
      payload.secret_access_key = skEl.value.trim();
    }
    const res = await api('PUT', '/api/settings/r2', payload);
    saveBtn.disabled = false;
    if (!res.ok) {
      statusBox.replaceChildren(notice(res.data.error));
      return;
    }
    akEl.value = '';
    skEl.value = '';
    statusBox.replaceChildren(h('div', { class: 'notice ok-box' }, 'R2 & Backup settings saved.'));
    badge.className = res.data.enabled ? 'tag' : 'sub';
    badge.textContent = res.data.enabled ? ('R2 active (' + (res.data.bucket || 'bucket') + ')') : 'Local state';
  });

  const testBtn = button('Test R2 Connection', 'btn', async () => {
    testBtn.disabled = true;
    statusBox.replaceChildren();
    const payload = {
      endpoint: endpointEl.value.trim(),
      bucket: bucketEl.value.trim(),
      region: regionEl.value.trim() || 'auto',
      prefix: prefixEl.value.trim() || 'infra-node',
    };
    if (akEl.value.trim() || skEl.value.trim()) {
      payload.access_key_id = akEl.value.trim();
      payload.secret_access_key = skEl.value.trim();
    }
    const res = await api('POST', '/api/settings/r2/test', payload);
    testBtn.disabled = false;
    if (!res.ok) {
      statusBox.replaceChildren(notice(res.data.error));
      return;
    }
    statusBox.replaceChildren(h('div', { class: 'notice ok-box' }, res.data.message || 'R2 bucket connection verified.'));
  });

  const migrateBtn = button('Migrate Local State → R2', 'btn', () => {
    openDialog({
      title: 'Migrate Local Terraform State to Cloudflare R2?',
      submitLabel: 'Migrate workspaces',
      busyLabel: 'Migrating…',
      body: [
        h('p', {}, 'Each configured workspace (Proxmox targets, Cloudflare DNS, AWS EC2, and Custom Stacks) will save a local pre-migration state backup and run `terraform init -migrate-state -force-copy`.'),
        h('p', { class: 'note' }, 'Make sure you have enabled R2 and clicked Save first.'),
      ],
      onSubmit: async () => {
        const res = await api('POST', '/api/settings/r2/migrate', {});
        if (!res.ok) return res.data.error || 'Migration failed.';
        statusBox.replaceChildren(h('div', { class: 'notice ok-box' }, res.data.message || 'Migration complete.'));
        reload();
        return null;
      },
    });
  });

  const runBackupNow = async (passphrase) => {
    statusBox.replaceChildren();
    const res = await api('POST', '/api/backup/run', passphrase ? { passphrase } : {});
    if (!res.ok) {
      statusBox.replaceChildren(notice(res.data.error));
      return res.data.error;
    }
    statusBox.replaceChildren(h('div', { class: 'notice ok-box' }, 'Uploaded encrypted snapshot: ' + res.data.key + ' (' + formatBytes(res.data.size_bytes) + ')'));
    reload();
    return null;
  };

  const backupBtn = button('Run Off-Site Backup', 'btn', async () => {
    if (recipEl.value.trim()) {
      backupBtn.disabled = true;
      await runBackupNow('');
      backupBtn.disabled = false;
      return;
    }
    const pwEl = input({ type: 'password', autocomplete: 'new-password', placeholder: 'Minimum 12 characters', required: '' });
    openDialog({
      title: 'Encrypt & Upload Off-Site Backup to R2',
      submitLabel: 'Encrypt & Upload',
      busyLabel: 'Uploading…',
      body: [
        h('p', { class: 'sub' }, 'No Age Public Recipient is set, so this snapshot will be encrypted using a one-time scrypt passphrase (never stored on the server).'),
        field('Encryption passphrase', pwEl),
      ],
      onSubmit: async () => {
        const err = await runBackupNow(pwEl.value);
        return err || null;
      },
    });
  });

  const clearBtn = r2.has_credentials ? button('Remove R2 credentials', 'btn btn-danger', async () => {
    clearBtn.disabled = true;
    const res = await api('DELETE', '/api/settings/r2');
    clearBtn.disabled = false;
    if (!res.ok) {
      statusBox.replaceChildren(notice(res.data.error));
      return;
    }
    reload();
  }) : null;

  const metaParts = [];
  if (r2.migrated_at) metaParts.push('State migrated ' + when(r2.migrated_at));
  if (r2.backup_last_at) metaParts.push('Last backup ' + when(r2.backup_last_at) + (r2.backup_last_key ? ' (' + r2.backup_last_key + ')' : ''));
  if (r2.backup_last_error) metaParts.push('Last backup error: ' + r2.backup_last_error);

  const backupTable = backups.length > 0
    ? h('table', { class: 'me-gap' },
      h('thead', {}, h('tr', {}, th('Encrypted snapshot (R2)'), th('Size', 'col-hide'), th('Uploaded'))),
      h('tbody', {}, backups.slice(0, 8).map((b) => h('tr', {},
        h('td', { class: 'mono' }, b.key),
        h('td', { class: 'col-hide sub' }, formatBytes(b.size_bytes)),
        h('td', { class: 'sub' }, b.last_modified ? when(b.last_modified) : '—')))))
    : null;

  return h('div', { class: 'me-gap' },
    sectionHead('Cloudflare R2 Remote State & Backups', 'Store Terraform state remotely in Cloudflare R2 (isolated from AWS EC2 env vars) and upload age-encrypted DB + keys + secrets snapshots.', badge),
    h('div', { class: 'settings-form' },
      check(enabledChk, 'Use Cloudflare R2 as Terraform remote state backend'),
      h('div', { class: 'row' }, field('R2 S3 endpoint', endpointEl), field('Bucket name', bucketEl)),
      h('div', { class: 'row three' }, field('State prefix', prefixEl), field('Region', regionEl), check(lockfileChk, 'Use native S3 lockfile')),
      h('div', { class: 'row' },
        field('R2 Access Key ID (write-only)', akEl, 'Saved mode 0600 in secrets/r2-backend.json.'),
        field('R2 Secret Access Key (write-only)', skEl, 'Never returned to browser or written into logs.')),
      h('div', { class: 'row' },
        field('Age Public Recipient (optional)', recipEl, 'Generate offline with `age-keygen`. Enables scheduled backups without storing any decryption secret on the VPS.'),
        field('Scheduled backup interval (hours, 0 = manual)', autoHoursEl, 'Automatically uploads age-encrypted snapshot to R2 when Age Public Recipient is set.')),
      metaParts.length > 0 ? h('p', { class: r2.backup_last_error ? 'note danger-text' : 'sub' }, metaParts.join(' · ')) : null,
      h('div', { class: 'toolbar' }, saveBtn, testBtn, migrateBtn, backupBtn, clearBtn)),
    statusBox,
    backupTable);
}

function renderGitOpsSection(gitSync, gitSourcesData, reload) {
  const gs = gitSync || { enabled: false, repo_url: '', branch: 'main', known_hosts: '', auto_push: true, has_deploy_key: false };
  const sources = (gitSourcesData && gitSourcesData.sources) || [];

  const badge = h('span', { class: gs.enabled ? 'tag' : 'sub' },
    gs.enabled ? ('Mirror active (' + (gs.branch || 'main') + ')') : 'Mirror off');

  const enabledChk = h('input', { type: 'checkbox', checked: Boolean(gs.enabled) });
  const autoPushChk = h('input', { type: 'checkbox', checked: gs.auto_push !== false });
  const repoEl = input({ type: 'text', value: gs.repo_url || '', placeholder: 'git@github.com:org/infra-mirror.git', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const branchEl = input({ type: 'text', value: gs.branch || 'main', placeholder: 'main', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const keyEl = h('textarea', { class: 'input mono', rows: 3, placeholder: gs.has_deploy_key ? '(SSH deploy key saved write-only — paste new key to replace)' : '-----BEGIN OPENSSH PRIVATE KEY-----\n...' });
  const khEl = h('textarea', { class: 'input mono', rows: 2, placeholder: 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' });
  khEl.value = gs.known_hosts || '';

  const mirrorStatus = h('div');
  const saveMirrorBtn = button('Save Git mirror', 'btn btn-primary', async () => {
    saveMirrorBtn.disabled = true;
    mirrorStatus.replaceChildren();
    const payload = {
      enabled: enabledChk.checked,
      auto_push: autoPushChk.checked,
      repo_url: repoEl.value.trim(),
      branch: branchEl.value.trim() || 'main',
      known_hosts: khEl.value.trim(),
    };
    if (keyEl.value.trim()) payload.deploy_key = keyEl.value.trim();
    const res = await api('PUT', '/api/git/sync', payload);
    saveMirrorBtn.disabled = false;
    if (!res.ok) {
      mirrorStatus.replaceChildren(notice(res.data.error));
      return;
    }
    keyEl.value = '';
    mirrorStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'GitOps mirror settings saved.'));
    badge.className = res.data.enabled ? 'tag' : 'sub';
    badge.textContent = res.data.enabled ? ('Mirror active (' + (res.data.branch || 'main') + ')') : 'Mirror off';
  });

  const pushNowBtn = button('Push snapshot now', 'btn', async () => {
    pushNowBtn.disabled = true;
    mirrorStatus.replaceChildren();
    const res = await api('POST', '/api/git/sync/now', {});
    pushNowBtn.disabled = false;
    if (!res.ok) {
      mirrorStatus.replaceChildren(notice(res.data.error));
      return;
    }
    const msg = res.data.changed
      ? ('Pushed commit ' + (res.data.commit_sha || '').slice(0, 12) + ' (' + res.data.file_count + ' files).')
      : 'No snapshot changes to commit.';
    mirrorStatus.replaceChildren(h('div', { class: 'notice ok-box' }, msg));
  });

  const clearKeyBtn = gs.has_deploy_key ? button('Remove deploy key', 'btn btn-danger', async () => {
    clearKeyBtn.disabled = true;
    const res = await api('DELETE', '/api/git/sync');
    clearKeyBtn.disabled = false;
    if (!res.ok) {
      mirrorStatus.replaceChildren(notice(res.data.error));
      return;
    }
    reload();
  }) : null;

  const mirrorInfo = [];
  if (gs.last_commit) mirrorInfo.push('Last commit ' + gs.last_commit.slice(0, 12));
  if (gs.last_sync_at) mirrorInfo.push('synced ' + when(gs.last_sync_at));
  if (gs.last_error) mirrorInfo.push('Error: ' + gs.last_error);

  const srcStatus = h('div');
  const openAddSource = () => {
    const nameEl = input({ type: 'text', placeholder: 'base-hardening', required: '' });
    const kindEl = h('select', { class: 'input' },
      h('option', { value: 'playbook' }, 'Playbook'),
      h('option', { value: 'stack' }, 'Custom Terraform Stack'));
    const targetNameEl = input({ type: 'text', placeholder: 'hardening', required: '' });
    const provEl = h('select', { class: 'input' },
      h('option', { value: 'proxmox' }, 'Proxmox'),
      h('option', { value: 'cloudflare' }, 'Cloudflare'),
      h('option', { value: 'aws' }, 'AWS'));
    const envEl = h('select', { class: 'input' },
      h('option', { value: 'prod' }, 'prod'),
      h('option', { value: 'staging' }, 'staging'),
      h('option', { value: 'dev' }, 'dev'));
    const srcRepoEl = input({ type: 'text', value: gs.repo_url || '', placeholder: 'git@github.com:org/iac-repo.git', required: '' });
    const refEl = input({ type: 'text', value: 'main', placeholder: 'main, v1.2.0, or commit SHA', required: '' });
    const fileEl = input({ type: 'text', placeholder: 'playbooks/hardening.yml or stacks/net/main.tf', required: '' });
    const srcKhEl = h('textarea', { class: 'input mono', rows: 2, placeholder: 'Optional override (falls back to mirror known_hosts)' });

    const provWrap = field('Stack provider (stacks only)', provEl);
    provWrap.hidden = true;
    kindEl.addEventListener('change', () => {
      provWrap.hidden = kindEl.value !== 'stack';
    });

    openDialog({
      title: 'Add Inbound GitOps Source',
      submitLabel: 'Add source',
      wide: true,
      body: [
        h('div', { class: 'row three' }, field('Source name', nameEl), field('Kind', kindEl), field('Environment', envEl)),
        h('div', { class: 'row' }, field('Target Playbook / Stack name', targetNameEl), provWrap),
        field('Repository URL', srcRepoEl),
        h('div', { class: 'row' }, field('Pinned Ref (branch / tag / SHA)', refEl), field('File path inside repo', fileEl)),
        field('Pinned known_hosts (SSH repos)', srcKhEl),
      ],
      onSubmit: async () => {
        const res = await api('POST', '/api/git/sources', {
          name: nameEl.value.trim(),
          kind: kindEl.value,
          target_name: targetNameEl.value.trim(),
          provider_kind: provEl.value,
          environment: envEl.value,
          repo_url: srcRepoEl.value.trim(),
          ref: refEl.value.trim(),
          file_path: fileEl.value.trim(),
          known_hosts: srcKhEl.value.trim(),
        });
        if (!res.ok) return res.data.error || 'Could not add Git source.';
        reload();
        return null;
      },
    });
  };

  const sourcesTable = sources.length === 0
    ? h('p', { class: 'note' }, 'No inbound Git sources configured yet. Bind a Playbook or Custom Terraform Stack to a pinned branch, tag, or commit SHA.')
    : h('table', { class: 'me-gap' },
      h('thead', {}, h('tr', {}, th('Source'), th('Target'), th('Ref & Path', 'col-hide'), th('Status'), th('', 'col-act'))),
      h('tbody', {}, sources.map((src) => {
        const syncBtn = button('Sync now', 'btn btn-small btn-primary', async () => {
          syncBtn.disabled = true;
          syncBtn.textContent = 'Syncing…';
          srcStatus.replaceChildren();
          const res = await api('POST', '/api/git/sources/' + src.id + '/sync', {});
          syncBtn.disabled = false;
          syncBtn.textContent = 'Sync now';
          if (!res.ok) {
            srcStatus.replaceChildren(notice(res.data.error));
            return;
          }
          srcStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'Synced ' + src.target_name + ' at ' + (res.data.commit_sha || '').slice(0, 12) + ' after AST check.'));
          reload();
        });
        const delBtn = button('Delete', 'btn btn-small danger-text', async () => {
          delBtn.disabled = true;
          const res = await api('POST', '/api/git/sources/' + src.id + '/delete', {});
          delBtn.disabled = false;
          if (!res.ok) {
            srcStatus.replaceChildren(notice(res.data.error));
            return;
          }
          reload();
        });
        const statusCell = src.last_error
          ? h('span', { class: 'danger-text' }, src.last_error)
          : (src.last_commit ? h('span', { class: 'sub mono' }, src.last_commit.slice(0, 12)) : h('span', { class: 'sub' }, 'Never synced'));
        return h('tr', {},
          h('td', { class: 'name' }, src.name, envBadge(src.environment)),
          h('td', {}, h('span', { class: 'tag' }, src.kind), ' ', h('span', { class: 'mono' }, src.target_name)),
          h('td', { class: 'col-hide mono sub' }, src.ref + ' : ' + src.file_path),
          h('td', {}, statusCell),
          h('td', { class: 'col-act' }, syncBtn, ' ', delBtn));
      })));

  return h('div', { class: 'me-gap' },
    sectionHead('Hybrid GitOps', 'Mirror redacted Ansible & Terraform trees (plus .github/workflows/iac-check.yml) to Git, and pull playbooks/stacks through AST guardrails.', badge),
    h('div', { class: 'settings-form' },
      h('div', { class: 'row' }, check(enabledChk, 'Enable outbound GitOps mirror'), check(autoPushChk, 'Auto-push on mutations & applies')),
      h('div', { class: 'row' }, field('Git mirror repository URL', repoEl), field('Branch', branchEl)),
      field('SSH Deploy Key (write-only, 0600)', keyEl, 'Stored in secrets/git_deploy_key and scrubbed from logs.'),
      field('Pinned known_hosts', khEl, 'Required for SSH Git remotes (StrictHostKeyChecking=yes).'),
      mirrorInfo.length > 0 ? h('p', { class: gs.last_error ? 'note danger-text' : 'sub' }, mirrorInfo.join(' · ')) : null,
      h('div', { class: 'toolbar' }, saveMirrorBtn, pushNowBtn, clearKeyBtn)),
    mirrorStatus,
    h('div', { class: 'section-head me-gap' },
      h('div', {}, h('h3', {}, 'Inbound Git Sources (Playbooks & Stacks)'), h('p', { class: 'sub' }, 'Pulled YAML and HCL must pass AST guardrails before saving into the database.')),
      button('+ Add Git source', 'btn', openAddSource)),
    sourcesTable,
    srcStatus);
}

function renderAPITokensSection(tokensData, reloadSettings) {
  const list = (tokensData && tokensData.tokens) || [];
  const statusEl = h('div');
  const nowSec = Math.floor(Date.now() / 1000);

  const openCreateToken = () => {
    const nameEl = input({ type: 'text', required: '', placeholder: 'github-actions-deploy', autocomplete: 'off', spellcheck: 'false' });
    const scopeOpts = [
      ['read:inventory', 'read:inventory — Read-only host & group inventory (/api/inventory, /api/hosts)'],
      ['trigger:git_sync', 'trigger:git_sync — Trigger outbound Git mirror / inbound source pull'],
      ['trigger:playbook', 'trigger:playbook — Trigger custom playbooks & view resulting run status'],
    ].map(([id, text]) => ({ id, box: h('input', { type: 'checkbox' }), text }));
    const ttlEl = h('select', { class: 'input' },
      [[7, '7 days'], [30, '30 days'], [90, '90 days'], [180, '180 days'], [365, '365 days']]
        .map(([d, label]) => h('option', { value: String(d), selected: d === 30 }, label)));

    openDialog({
      title: 'Create scoped API token',
      submitLabel: 'Create token',
      wide: true,
      body: [
        h('p', { class: 'sub' }, 'Tokens authenticate headless CI/CD workflows (Authorization: Bearer ...) on strictly scoped endpoints. Admin, secrets, user, and token management routes are always denied.'),
        field('Token name', nameEl),
        h('div', { class: 'cmd-label-plain' }, 'Allowed scopes'),
        h('div', { class: 'choices' }, scopeOpts.map((s) => check(s.box, s.text))),
        field('Expiration', ttlEl),
      ],
      onSubmit: async () => {
        const scopes = scopeOpts.filter((s) => s.box.checked).map((s) => s.id);
        const res = await api('POST', '/api/tokens', {
          name: nameEl.value.trim(),
          scopes,
          ttl_days: Number(ttlEl.value || 30),
        });
        if (!res.ok) return res.data.error;
        reloadSettings();
        const plain = res.data.token;
        infoDialog('API Token Created · ' + res.data.api_token.name, [
          notice('Copy this token now. Its SHA-256 hash is stored on the server and the raw token will never be shown again.'),
          codeBlock(plain),
          h('div', { class: 'toolbar' },
            button('Copy Bearer Token', 'btn btn-primary', () => {
              if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(plain).then(() => toast('API token copied')()).catch(() => {});
              }
            })),
        ]);
        return null;
      },
    });
  };

  const table = list.length === 0
    ? emptyText('No CI/CD API tokens yet.')
    : h('table', {},
      h('thead', {}, h('tr', {}, th('Name'), th('Prefix'), th('Scopes'), th('Status'), th('Last used'), th('Expires'), th('', 'col-act'))),
      h('tbody', {}, list.map((t) => {
        const state = t.revoked_at ? 'Revoked' : (t.expires_at <= nowSec ? 'Expired' : 'Active');
        const stateCls = state === 'Active' ? 'tag' : 'tag tag-warn';
        return h('tr', {},
          h('td', { class: 'name' }, t.name, h('div', { class: 'sub' }, 'by ' + t.created_by)),
          h('td', { class: 'mono' }, t.prefix + '…'),
          h('td', {}, (t.scopes || []).map((sc) => h('span', { class: 'tag' }, sc))),
          h('td', {}, h('span', { class: stateCls }, state)),
          h('td', { class: 'sub' }, t.last_used_at ? ago(t.last_used_at) : 'never'),
          h('td', { class: 'sub' }, when(t.expires_at)),
          h('td', { class: 'col-act' }, rowMenu([
            state === 'Active' && {
              label: 'Revoke',
              danger: true,
              run: async () => {
                const res = await api('POST', '/api/tokens/' + t.id + '/revoke');
                if (!res.ok) statusEl.replaceChildren(notice(res.data.error));
                else reloadSettings();
              },
            },
            {
              label: 'Delete',
              danger: true,
              run: async () => {
                const res = await api('DELETE', '/api/tokens/' + t.id);
                if (!res.ok) statusEl.replaceChildren(notice(res.data.error));
                else reloadSettings();
              },
            },
          ])));
      })));

  return h('div', { class: 'me-gap' },
    sectionHead('Scoped CI/CD API tokens', 'SHA-256 hashed Bearer tokens for GitHub Actions / automation with explicit expiry and least-privilege scopes.',
      button('+ Create API token…', 'btn', openCreateToken)),
    table,
    statusEl);
}

async function settingsPage(container, parsed) {
  const [r, schedRes, grRes, grRulesRes, snapRes, tgRes, r2Res, backupRes, gitSyncRes, gitSrcRes, tokRes] = await Promise.all([
    api('GET', '/api/ssh-key'), api('GET', '/api/schedule'), api('GET', '/api/settings/guardrails'), api('GET', '/api/settings/guardrail-rules'), api('GET', '/api/settings/snapshots'), api('GET', '/api/settings/telegram'),
    api('GET', '/api/settings/r2'), api('GET', '/api/backup/list'), api('GET', '/api/git/sync'), api('GET', '/api/git/sources'), api('GET', '/api/tokens'),
  ]);
  const sched = schedRes.ok ? schedRes.data : null;
  const grPol = grRes.ok ? grRes.data : { max_cores: 16, max_memory_mb: 32768, max_disk_gb: 500, public_port_policy: 'warn' };
  const grRules = grRulesRes.ok ? (grRulesRes.data.rules || []) : [];
  const snapPol = snapRes.ok ? snapRes.data : { auto_before_risky: 'opt_in', max_auto: 5 };
  const tgSet = tgRes.ok ? tgRes.data : { configured: false, bot: '', public_url: '' };
  const r2Set = r2Res.ok ? r2Res.data : null;
  const backupData = backupRes.ok ? backupRes.data : null;
  const gitSync = gitSyncRes.ok ? gitSyncRes.data : null;
  const gitSourcesData = gitSrcRes.ok ? gitSrcRes.data : null;
  const tokensData = tokRes.ok ? tokRes.data : null;

  const validTabs = ['general', 'alerts', 'guardrails', 'state', 'tokens'];
  const rawTab = (parsed && parsed.params && parsed.params.get('tab')) || 'general';
  const activeTab = validTabs.includes(rawTab) ? rawTab : 'general';
  const settingsTabs = h('div', { class: 'sub-tabs' },
    [
      ['general', 'General & Checks'],
      ['alerts', 'Alerting'],
      ['guardrails', 'Guardrails & Snapshots'],
      ['state', 'State & GitOps'],
      ['tokens', 'API Tokens'],
    ].map(([id, label]) => button(
      label,
      'btn btn-small' + (activeTab === id ? ' active' : ''),
      () => { location.hash = id === 'general' ? '#/settings' : '#/settings?tab=' + id; }
    )));

  const reloadSettings = () => route();

  const compEnabled = h('input', { type: 'checkbox', checked: sched ? Boolean(sched.compliance_enabled) : true });
  const compTime = input({ type: 'time', value: (sched && sched.compliance_time) || '03:00', required: '' });
  const schedStatus = h('div');
  const schedTableWrap = h('div', {}, sched ? scheduleTable(sched) : null);
  const saveSchedBtn = button('Save schedule', 'btn btn-primary', async () => {
    saveSchedBtn.disabled = true;
    saveSchedBtn.textContent = 'Saving…';
    schedStatus.replaceChildren();
    const res = await api('POST', '/api/schedule', {
      compliance_time: compTime.value, compliance_enabled: compEnabled.checked,
    });
    saveSchedBtn.disabled = false;
    saveSchedBtn.textContent = 'Save schedule';
    if (!res.ok) {
      schedStatus.replaceChildren(notice(res.data.error));
      return;
    }
    schedStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'Schedule saved.'));
    schedTableWrap.replaceChildren(scheduleTable(res.data));
  });

  const linkInputs = OTHER_DASHBOARDS.map(([key, label]) =>
    [key, label, input({ type: 'url', placeholder: 'https://…', value: ((me && me.links) || {})[key] || '', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' })]);
  const linkStatus = h('div');
  const saveLinksBtn = button('Save', 'btn btn-primary', async () => {
    saveLinksBtn.disabled = true;
    linkStatus.replaceChildren();
    const body = {};
    for (const [key, , el] of linkInputs) body[key] = el.value;
    const res = await api('POST', '/api/settings/links', body);
    saveLinksBtn.disabled = false;
    if (!res.ok) {
      linkStatus.replaceChildren(notice(res.data.error));
      return;
    }
    me.links = Object.fromEntries(Object.entries(res.data).filter(([, v]) => v));
    for (const [key, , el] of linkInputs) el.value = me.links[key] || '';
    renderNav();
    linkStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'Saved.'));
  });

  const sshPanel = r.ok
    ? h('div', { hidden: true },
      h('dl', { class: 'facts' }, h('dt', {}, 'Fingerprint'), h('dd', { class: 'mono' }, r.data.fingerprint)),
      h('p', { class: 'note' }, 'Public key:'),
      codeBlock(r.data.public_key),
      h('p', { class: 'note' }, 'To give a host this key by hand, run this on it, as the user the dashboard logs in as:'),
      codeBlock(authorizeCommand(r.data.public_key)))
    : null;
  const sshToggle = r.ok
    ? button('Show SSH key', 'btn btn-small', () => {
      sshPanel.hidden = !sshPanel.hidden;
      sshToggle.textContent = sshPanel.hidden ? 'Show SSH key' : 'Hide SSH key';
    })
    : null;

  const maxCores = input({ type: 'number', value: String(grPol.max_cores || 16), min: '1', max: '64', required: '' });
  const maxMem = input({ type: 'number', value: String(grPol.max_memory_mb || 32768), min: '128', max: '262144', step: '128', required: '' });
  const maxDisk = input({ type: 'number', value: String(grPol.max_disk_gb || 500), min: '2', max: '4096', required: '' });
  const portPol = h('select', { class: 'input' },
    h('option', { value: 'warn', selected: grPol.public_port_policy !== 'block' }, 'Warn (require acknowledgement before running)'),
    h('option', { value: 'block', selected: grPol.public_port_policy === 'block' }, 'Block (refuse saving or running)'));
  const grStatus = h('div');
  const saveGrBtn = button('Save guardrails', 'btn btn-primary', async () => {
    saveGrBtn.disabled = true;
    grStatus.replaceChildren();
    const res = await api('POST', '/api/settings/guardrails', {
      max_cores: Number(maxCores.value),
      max_memory_mb: Number(maxMem.value),
      max_disk_gb: Number(maxDisk.value),
      public_port_policy: portPol.value,
    });
    saveGrBtn.disabled = false;
    if (!res.ok) {
      grStatus.replaceChildren(notice(res.data.error));
      return;
    }
    grStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'Guardrail policy saved.'));
  });

  const snapMode = h('select', { class: 'input' },
    h('option', { value: 'opt_in', selected: snapPol.auto_before_risky === 'opt_in' || !snapPol.auto_before_risky }, 'Opt-in checkbox (recommended)'),
    h('option', { value: 'required', selected: snapPol.auto_before_risky === 'required' }, 'Required (always take snapshot before risky changes)'),
    h('option', { value: 'off', selected: snapPol.auto_before_risky === 'off' }, 'Off (manual snapshots only)'));
  const snapMax = input({ type: 'number', value: String(snapPol.max_auto || 5), min: '1', max: '20', required: '' });
  const snapStatus = h('div');
  const saveSnapBtn = button('Save snapshot policy', 'btn btn-primary', async () => {
    saveSnapBtn.disabled = true;
    snapStatus.replaceChildren();
    const res = await api('POST', '/api/settings/snapshots', {
      auto_before_risky: snapMode.value,
      max_auto: Number(snapMax.value),
    });
    saveSnapBtn.disabled = false;
    if (!res.ok) {
      snapStatus.replaceChildren(notice(res.data.error));
      return;
    }
    snapStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'Snapshot policy saved.'));
  });

  const tgToken = input({ type: 'password', autocomplete: 'off', placeholder: tgSet.configured ? '(stored write-only — paste new token to replace)' : '123456:ABC-DEF...' });
  const tgURL = input({ type: 'url', value: tgSet.public_url || '', placeholder: 'https://infra.example.com', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
  const tgStatus = h('div');
  const tgStateLabel = h('span', { class: tgSet.configured ? 'tag' : 'sub' }, tgSet.configured ? ('Configured (@' + (tgSet.bot || 'bot') + ')') : 'Not configured');
  const saveTgBtn = button('Save Telegram settings', 'btn btn-primary', async () => {
    saveTgBtn.disabled = true;
    tgStatus.replaceChildren();
    const payload = { public_url: tgURL.value.trim() };
    if (tgToken.value.trim()) payload.token = tgToken.value.trim();
    const res = await api('PUT', '/api/settings/telegram', payload);
    saveTgBtn.disabled = false;
    if (!res.ok) {
      tgStatus.replaceChildren(notice(res.data.error));
      return;
    }
    tgToken.value = '';
    tgStateLabel.className = res.data.configured ? 'tag' : 'sub';
    tgStateLabel.textContent = res.data.configured ? ('Configured (@' + (res.data.bot || 'bot') + ')') : 'Not configured';
    tgStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'Telegram settings saved.'));
  });
  const testTgBtn = button('Send test alert', 'btn', async () => {
    testTgBtn.disabled = true;
    tgStatus.replaceChildren();
    const res = await api('POST', '/api/settings/telegram/test');
    testTgBtn.disabled = false;
    if (!res.ok) {
      tgStatus.replaceChildren(notice(res.data.error));
      return;
    }
    tgStatus.replaceChildren(h('div', { class: 'notice ok-box' }, 'Test alert sent to your linked Telegram chat.'));
  });
  const removeTgBtn = tgSet.configured ? button('Remove bot token', 'btn btn-danger', async () => {
    removeTgBtn.disabled = true;
    const res = await api('DELETE', '/api/settings/telegram');
    removeTgBtn.disabled = false;
    if (!res.ok) {
      tgStatus.replaceChildren(notice(res.data.error));
      return;
    }
    reloadSettings();
  }) : null;

  let tabContent = [];
  if (activeTab === 'general') {
    tabContent = [
      sectionHead('SSH key', 'Dashboard SSH identity used to connect to hosts.', sshToggle),
      ...(r.ok ? [sshPanel] : [notice(r.data.error)]),
      h('p', { class: 'sub me-gap' }, 'Proxmox, Cloudflare, and AWS credentials are managed under ', h('a', { href: '#/machines?tab=targets' }, 'Providers'), '.'),
      sectionHead('Scheduled checks', 'Background host health, Proxmox drift, and nightly compliance.'),
      h('div', { class: 'settings-form' },
        check(compEnabled, 'Run nightly compliance check'),
        field('Compliance time (24-hour' + (sched && sched.timezone ? ', ' + sched.timezone : '') + ')', compTime),
        h('div', { class: 'toolbar' }, saveSchedBtn)),
      schedStatus,
      schedTableWrap,
      sectionHead('Other dashboards', 'External links shown in the sidebar (HTTPS only).'),
      h('div', { class: 'settings-form' },
        ...linkInputs.map(([, label, el]) => field(label + ' URL', el)),
        h('div', { class: 'toolbar' }, saveLinksBtn)),
      linkStatus,
      sectionHead('Interface', 'Preferences stored in this browser.'),
      h('div', { class: 'settings-form' },
        commandsSwitch(),
        h('p', { class: 'note' }, 'Show Ansible, Terraform, and apt commands in dialogs.')),
    ];
  } else if (activeTab === 'alerts') {
    tabContent = [
      sectionHead('Telegram alerting', 'Outbound polling notifications for drift, failures, and host status.', tgStateLabel),
      h('div', { class: 'settings-form' },
        field('Bot token (write-only)', tgToken, 'Stored write-only on the server.'),
        field('Dashboard public URL (optional)', tgURL, 'Used for alert deep-links (e.g. https://infra.example.com).'),
        h('div', { class: 'toolbar' }, saveTgBtn, testTgBtn, removeTgBtn)),
      tgStatus,
    ];
  } else if (activeTab === 'guardrails') {
    tabContent = [
      sectionHead('Guardrails', 'Size quotas, public firewall port policy, and custom rules.'),
      h('div', { class: 'settings-form' },
        h('div', { class: 'row three' }, field('Max CPU cores', maxCores), field('Max memory (MB)', maxMem), field('Max disk (GB)', maxDisk)),
        field('Public sensitive port policy', portPol),
        h('div', { class: 'toolbar' }, saveGrBtn)),
      grStatus,
      renderGuardrailRulesSection(grRules, reloadSettings),
      sectionHead('Snapshots', 'Automatic Proxmox snapshots before risky changes.'),
      h('div', { class: 'settings-form' },
        field('Pre-change Proxmox snapshot', snapMode),
        field('Keep auto-snapshots per machine', snapMax, 'Keeps 1–20 newest auto-snapshots.'),
        h('div', { class: 'toolbar' }, saveSnapBtn)),
      snapStatus,
    ];
  } else if (activeTab === 'state') {
    tabContent = [
      renderR2AndBackupsSection(r2Set, backupData, reloadSettings),
      renderGitOpsSection(gitSync, gitSourcesData, reloadSettings),
    ];
  } else if (activeTab === 'tokens') {
    tabContent = [
      renderAPITokensSection(tokensData, reloadSettings),
    ];
  }

  container.replaceChildren(...[
    pageHead('Settings', 'Dashboard, alerting, guardrails, state, and API tokens.'),
    settingsTabs,
    ...tabContent,
  ].filter(Boolean));
}

// What History's "What" column says for each action the server writes.
const ACTION_TEXT = {
  'login': 'Login',
  'logout': 'Logout',
  'unauthenticated': 'Request without a login',
  'view': 'View',
  'users.manage': 'Manage users',
  'user.create': 'Create user',
  'user.role': 'Change role',
  'user.password.reset': 'Reset password',
  'user.disable': 'Disable user',
  'user.enable': 'Enable user',
  'password.change': 'Change own password',
  'sessions.revoke_others': 'Sign out other sessions',
  'settings.links': 'Other dashboards changed',
  'hosts.manage': 'Manage hosts',
  'operate': 'Operate hosts',
  'settings.manage': 'Settings',
  'host.add': 'Add host',
  'host.edit': 'Edit host',
  'host.remove': 'Remove host',
  'host.trust_key': 'Trust new host key',
  'hosts.run': 'Run commands',
  'host.service.restart': 'Restart service',
  'host.service.logs': 'Read service logs',
  'host.reboot': 'Reboot',
  'host.reboot.done': 'Reboot finished',
  'host.run': 'Run a command',
  'groups.manage': 'Manage groups',
  'group.create': 'Create group',
  'group.rename': 'Rename group',
  'group.delete': 'Delete group',
  'group.hosts': 'Change the hosts of a group',
  'group.vars': 'Change the variables of a group',
  'host.vars': 'Change the variables of a host',
  'group.profile': 'Change template config of a group',
  'host.profile': 'Change template config of a host',
  'config.apply': 'Apply a template config',
  'config.check_again': 'Check again after an apply',
  'patch.apply': 'Update packages',
  'access.manage': 'Manage access',
  'access.key.add': 'Add an SSH key',
  'access.key.delete': 'Delete an SSH key',
  'access.grant': 'Change where a key may log in',
  'access.apply': 'Give and take away SSH access',
  'access.record': 'Write down which keys are on a host',
  'secrets.manage': 'Manage vault',
  'secret.set': 'Set a secret',
  'secret.delete': 'Delete a secret',
  'vault.set': 'Update vault entry',
  'vault.delete': 'Delete vault entry',
  'playbooks.manage': 'Manage playbooks',
  'playbook.save': 'Save a playbook',
  'playbook.delete': 'Delete a playbook',
  'playbook.apply': 'Run a playbook',
  'playbook.export': 'Export a playbook',
  'ansible.export': 'Export Ansible bundle',
  'proxmox.settings': 'Change Proxmox settings',
  'proxmox.target.create': 'Add Proxmox target',
  'proxmox.target.update': 'Update Proxmox target',
  'proxmox.target.defaults': 'Update target defaults',
  'proxmox.target.default': 'Set default Proxmox target',
  'proxmox.target.delete': 'Remove Proxmox target',
  'provider.target.create': 'Add provider target',
  'provider.target.update': 'Update provider target',
  'provider.target.defaults': 'Update provider target defaults',
  'provider.target.default': 'Set default provider target',
  'provider.target.delete': 'Remove provider target',
  'dns.create': 'Create DNS record',
  'dns.edit': 'Edit DNS record',
  'dns.remove': 'Remove DNS record',
  'dns.cancel': 'Revert DNS record changes',
  'dns.apply': 'Apply Cloudflare DNS plan',
  'dns.adopt': 'Adopt Cloudflare DNS record',
  'dns.export': 'Export Cloudflare DNS Terraform',
  'dns.restore': 'Restore Cloudflare DNS state backup',
  'aws.ec2.create': 'Create AWS EC2 instance',
  'aws.ec2.edit': 'Edit AWS EC2 instance',
  'aws.ec2.remove': 'Remove AWS EC2 instance',
  'aws.ec2.cancel': 'Revert AWS EC2 changes',
  'aws.ec2.apply': 'Apply AWS EC2 plan',
  'aws.ec2.start': 'Start AWS EC2 instance',
  'aws.ec2.stop': 'Stop AWS EC2 instance',
  'aws.ec2.reboot': 'Reboot AWS EC2 instance',
  'aws.ec2.export': 'Export AWS EC2 Terraform',
  'aws.ec2.restore': 'Restore AWS EC2 state backup',
  'aws.snapshot.create': 'Create EBS snapshot',
  'aws.snapshot.delete': 'Delete EBS snapshot',
  'machines.manage': 'Manage machines',
  'machine.create': 'Create machine',
  'machine.edit': 'Edit machine',
  'machine.resize': 'Resize machine',
  'machine.remove': 'Remove machine',
  'machine.cancel': 'Revert machine changes',
  'machine.start': 'Start machine',
  'machine.stop': 'Stop machine',
  'blueprint.save': 'Save custom blueprint',
  'blueprint.delete': 'Delete custom blueprint',
  'guardrails.rule.save': 'Save guardrail rule',
  'guardrails.rule.delete': 'Delete guardrail rule',
  'machine.request.submit': 'Request machine',
  'machine.request.approve': 'Approve machine request',
  'machine.request.reject': 'Reject machine request',
  'policy.remediate': 'Remediate policy findings',
  'stack.save': 'Save Terraform stack',
  'stack.apply': 'Apply Terraform stack',
  'stack.enroll': 'Enroll stack host',
  'stack.delete': 'Delete Terraform stack',
  'stack.export': 'Export Terraform stack',
  'stack.restore': 'Restore Terraform stack state',
  'machine.export': 'Export machine Terraform',
  'machine.accept_drift': 'Accept Proxmox drift',
  'machine.adopt': 'Adopt Proxmox machine',
  'terraform.apply': 'Apply Terraform plan',
  'token.create': 'Create API token',
  'token.revoke': 'Revoke API token',
  'token.delete': 'Delete API token',
  'token.refused': 'Refused API token request',
  'terraform.export': 'Export Terraform bundle',
  'terraform.restore': 'Restore Terraform state backup',
  'compliance.check': 'Compliance check',
  'schedule.update': 'Change compliance schedule',
  'guardrails.settings': 'Change guardrail policy',
  'snapshot.create': 'Take machine snapshot',
  'snapshot.rollback': 'Rollback machine snapshot',
  'snapshot.delete': 'Delete machine snapshot',
  'user.group_roles': 'Update user group access',
  'telegram.token.set': 'Configure Telegram bot',
  'telegram.token.clear': 'Remove Telegram bot token',
  'telegram.url.set': 'Set dashboard public URL',
  'telegram.test': 'Send test Telegram alert',
  'telegram.link': 'Link Telegram account',
  'telegram.unlink': 'Unlink Telegram account',
  'drift.snooze': 'Snooze drift alert',
  'drift.unsnooze': 'Unsnooze drift alert',
  'snapshot.auto': 'Auto pre-change snapshot',
  'snapshots.settings': 'Change snapshot policy',
  'r2.config.save': 'Save Cloudflare R2 config',
  'r2.config.clear': 'Remove Cloudflare R2 credentials',
  'r2.test': 'Test Cloudflare R2 connection',
  'r2.state.migrate': 'Migrate Terraform state to R2',
  'backup.run': 'Upload off-site encrypted backup',
  'git.sync.save': 'Save GitOps mirror settings',
  'git.sync.clear': 'Remove GitOps deploy key',
  'git.sync.push': 'Push GitOps snapshot',
  'git.source.add': 'Add inbound GitOps source',
  'git.source.delete': 'Delete inbound GitOps source',
  'git.source.sync': 'Sync inbound GitOps source',
};
const RESULT_CLASS = { ok: 'st-ok', refused: 'st-changed', failed: 'st-failed' };

// The Details cell of a History line (the kit's historyPage asks for it):
// here it is the text the server wrote.
function detailCell(e) {
  return e.detail;
}

// kit:begin account — from otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync
// The pages for the accounts: History, Users and Profile. Each tool keeps its
// own words for them (ROLE_HELP, ACTION_TEXT, RESULT_CLASS, detailCell).
function renderUnifiedDiff(diffText) {
  const lines = String(diffText || '').replace(/\r\n/g, '\n').split('\n');
  return h('pre', { class: 'file diff-view' }, lines.map((line) => {
    let cls = 'diff-line diff-ctx';
    if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) {
      cls = 'diff-line diff-meta';
    } else if (line.startsWith('+')) {
      cls = 'diff-line diff-add';
    } else if (line.startsWith('-')) {
      cls = 'diff-line diff-del';
    }
    return h('span', { class: cls }, line + '\n');
  }));
}

function renderPlanBreakdownBar(summary) {
  const s = summary || {};
  const add = Number(s.add || 0);
  const chg = Number(s.change || 0);
  const rep = Number(s.replace || 0);
  const des = Number(s.destroy || 0);
  return h('div', { class: 'plan-breakdown me-gap' },
    h('span', { class: 'plan-pill plan-add' }, '+' + add + ' Add'),
    h('span', { class: 'plan-pill plan-change' }, '~' + chg + ' Change'),
    h('span', { class: 'plan-pill ' + (rep > 0 ? 'plan-replace-alert' : 'plan-replace') }, '↻' + rep + ' Replace'),
    h('span', { class: 'plan-pill ' + (des > 0 ? 'plan-destroy-alert' : 'plan-destroy') }, '-' + des + ' Destroy'));
}

function openRunPermalink(runID) {
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  location.hash = '#/runs/' + encodeURIComponent(runID);
}

function notice(text) {
  return h('div', { class: 'notice' }, text);
}

function when(unixSeconds) {
  return unixSeconds ? new Date(unixSeconds * 1000).toLocaleString() : '—';
}

// History: who did what, newest first, 50 at a time.
async function historyPage(container) {
  const body = h('tbody');
  const more = button('Load more', 'btn', () => load());
  more.hidden = true;
  const status = h('div');
  let before = 0;

  container.replaceChildren(
    pageHead('History', 'Who did what, and how it ended. Refused attempts are here too.'),
    status,
    h('table', {},
      h('thead', {}, h('tr', {}, th('When'), th('Who'), th('What'), th('Target'), th('Result'), th('Details'))),
      body),
    h('div', { class: 'toolbar' }, more));

  async function load() {
    more.disabled = true;
    const r = await api('GET', '/api/history?limit=50' + (before ? '&before=' + before : ''));
    more.disabled = false;
    if (!r.ok) {
      status.replaceChildren(notice(r.data.error));
      return;
    }
    status.replaceChildren();
    for (const e of r.data.events) {
      body.append(h('tr', {},
        h('td', { class: 'num' }, when(e.at)),
        h('td', { title: e.ip || null }, e.username || h('span', { class: 'sub' }, 'not logged in')),
        h('td', {}, ACTION_TEXT[e.action] || e.action),
        h('td', {}, e.target),
        h('td', {}, h('span', { class: RESULT_CLASS[e.result] || '' }, e.result)),
        h('td', { class: 'wrap sub' }, detailCell(e))));
      before = e.id;
    }
    more.hidden = !r.data.more;
    if (body.children.length === 0) status.replaceChildren(emptyText('Nothing has happened yet.'));
  }
  await load();
}

const ROLES = ['viewer', 'operator', 'admin'];

function roleSelect(current) {
  return h('select', { class: 'input' },
    ROLES.map((role) => h('option', { value: role, selected: role === current }, role + ' — ' + ROLE_HELP[role])));
}

async function usersPage(container) {
  const r = await api('GET', '/api/users');
  if (!r.ok) {
    container.replaceChildren(pageHead('Users'), notice(r.data.error));
    return;
  }
  const users = r.data.users;

  // Nobody changes their own account here: the server refuses it as well, and
  // the menu is simply not offered for the row of the person looking.
  const rows = users.map((u) => {
    const isMe = u.id === me.id;
    const base = '/api/users/' + u.id;
    const scopes = Array.isArray(u.group_roles) ? u.group_roles : [];
    const roleCell = [
      u.role,
      scopes.length > 0
        ? h('div', { class: 'sub' }, scopes.map((sr) => h('span', { class: 'tag', title: sr.group_name + ': ' + sr.role }, sr.group_name + ' (' + sr.role + ')')))
        : null,
    ];
    return h('tr', {},
      h('td', { class: 'name' }, u.username, isMe ? h('span', { class: 'tag' }, 'you') : null),
      h('td', {}, roleCell),
      h('td', {}, dot(u.disabled ? 'off' : 'ok'), u.disabled ? 'Disabled' : 'Active'),
      h('td', { class: 'sub' }, u.totp_enabled ? 'Enabled' : 'Not set up'),
      h('td', { class: 'num sub' }, when(u.created_at)),
      h('td', { class: 'col-act' }, isMe ? null : rowMenu([
        { label: 'Change role…', run: () => changeRoleDialog(u) },
        u.role !== 'admin' && { label: 'Group access…', run: () => groupRolesDialog(u) },
        { label: 'Reset password…', run: () => resetPasswordDialog(u) },
        { label: 'Reset OTP…', run: () => resetOTPDialog(u) },
        u.disabled
          ? { label: 'Enable', run: async () => { await api('POST', base + '/enable'); route(); } }
          : { label: 'Disable…', danger: true, run: () => disableDialog(u) },
      ])));
  });

  container.replaceChildren(
    pageHead('Users', 'The people who can log in, and what each may do.',
      button('Create user', 'btn btn-primary', createUserDialog)),
    h('table', {},
      h('thead', {}, h('tr', {}, th('Name'), th('Role'), th('Status'), th('OTP'), th('Created'), th('', 'col-act'))),
      h('tbody', {}, rows)));
}

function createUserDialog() {
  const name = input({ type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', required: '' });
  const password = input({ type: 'password', autocomplete: 'new-password', required: '' });
  const role = roleSelect('viewer');
  openDialog({
    title: 'Create user',
    submitLabel: 'Create',
    body: [
      field('Username', name, 'Lowercase letters, digits, dot, dash or underscore.'),
      field('Password', password, 'At least 10 characters. Tell them to change it on their Profile page. They set up an authenticator app at their first login.'),
      field('Role', role),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/users', { username: name.value, password: password.value, role: role.value });
      if (!message) route();
      return message;
    },
  });
}

function changeRoleDialog(u) {
  const role = roleSelect(u.role);
  openDialog({
    title: 'Change role of ' + u.username,
    submitLabel: 'Change role',
    body: [field('Role', role)],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/users/' + u.id + '/role', { role: role.value });
      if (!message) route();
      return message;
    },
  });
}

async function groupRolesDialog(u) {
  const [gr, ur] = await Promise.all([api('GET', '/api/groups'), api('GET', '/api/users/' + u.id + '/group-roles')]);
  if (!gr.ok || !ur.ok) {
    infoDialog('Group access for ' + u.username, notice(((gr.ok ? ur : gr).data || {}).error || 'Could not load groups.'));
    return;
  }
  const groups = gr.data.groups || [];
  const current = new Map((ur.data.group_roles || []).map((x) => [x.group_id, x.role]));
  const pickers = groups.map((g) => {
    const cur = current.get(g.id) || '';
    const sel = h('select', { class: 'input' },
      h('option', { value: '', selected: cur === '' }, 'No access'),
      h('option', { value: 'viewer', selected: cur === 'viewer' }, 'viewer'),
      h('option', { value: 'operator', selected: cur === 'operator' }, 'operator'));
    return { group: g, select: sel };
  });
  openDialog({
    title: 'Group access for ' + u.username,
    submitLabel: 'Save access',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Assigning one or more groups restricts this user strictly to those groups (403 outside scope). ' +
        'Leave every group set to No access to preserve global role access.'),
      groups.length === 0
        ? h('p', { class: 'sub' }, 'No groups exist yet.')
        : h('div', { class: 'group-role-list' }, pickers.map(({ group: g, select: sel }) =>
          h('div', { class: 'group-role-row' },
            h('div', {}, h('strong', {}, g.name), envBadge(g.environment)),
            sel))),
    ],
    onSubmit: async () => {
      const roles = pickers
        .filter((p) => p.select.value !== '')
        .map((p) => ({ group_id: p.group.id, role: p.select.value }));
      const message = await submitting('POST', '/api/users/' + u.id + '/group-roles', { roles });
      if (!message) route();
      return message;
    },
  });
}

function resetPasswordDialog(u) {
  const password = input({ type: 'password', autocomplete: 'new-password', required: '' });
  openDialog({
    title: 'Reset the password of ' + u.username,
    submitLabel: 'Reset password',
    body: [
      h('p', {}, 'They are signed out everywhere at once, and log in with the new password.'),
      field('New password', password, 'At least 10 characters.'),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/users/' + u.id + '/password', { password: password.value });
      if (!message) route();
      return message;
    },
  });
}

function resetOTPDialog(u) {
  openDialog({
    title: 'Reset authenticator for ' + u.username + '?',
    submitLabel: 'Reset OTP',
    danger: true,
    body: [h('p', {}, 'They are signed out everywhere at once and must set up a new authenticator app on their next login.')],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/users/' + u.id + '/totp-reset');
      if (!message) route();
      return message;
    },
  });
}

function disableDialog(u) {
  openDialog({
    title: 'Disable ' + u.username + '?',
    submitLabel: 'Disable',
    danger: true,
    body: [h('p', {}, 'They are signed out at once and cannot log in until you enable them again. Their History stays.')],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/users/' + u.id + '/disable');
      if (!message) route();
      return message;
    },
  });
}

async function profilePage(container) {
  const [r, tgRes] = await Promise.all([api('GET', '/api/me/sessions'), api('GET', '/api/me/telegram')]);
  const sessions = r.ok ? r.data.sessions : [];
  const tg = tgRes.ok ? tgRes.data : { available: false, linked: false, bot: '' };
  const linkWrap = h('div');

  const tgCell = () => {
    if (!tg.available) return h('span', { class: 'sub' }, 'Not configured by an administrator yet.');
    if (tg.linked) {
      return [
        dot('ok'), 'Linked (@' + (tg.bot || 'bot') + ') ',
        button('Unlink', 'btn btn-small', async () => {
          const dr = await api('DELETE', '/api/me/telegram');
          if (!dr.ok) infoDialog('Unlink Telegram', notice(dr.data.error));
          else route();
        }),
      ];
    }
    return [
      button('Link Telegram…', 'btn btn-small btn-primary', async () => {
        const lr = await api('POST', '/api/me/telegram/link');
        if (!lr.ok) {
          linkWrap.replaceChildren(notice(lr.data.error));
          return;
        }
        linkWrap.replaceChildren(h('div', { class: 'notice ok-box' },
          h('div', {}, 'Open this one-time link in Telegram and press Start (expires in 10 minutes):'),
          h('div', { class: 'toolbar' },
            h('a', { class: 'btn btn-small btn-primary', href: lr.data.url, target: '_blank', rel: 'noopener noreferrer' }, lr.data.url),
            button('I pressed Start (refresh)', 'btn btn-small', () => route()))));
      }),
      linkWrap,
    ];
  };

  const others = sessions.filter((s) => !s.current).length;
  const signOutOthers = button('Sign out everywhere else', 'btn', async () => {
    signOutOthers.disabled = true;
    await api('POST', '/api/me/sessions/revoke-others');
    route();
  });
  signOutOthers.disabled = others === 0;

  container.replaceChildren(
    pageHead('Profile'),
    h('dl', { class: 'facts' },
      h('dt', {}, 'Username'), h('dd', {}, me.username),
      h('dt', {}, 'Role'), h('dd', {}, me.role, h('span', { class: 'sub' }, ' — ' + ROLE_HELP[me.role])),
      h('dt', {}, 'Telegram'), h('dd', {}, tgCell()),
      h('dt', {}, 'Password'), h('dd', {}, button('Change password…', 'btn btn-small', changePasswordDialog)),
      h('dt', {}, 'Two-factor authentication'), h('dd', {},
        me.totp_enabled ? 'Enabled (TOTP)' : 'Not set up',
        me.totp_enabled ? button('Reset authenticator…', 'btn btn-small', resetMyTOTPDialog) : null)),
    sectionHead('Sessions', 'Where you are logged in. A session ends after seven days.', signOutOthers),
    r.ok
      ? h('table', {},
        h('thead', {}, h('tr', {}, th('Signed in'), th('Last used'), th('From'), th('Browser'))),
        h('tbody', {}, sessions.map((s) => h('tr', {},
          h('td', { class: 'num' }, when(s.created_at), s.current ? h('span', { class: 'tag' }, 'this one') : null),
          h('td', { class: 'num' }, when(s.last_used_at)),
          h('td', {}, s.ip),
          h('td', { class: 'wrap sub', title: s.user_agent }, s.user_agent.slice(0, 60))))))
      : notice(r.data.error));
}

function changePasswordDialog() {
  const current = input({ type: 'password', autocomplete: 'current-password', required: '' });
  const next = input({ type: 'password', autocomplete: 'new-password', required: '' });
  const again = input({ type: 'password', autocomplete: 'new-password', required: '' });
  openDialog({
    title: 'Change your password',
    submitLabel: 'Change password',
    body: [
      field('Current password', current),
      field('New password', next, 'At least 10 characters. Your other sessions are signed out.'),
      field('New password again', again),
    ],
    onSubmit: async () => {
      if (next.value !== again.value) return 'The two new passwords are not the same.';
      const message = await submitting('POST', '/api/me/password', { current: current.value, new: next.value });
      if (!message) route();
      return message;
    },
  });
}

function resetMyTOTPDialog() {
  const password = input({ type: 'password', autocomplete: 'current-password', required: '' });
  const code = codeInput();
  openDialog({
    title: 'Reset your authenticator',
    submitLabel: 'Reset authenticator',
    danger: true,
    body: [
      h('p', {}, 'This signs you out everywhere and clears your current authenticator key. You will set up a new authenticator on your next login.'),
      field('Current password', password),
      field('Current one-time code', code, 'Enter the 6-digit code from your current authenticator app.'),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/me/totp/reset', { password: password.value, code: code.value });
      if (!message) showLogin('Your authenticator was reset. Log in to set up a new one.');
      return message;
    },
  });
}
// kit:end account

const AUDIT_PAGE_SIZE = 200; // matches headnode's Audit log

function auditTime(unixSeconds) {
  return unixSeconds
    ? new Date(unixSeconds * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' })
    : '—';
}

// Audit log: admin-only activity log matching headnode's Audit log page.
async function auditPage(container) {
  const pill = h('div', { class: 'pill', hidden: true });
  const body = h('tbody');
  const table = h('table', { hidden: true },
    h('thead', {}, h('tr', {},
      th('Time'), th('User'), th('Target'), th('Action'), th('Result'), th('Detail'))),
    body);
  const more = button('Load more', 'btn', () => load());
  more.hidden = true;
  const status = h('div');
  let before = 0;
  let total = 0;

  container.replaceChildren(
    pageHead('Audit log', 'Who did what, newest first.'),
    pill,
    status,
    table,
    h('div', { class: 'toolbar' }, more));

  async function load() {
    more.disabled = true;
    const r = await api('GET', '/api/audit?limit=' + AUDIT_PAGE_SIZE + (before ? '&before=' + before : ''));
    more.disabled = false;
    if (!r.ok) {
      status.replaceChildren(notice(r.data.error));
      return;
    }
    status.replaceChildren();
    for (const e of r.data.events) {
      body.append(h('tr', { class: 'static' },
        h('td', { class: 'num sub' }, auditTime(e.at)),
        h('td', { title: e.ip || null }, e.username || h('span', { class: 'sub' }, '—')),
        h('td', {}, e.target || h('span', { class: 'sub' }, '—')),
        h('td', { class: 'name' }, ACTION_TEXT[e.action] || e.action),
        h('td', {}, h('span', { class: RESULT_CLASS[e.result] || '' }, e.result)),
        h('td', { class: 'wrap sub' }, detailCell(e))));
      before = e.id;
      total++;
    }
    if (total === 0) {
      table.hidden = true;
      pill.hidden = true;
      status.replaceChildren(h('div', { class: 'empty' }, 'Nothing has been recorded yet.'));
    } else {
      table.hidden = false;
      pill.hidden = false;
      pill.textContent = r.data.more
        ? 'Showing ' + total + ' entries'
        : total + (total === 1 ? ' entry' : ' entries');
    }
    more.hidden = !r.data.more;
  }
  await load();
}

const ROLE_HELP = {
  viewer: 'Can look at everything, and change nothing.',
  operator: 'Can also run the everyday actions on hosts.',
  admin: 'Can do everything, including managing users.',
};

// ------------------------------------------------------------------ access

// People's SSH public keys, and the groups and hosts each may log in to. Giving
// access is two steps on purpose: what a key may reach is written down first, and
// Apply puts the keys on the hosts (after a Preview). Revoke takes one key off
// every host it was put on, in one go. A public key is not a secret.

// The start and the end of a key, enough to tell two apart.
function shortKey(key) {
  const [type, body] = key.split(' ');
  return type + ' ' + (body && body.length > 24 ? body.slice(0, 14) + '…' + body.slice(-8) : body || '');
}

function applyAccessDialog() {
  applyDialog('access', {}, '', {
    path: '/api/access/apply',
    rolling: false,
    title: 'Give and take away SSH access?',
    blurb: 'This puts the keys that were given on these hosts and takes off the ones that were taken away. Nobody else\'s keys are touched.',
    rolesHead: 'What',
    submitLabel: 'Apply',
    runTitle: 'Giving and taking away SSH access',
  });
}

function previewAccess() {
  previewDialog('access', {}, '', { path: '/api/access/apply', onApply: applyAccessDialog });
}

async function accessPage(container) {
  const [r, groups, hosts, missing] = await Promise.all([api('GET', '/api/access'), api('GET', '/api/groups'), api('GET', '/api/hosts'), ansibleNotice()]);
  if (!r.ok) {
    container.replaceChildren(pageHead('Access'), notice(r.data.error));
    return;
  }
  const groupList = groups.ok ? groups.data.groups : [];
  const hostList = hosts.ok ? hosts.data.hosts : [];
  const groupName = new Map(groupList.map((g) => [g.id, g.name]));
  const hostName = new Map(hostList.map((x) => [x.id, x.name]));
  const { keys, pending } = r.data;

  const pendingBox = pending.length === 0 ? null : h('div', { class: 'notice' },
    h('div', {}, 'Waiting to be applied (nothing has been done on these hosts yet):'),
    h('ul', {}, pending.map((p) => h('li', {}, h('strong', {}, p.host), ': ',
      [p.add.length ? 'give ' + p.add.join(', ') : null, p.remove.length ? 'take away ' + p.remove.join(', ') : null].filter(Boolean).join('; ')))),
    h('div', { class: 'toolbar' }, button('Preview…', 'btn', previewAccess), button('Apply…', 'btn btn-primary', applyAccessDialog)));

  const add = button('Add a key', 'btn btn-primary', addKeyDialog);
  setContent(container,
    pageHead('SSH Access', 'Manage teammate SSH public keys and host grants.', add),
    missing,
    pendingBox,
    keys.length === 0
      ? h('div', { class: 'empty' },
        h('div', { class: 'name' }, 'No keys yet'),
        h('div', {}, 'Add a teammate\'s public key (the line from their id_ed25519.pub), then give it a group.'),
        add)
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Name'), th('Account', 'col-hide'), th('Key', 'col-hide'), th('May log in to'), th('Is on'), th('', 'col-act'))),
        h('tbody', {}, keys.map((k) => h('tr', {},
          h('td', { class: 'name' }, k.name),
          h('td', { class: 'col-hide' }, k.user || h('span', { class: 'sub', title: 'The user the dashboard logs in as on each host' }, 'login user')),
          h('td', { class: 'col-hide mono sub', title: k.public_key }, shortKey(k.public_key)),
          h('td', {}, k.group_ids.length + k.host_ids.length === 0
            ? h('span', { class: 'sub' }, 'nowhere')
            : [...k.group_ids.map((id) => h('span', { class: 'tag' }, 'group ' + (groupName.get(id) || id))),
              ...k.host_ids.map((id) => h('span', { class: 'tag' }, hostName.get(id) || id))]),
          h('td', {}, k.installed.length ? k.installed.map((n) => h('span', { class: 'tag' }, n)) : h('span', { class: 'sub' }, 'no host')),
          h('td', { class: 'col-act' }, rowMenu([
            { label: 'Where it may log in…', run: () => grantsDialog(k, groupList, hostList) },
            { label: 'Revoke everywhere…', danger: true, run: () => revokeKeyDialog(k) },
            { label: 'Delete…', danger: true, run: () => deleteKeyDialog(k) },
          ])))))));
}

function addKeyDialog() {
  const name = input({ type: 'text', autocomplete: 'off', spellcheck: 'false', required: '', placeholder: 'Dewi' });
  const key = h('textarea', { class: 'input', rows: '3', spellcheck: 'false', required: '', placeholder: 'ssh-ed25519 AAAA… dewi@laptop' });
  const user = input({ type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', placeholder: 'the login user of each host' });
  openDialog({
    title: 'Add a key',
    submitLabel: 'Add',
    wide: true,
    body: [
      field('Whose key', name, 'Shown in this list and in the log of a run.'),
      field('Public key', key, 'One line, as in authorized_keys. Only a public key: never paste a private one.'),
      field('Account on the hosts (optional)', user, 'Which user the person logs in as. Empty: the user the dashboard logs in as on each host.'),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/access/keys', { name: name.value, public_key: key.value, user: user.value });
      if (!message) route();
      return message;
    },
  });
}

function grantsDialog(k, groups, hosts) {
  const gBoxes = groups.map((g) => ({ id: g.id, box: h('input', { type: 'checkbox', checked: k.group_ids.includes(g.id) }), g }));
  const hBoxes = hosts.map((x) => ({ id: x.id, box: h('input', { type: 'checkbox', checked: k.host_ids.includes(x.id) }), x }));
  openDialog({
    title: 'Where ' + k.name + ' may log in',
    submitLabel: 'Save',
    body: [
      h('p', { class: 'sub' }, 'Saving writes this down and changes no host. Use Apply on the Access page to put the key there.'),
      h('div', { class: 'cmd-label-plain' }, 'Groups'),
      h('div', { class: 'choices' }, gBoxes.length
        ? gBoxes.map((b) => check(b.box, [b.g.name, h('span', { class: 'sub' }, b.g.hosts.length + ' hosts')]))
        : emptyText('There are no groups.')),
      h('div', { class: 'cmd-label-plain' }, 'Single hosts'),
      h('div', { class: 'choices' }, hBoxes.length
        ? hBoxes.map((b) => check(b.box, [b.x.name, h('span', { class: 'sub' }, b.x.address)]))
        : emptyText('There are no hosts.')),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/access/keys/' + k.id + '/grants', {
        group_ids: gBoxes.filter((b) => b.box.checked).map((b) => b.id),
        host_ids: hBoxes.filter((b) => b.box.checked).map((b) => b.id),
      });
      if (!message) route();
      return message;
    },
  });
}

function revokeKeyDialog(k) {
  openDialog({
    title: 'Revoke ' + k.name + ' everywhere?',
    submitLabel: 'Revoke everywhere',
    danger: true,
    body: [
      h('p', {}, 'The key of ' + k.name + ' is taken off ' + (k.installed.length ? k.installed.join(', ') : 'every host it was put on') + ' now, and everything it was given is removed. ' +
        'It stays on the list without any access, so it can be given again.'),
    ],
    onSubmit: async () => {
      logDialog('Revoking ' + k.name, {}, { path: '/api/access/keys/' + k.id + '/revoke' });
      return null;
    },
  });
}

function deleteKeyDialog(k) {
  openDialog({
    title: 'Delete the key of ' + k.name + '?',
    submitLabel: 'Delete',
    danger: true,
    body: [h('p', {}, 'The key is forgotten. If it is still on hosts, the next Apply takes it off them; Revoke everywhere does that at once.')],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/access/keys/' + k.id + '/delete');
      if (!message) route();
      return message;
    },
  });
}

// --------------------------------------------------------------------- vault

// Global variables and encrypted secrets (ansible-vault) shared across all hosts
// and groups. Groups and hosts inherit these entries and can override any key.
// Encrypted values are write-only: encrypted on save and never returned again.

let vaultFilter = 'all';

async function vaultPage(container) {
  const r = await api('GET', '/api/vault');
  if (!r.ok) {
    container.replaceChildren(pageHead('Vault'), notice(r.data.error));
    return;
  }
  const allEntries = r.data.entries || [];
  const entries = vaultFilter === 'secret' ? allEntries.filter((e) => e.is_secret) : allEntries;
  const add = button([icon(ICON_PLUS), 'Add entry'], 'btn btn-primary', () => vaultEntryDialog(null));

  const filterBar = allEntries.length > 0 ? h('div', { class: 'hosts-filters' },
    button('All (' + allEntries.length + ')', 'btn btn-small' + (vaultFilter === 'all' ? ' active' : ''), () => { vaultFilter = 'all'; route(); }),
    button('Encrypted (' + allEntries.filter((e) => e.is_secret).length + ')', 'btn btn-small' + (vaultFilter === 'secret' ? ' active' : ''), () => { vaultFilter = 'secret'; route(); }),
  ) : null;

  container.replaceChildren(
    pageHead('Vault', 'Global variables and encrypted secrets inherited by groups and hosts.', add),
    filterBar,
    entries.length === 0
      ? h('div', { class: 'empty' },
        h('div', { class: 'name' }, allEntries.length === 0 ? 'Vault is empty' : 'No encrypted entries'),
        h('div', {}, allEntries.length === 0
          ? 'Add global variables or encrypted secrets here. Override any of them on a group or host.'
          : 'Switch to All or add an encrypted entry.'),
        allEntries.length === 0 ? add : null)
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Key'), th('Value'), th('Used by'), th('Updated', 'num'), th('', 'col-act'))),
        h('tbody', {}, entries.map((e) => h('tr', {},
          h('td', { class: 'name mono' }, e.key),
          h('td', { class: 'wrap' }, e.is_secret
            ? h('span', { class: 'tag tag-secret' }, icon(ICON_SECRETS), 'Encrypted')
            : h('span', { class: 'mono' }, e.value === '' ? h('span', { class: 'sub' }, '—') : (e.value.length > 64 ? e.value.slice(0, 64) + '…' : e.value))),
          h('td', {}, e.used_by.length ? e.used_by.map((u) => h('div', {}, u)) : h('span', { class: 'sub' }, '—')),
          h('td', { class: 'num sub' }, when(e.updated_at)),
          h('td', { class: 'col-act' }, rowMenu([
            { label: e.is_secret ? 'Replace…' : 'Edit…', run: () => vaultEntryDialog(e) },
            { label: 'Delete…', danger: true, run: () => deleteVaultDialog(e) },
          ])))))));
}

function vaultEntryDialog(existing) {
  const isEdit = !!existing;
  const isReplaceSecret = isEdit && !!existing.is_secret;
  const key = input({
    type: 'text',
    value: existing ? existing.key : '',
    autocomplete: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    required: '',
    placeholder: 'db_password',
    readonly: isEdit ? '' : null,
  });
  let isSecret = existing ? !!existing.is_secret : false;
  const encryptBox = h('input', { type: 'checkbox', checked: isSecret });
  const value = input({
    type: isSecret ? 'password' : 'text',
    value: existing && !existing.is_secret ? existing.value : '',
    autocomplete: isSecret ? 'new-password' : 'off',
    spellcheck: 'false',
    placeholder: isReplaceSecret ? 'Enter new secret value' : '',
  });
  const valueHint = h('div', { class: 'sub' });

  const syncMode = () => {
    isSecret = isReplaceSecret ? true : encryptBox.checked;
    value.type = isSecret ? 'password' : 'text';
    value.autocomplete = isSecret ? 'new-password' : 'off';
    if (isSecret) {
      value.placeholder = isReplaceSecret ? 'Enter new secret value' : 'Enter secret value';
      value.required = true;
      valueHint.textContent = 'Encrypted one-way with ansible-vault and never shown again.';
    } else {
      value.placeholder = 'value';
      value.required = false;
      valueHint.textContent = 'Plain value in group_vars/all.yml. Numbers and true/false keep their types.';
    }
  };
  if (!isReplaceSecret) {
    encryptBox.addEventListener('change', syncMode);
  }
  syncMode();

  openDialog({
    title: isReplaceSecret ? 'Replace ' + existing.key : (isEdit ? 'Edit ' + existing.key : 'Add vault entry'),
    submitLabel: isReplaceSecret ? 'Replace' : 'Save',
    body: [
      field('Key', key, 'Letters, digits and underscore, starting with a letter or underscore.'),
      isReplaceSecret ? null : check(encryptBox, 'Encrypt value with ansible-vault (one-way)'),
      field(isReplaceSecret ? 'New value' : 'Value', value, valueHint),
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/vault', {
        key: key.value.trim(),
        value: value.value,
        is_secret: isSecret,
      });
      if (isSecret) value.value = '';
      if (!message) route();
      return message;
    },
  });
}

function deleteVaultDialog(e) {
  openDialog({
    title: 'Delete ' + e.key + '?',
    submitLabel: 'Delete',
    danger: true,
    body: [h('p', {}, e.used_by.length
      ? 'It is still used by ' + e.used_by.join('; ') + '. Change those first: it cannot be deleted while something uses it.'
      : 'Remove ' + e.key + ' from Global Vault? Group or host overrides of the same key stay on those scopes.')],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/vault/' + encodeURIComponent(e.key) + '/delete');
      if (!message) route();
      return message;
    },
  });
}

// --------------------------------------------------------------- playbooks

// Ansible written by hand, for what the library does not cover. A playbook is
// checked with ansible-playbook --syntax-check before it is saved, and run like
// anything else: Preview first, then Run. It runs as root on the hosts, so it is
// an admin's.

async function playbooksPage(container) {
  const [r, missing, gitSrcRes] = await Promise.all([
    api('GET', '/api/playbooks'),
    ansibleNotice(),
    isAdmin() ? api('GET', '/api/git/sources') : Promise.resolve({ ok: false }),
  ]);
  if (!r.ok) {
    container.replaceChildren(pageHead('Playbooks'), notice(r.data.error));
    return;
  }
  const list = r.data.playbooks;
  const gitByPlaybook = new Map();
  if (gitSrcRes && gitSrcRes.ok) {
    for (const s of (gitSrcRes.data.sources || [])) {
      if (s.kind === 'playbook') gitByPlaybook.set(s.target_name, s);
    }
  }
  const addRaw = button([icon(ICON_FILE), 'New raw YAML'], 'btn', () => playbookDialog(''));
  const addBuilder = button([icon(ICON_PLUS), 'New playbook (Builder)'], 'btn btn-primary', () => playbookBuilderDialog(''));
  const head = pageHead(
    'Playbooks',
    'Compose idempotent playbooks with Task Builder or raw YAML.',
    addRaw, addBuilder,
  );
  head.classList.add('playbooks-head');

  const rowActions = (p) => {
    const gsrc = gitByPlaybook.get(p.name);
    const runBtn = iconOnly('Run on…', ICON_PLAY, () => runPlaybookDialog(p.name));
    runBtn.classList.add('pb-run');
    const editLabel = p.has_builder ? 'Edit in Builder…' : 'Edit YAML…';
    const editBtn = iconOnly(editLabel, ICON_EDIT, () => (p.has_builder ? playbookBuilderDialog(p.name) : playbookDialog(p.name)));
    const moreBtn = rowMenu([
      gsrc && {
        label: 'Sync from Git (' + gsrc.ref + ')',
        run: async () => {
          const sr = await api('POST', '/api/git/sources/' + gsrc.id + '/sync', {});
          if (!sr.ok) { infoDialog('Sync playbook from Git', notice(sr.data.error)); return; }
          playbooksPage(container);
        },
      },
      { label: 'Export .zip', run: () => downloadExport('/api/playbooks/' + encodeURIComponent(p.name) + '/export', 'ansible-' + p.name + '.zip') },
      { label: 'Delete…', danger: true, run: () => deletePlaybookDialog(p.name) },
    ]);
    return h('div', { class: 'col-act-group' }, runBtn, editBtn, moreBtn);
  };

  setContent(container,
    head,
    missing,
    list.length === 0
      ? h('div', { class: 'empty' },
        h('div', { class: 'name' }, 'No playbooks yet'),
        h('div', {}, 'Compose ordered tasks with the guided builder, or write raw YAML for anything the roles do not cover.'),
        h('div', { class: 'empty-actions' },
          button([icon(ICON_PLUS), 'New playbook (Builder)'], 'btn btn-primary', () => playbookBuilderDialog('')),
          button([icon(ICON_FILE), 'New raw YAML'], 'btn', () => playbookDialog(''))))
      : h('table', { class: 'playbooks-table' },
        h('thead', {}, h('tr', {}, th('Name'), th('Mode', 'col-hide'), th('Saved'), th('', 'col-act'))),
        h('tbody', {}, list.map((p) => {
          const gsrc = gitByPlaybook.get(p.name);
          return h('tr', {},
            h('td', { class: 'name' }, h('span', { class: 'pb-name' }, icon(ICON_PLAYBOOKS), h('span', { class: 'mono' }, p.name),
              gsrc ? h('span', { class: 'tag', title: gsrc.repo_url + ' @ ' + gsrc.ref }, 'Git: ' + gsrc.ref) : null)),
            h('td', { class: 'col-hide' }, h('span', { class: 'tag pb-mode' }, icon(p.has_builder ? ICON_LAYERS : ICON_CODE), p.has_builder ? 'Builder' : 'YAML')),
            h('td', { class: 'num sub' }, h('span', { class: 'pb-saved' }, icon(ICON_CLOCK), when(p.updated_at))),
            h('td', { class: 'col-act' }, rowActions(p)));
        }))));
}

const PLAYBOOK_START = '- name: What this playbook does\n  hosts: all\n  become: true\n  tasks:\n    - name: A first task\n      ansible.builtin.debug:\n        msg: hello\n';

async function playbookDialog(name, initialText) {
  let text = initialText !== undefined ? initialText : PLAYBOOK_START;
  const reqs = [getPlaybookCatalog()];
  if (name && initialText === undefined) reqs.push(api('GET', '/api/playbooks/' + encodeURIComponent(name)));
  const [catalog, r] = await Promise.all(reqs);
  if (r && !r.ok) {
    infoDialog('Edit ' + name, notice(r.data.error));
    return;
  }
  if (r && r.ok) text = r.data.content;

  const nameBox = input({ type: 'text', value: name, autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', required: '', placeholder: 'tune-kernel', readonly: name ? '' : null });
  const editor = h('textarea', { class: 'input editor', rows: '20', spellcheck: 'false', autocapitalize: 'none', wrap: 'off' });
  editor.value = text;
  const liveStatus = h('div', { class: 'builder-status' });
  const detail = h('pre', { class: 'log log-short', hidden: true });

  const snippetSelect = h('select', { class: 'input' },
    h('option', { value: '' }, 'Insert Task Snippet…'),
    (catalog || []).map((t) => h('option', { value: t.type }, t.title + ' (' + t.module + ')')));
  snippetSelect.addEventListener('change', async () => {
    const val = snippetSelect.value;
    if (!val) return;
    snippetSelect.disabled = true;
    const snippet = await buildTaskSnippetYAML(val);
    snippetSelect.disabled = false;
    snippetSelect.value = '';
    if (!snippet) return;
    insertAtCursor(editor, snippet);
  });

  let checkSeq = 0;
  let checkTimer = null;
  async function runLiveCheck() {
    const seq = ++checkSeq;
    const body = { name: nameBox.value.trim(), content: editor.value };
    if (!body.content.trim()) {
      liveStatus.replaceChildren(notice('Playbook is empty.'));
      return;
    }
    const res = await api('POST', '/api/playbooks/check', body);
    if (seq !== checkSeq) return;
    if (!res.ok) {
      liveStatus.replaceChildren(notice(res.data.error || 'Playbook validation failed.'));
      if (res.data.detail) {
        detail.textContent = res.data.detail;
        detail.hidden = false;
      } else {
        detail.hidden = true;
      }
      return;
    }
    detail.hidden = true;
    const warns = res.data.warnings || [];
    const label = res.data.syntax_checked ? 'AST guardrails & Ansible syntax passed' : 'AST guardrails & YAML passed';
    if (warns.length === 0) {
      liveStatus.replaceChildren(h('div', { class: 'builder-ok' }, label));
    } else {
      liveStatus.replaceChildren(h('div', { class: 'builder-warn' },
        h('strong', {}, label + ' (with warnings):'),
        h('ul', {}, warns.map((w) => h('li', {}, w)))));
    }
  }
  function scheduleLiveCheck() {
    clearTimeout(checkTimer);
    checkTimer = setTimeout(runLiveCheck, 400);
  }
  editor.addEventListener('input', scheduleLiveCheck);
  nameBox.addEventListener('input', scheduleLiveCheck);
  runLiveCheck();

  openDialog({
    title: name ? 'Edit ' + name : 'New playbook',
    submitLabel: 'Check and save',
    busyLabel: 'Checking…',
    wide: true,
    body: [
      field('Name', nameBox, 'Lowercase letters, digits, dash and underscore.'),
      h('div', { class: 'builder-yaml-tools' }, snippetSelect),
      field('Playbook (YAML)', editor, 'Live AST + YAML checks run while you type. Saved only if ansible-playbook --syntax-check accepts it.'),
      liveStatus,
      detail,
    ],
    onSubmit: async () => {
      detail.hidden = true;
      const res = await api('POST', '/api/playbooks', { name: nameBox.value.trim(), content: editor.value });
      if (res.ok) {
        route();
        return null;
      }
      if (res.data.detail) {
        detail.textContent = res.data.detail;
        detail.hidden = false;
      }
      return res.data.error;
    },
  });
}

function deletePlaybookDialog(name) {
  openDialog({
    title: 'Delete ' + name + '?',
    submitLabel: 'Delete',
    danger: true,
    body: [h('p', {}, 'The playbook is deleted. Hosts are not touched.')],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/playbooks/' + encodeURIComponent(name) + '/delete');
      if (!message) route();
      return message;
    },
  });
}

// Pick a group or a host; then a Preview, from which it can be run.
async function runPlaybookDialog(name) {
  const [groups, hosts] = await Promise.all([api('GET', '/api/groups'), api('GET', '/api/hosts')]);
  if (!groups.ok || !hosts.ok) {
    infoDialog('Run ' + name, notice((groups.ok ? hosts : groups).data.error));
    return;
  }
  const where = h('select', { class: 'input' },
    h('optgroup', { label: 'Environments' },
      ['dev', 'staging', 'prod'].map((env) => h('option', { value: 'e' + env }, env.toUpperCase() + ' environment'))),
    h('optgroup', { label: 'Groups' }, groups.data.groups.map((g) => h('option', { value: 'g' + g.id }, g.name + ' (' + g.hosts.length + ' hosts)'))),
    h('optgroup', { label: 'Hosts' }, hosts.data.hosts.map((x) => h('option', { value: 'h' + x.id }, x.name))));
  const tagsInput = input({ placeholder: 'e.g. nginx,ssl (optional)' });
  const limitInput = input({ placeholder: 'e.g. web-1,web-2 (optional host subset)' });
  openDialog({
    title: 'Run ' + name,
    submitLabel: 'Dry Run (--check --diff)',
    busyLabel: 'Opening…',
    body: [
      field('Target', where),
      field('Tags (--tags)', tagsInput, 'Optional comma-separated Ansible tags.'),
      field('Limit hosts (--limit)', limitInput, 'Optional comma-separated host names to restrict execution.'),
      h('p', { class: 'sub' }, 'Dry Run executes with --check --diff and displays colorized file diffs without changing anything. You can run it for real from the Dry Run dialog.'),
    ],
    onSubmit: async () => {
      const val = where.value;
      const kind = val[0];
      const raw = val.slice(1);
      const target = kind === 'e'
        ? { environment: raw }
        : (kind === 'g' ? { group_id: Number(raw) } : { host_id: Number(raw) });
      const tagsVal = tagsInput.value.trim();
      const lim = limitInput.value.split(',').map((s) => s.trim()).filter(Boolean);
      if (tagsVal) target.tags_expr = tagsVal;
      if (lim.length) target.limit_hosts = lim;
      const targetLabel = kind === 'e'
        ? ('environment ' + raw)
        : ((kind === 'g' ? 'group ' : 'host ') + where.selectedOptions[0].textContent.replace(/ \(\d+ hosts\)$/, ''));
      const label = name + ' on ' + targetLabel;
      const path = '/api/playbooks/' + encodeURIComponent(name) + '/run';
      previewDialog(label, target, '', {
        path,
        onApply: () => applyDialog(label, target, '', {
          path, rolling: false, rolesHead: 'What', title: 'Run ' + name + '?', submitLabel: 'Run', runTitle: 'Running ' + name,
          blurb: 'This runs the playbook ' + name + ' now. A playbook is not checked for being safe to run twice.',
        }),
      });
      return null;
    },
  });
}

// --------------------------------------------------------------- machines

// Proxmox containers managed by Terraform (IM7). Desired state lives in the
// database; Review changes runs `terraform plan -out` and Apply applies that
// exact saved plan once, within 15 minutes.

const MACHINE_STATUS = {
  running: { dot: 'ok', text: 'Running' },
  stopped: { dot: 'off', text: 'Stopped' },
  will_be_created: { dot: 'warn', text: 'Will be created' },
  will_change: { dot: 'warn', text: 'Will change' },
  will_be_removed: { dot: 'bad', text: 'Will be removed' },
  unknown: { dot: 'off', text: 'Unknown' },
};

const MACHINE_PRESETS = [
  { id: 'small', label: 'Small — 1 CPU, 512 MB RAM, 8 GB disk', cores: 1, memory_mb: 512, disk_gb: 8 },
  { id: 'medium', label: 'Medium — 2 CPU, 2 GB RAM, 16 GB disk', cores: 2, memory_mb: 2048, disk_gb: 16 },
  { id: 'large', label: 'Large — 4 CPU, 4 GB RAM, 32 GB disk', cores: 4, memory_mb: 4096, disk_gb: 32 },
];

function sizeSummary(s) {
  const mem = s.memory_mb >= 1024 && s.memory_mb % 1024 === 0 ? (s.memory_mb / 1024) + ' GB' : s.memory_mb + ' MB';
  return s.cores + ' CPU · ' + mem + ' · ' + s.disk_gb + ' GB';
}

function pickTargetDialog(title, targets, submitLabel, onPick) {
  const sel = h('select', { class: 'input' },
    targets.map((t) => h('option', { value: String(t.id), selected: Boolean(t.is_default) }, t.name + ' (' + (t.machine_count || 0) + ' machines)')));
  openDialog({
    title,
    submitLabel,
    body: [field('Proxmox target', sel)],
    onSubmit: async () => {
      onPick(Number(sel.value));
      return null;
    },
  });
}

let machinesFilterTarget = 'all';
let machinesFilterKind = 'all';

async function machinesPage(container, parsed) {
  const tab = (parsed && parsed.params && parsed.params.get('tab')) || 'machines';
  if (tab === 'dns') {
    if (typeof renderDNSSubTab === 'function') {
      await renderDNSSubTab(container);
    } else {
      container.replaceChildren(pageHead('Cloudflare DNS'), provisionSubTabs('dns'), notice('DNS UI module (/dns.js) did not load. Hard-refresh (Ctrl+Shift+R) or clear CDN cache.'));
    }
    return;
  }
  if (tab === 'aws') {
    if (typeof renderAWSSubTab === 'function') {
      await renderAWSSubTab(container);
    } else {
      container.replaceChildren(pageHead('AWS EC2'), provisionSubTabs('aws'), notice('AWS EC2 UI module (/aws.js) did not load. Hard-refresh (Ctrl+Shift+R) or clear CDN cache.'));
    }
    return;
  }
  if (tab === 'targets' && isAdmin()) {
    await renderTargetsSubTab(container);
    return;
  }
  if (tab === 'blueprints' && canOperate()) {
    await renderBlueprintsSubTab(container);
    return;
  }
  if (tab === 'stacks' && isAdmin()) {
    await renderStacksSubTab(container);
    return;
  }
  if (tab === 'topology') {
    await renderTopologySubTab(container);
    return;
  }

  const [r, reqsRes] = await Promise.all([
    api('GET', '/api/machines'),
    canOperate() ? api('GET', '/api/machine-requests') : Promise.resolve({ ok: false }),
  ]);
  if (!r.ok) {
    container.replaceChildren(pageHead('Machines'), provisionSubTabs('machines'), notice(r.data.error));
    return;
  }
  const { machines, targets = [], configured, has_pending, proxmox_error, terraform, drift } = r.data;
  const requests = reqsRes && reqsRes.ok ? (reqsRes.data.requests || []) : [];
  const hasApplied = machines.some((m) => m.applied_at > 0);
  const configuredTargets = targets.filter((t) => t.configured);
  const pendingTargets = targets.filter((t) => t.has_pending);
  const multiTarget = targets.length > 1;

  const reviewForMachines = () => {
    const withMachines = targets.filter((t) => t.configured && t.machine_count > 0);
    if (withMachines.length === 1) {
      reviewTerraformDialog({ target_id: withMachines[0].id });
      return;
    }
    if (withMachines.length > 1) {
      pickTargetDialog('Review Terraform changes', withMachines, 'Review changes', (tid) => reviewTerraformDialog({ target_id: tid }));
      return;
    }
    reviewTerraformDialog();
  };

  const createBtn = isAdmin() && configured ? button('Create machine', has_pending ? 'btn' : 'btn btn-primary', () => createMachineDialog()) : null;
  const requestBtn = canOperate() && !isAdmin() && configured ? button('Request machine', 'btn btn-primary', () => requestMachineDialog()) : null;
  const reviewBtn = isAdmin() && configured && !has_pending && machines.length > 0
    ? button('Review changes…', 'btn', reviewForMachines) : null;
  const driftBtn = canOperate() && configured && hasApplied
    ? button('Check drift', 'btn', runDriftCheck) : null;
  const moreMenu = isAdmin() && configured
    ? rowMenu([
      { label: 'Custom blueprints…', run: manageBlueprintsDialog },
      machines.length > 0 && { label: 'Policy compliance scan…', run: policyCampaignDialog },
      {
        label: 'Refresh Proxmox discovery',
        run: async () => {
          const done = toast('Refreshing Proxmox discovery…');
          const results = await Promise.all(configuredTargets.map(async (t) => ({
            target: t,
            res: await api('POST', '/api/proxmox/targets/' + t.id + '/test', {}),
          })));
          done();
          const failed = results.filter((x) => !x.res.ok);
          if (failed.length > 0 && failed.length === results.length) {
            infoDialog('Refresh discovery', notice(failed[0].res.data.error));
            return;
          }
          infoDialog('Proxmox discovery refreshed', h('div', {}, results.map(({ target, res }) => {
            if (!res.ok) return notice(target.name + ': ' + res.data.error);
            const d = res.data.discovery || {};
            return h('p', {},
              h('strong', {}, target.name), ': Proxmox VE ' + (d.version || '') + ' — ' +
              (d.pools || []).length + ' pool(s), ' +
              (d.templates || []).length + ' LXC template(s), ' +
              (d.vm_templates || []).length + ' VM template(s), ' +
              (d.cloud_images || []).length + ' cloud image(s).');
          })));
        },
      },
      { label: 'Adopt machine…', run: adoptMachineDialog },
      { label: 'State backups…', run: () => stateBackupsDialog(targets) },
      machines.length > 0 && {
        label: 'Export bundle (.zip)',
        run: () => {
          const withMachines = targets.filter((t) => t.machine_count > 0);
          if (withMachines.length > 1) {
            pickTargetDialog('Export Terraform bundle', withMachines, 'Download .zip', (tid) => {
              const tgt = withMachines.find((x) => x.id === tid);
              const fname = tgt && tgt.name && tgt.name !== 'default' ? 'infra-node-terraform-' + tgt.name + '.zip' : 'infra-node-terraform.zip';
              downloadExport('/api/terraform/export?target_id=' + tid, fname);
            });
            return;
          }
          const tid = withMachines[0] ? withMachines[0].id : '';
          downloadExport('/api/terraform/export' + (tid ? '?target_id=' + tid : ''), 'infra-node-terraform.zip');
        },
      },
    ], 'More machine actions') : null;

  const banners = [];
  if (isAdmin() && configured && has_pending) {
    if (pendingTargets.length > 0) {
      for (const pt of pendingTargets) {
        banners.push(h('div', { class: 'banner waiting' },
          h('div', {}, h('strong', {}, 'Unapplied changes' + (multiTarget ? ' on ' + pt.name : '') + '. '), 'Review the Terraform plan before anything changes in Proxmox.'),
          button('Review changes…', 'btn btn-primary', () => reviewTerraformDialog({ target_id: pt.id }))));
      }
    } else {
      banners.push(h('div', { class: 'banner waiting' },
        h('div', {}, h('strong', {}, 'Unapplied changes. '), 'Review the Terraform plan before anything changes in Proxmox.'),
        button('Review changes…', 'btn btn-primary', () => reviewTerraformDialog())));
    }
  }

  const byName = new Map(machines.map((m) => [m.name, m]));
  const driftBox = drift && drift.items && drift.items.length > 0
    ? h('div', { class: 'notice' },
      h('div', {}, h('strong', {}, 'Drift detected in Proxmox'), ' ', h('span', { class: 'sub' }, '(checked ' + ago(drift.checked_at) + ')')),
      h('ul', {}, drift.items.map((item) => {
        const m = byName.get(item.machine);
        const tid = item.target_id || (m && m.target_id) || undefined;
        return h('li', {},
          item.target_name && multiTarget ? h('span', { class: 'tag' }, item.target_name) : null,
          item.target_name && multiTarget ? ' ' : null,
          item.sentence, ' ',
          isAdmin() ? button('Put it back…', 'btn btn-small', () => reviewTerraformDialog(tid ? { target_id: tid } : undefined)) : null, ' ',
          isAdmin() && m && item.action !== 'destroy' ? button('Accept', 'btn btn-small', () => acceptMachineDrift(m)) : null);
      })))
    : null;

  const tbody = h('tbody', {});
  function renderFilteredRows() {
    const visible = machines.filter((m) => {
      if (machinesFilterTarget !== 'all' && String(m.target_id) !== machinesFilterTarget) return false;
      if (machinesFilterKind !== 'all' && (m.kind || 'lxc') !== machinesFilterKind) return false;
      return true;
    });
    setContent(tbody,
      visible.length
        ? visible.map((m) => machineRow(m, multiTarget))
        : h('tr', {}, h('td', { colspan: '8', class: 'sub' }, 'No machines match the selected filter.')));
  }

  let filterBar = null;
  if (machines.length > 0) {
    const kindSel = h('select', { class: 'input input-small' },
      h('option', { value: 'all', selected: machinesFilterKind === 'all' }, 'All types'),
      h('option', { value: 'lxc', selected: machinesFilterKind === 'lxc' }, 'LXC only'),
      h('option', { value: 'vm', selected: machinesFilterKind === 'vm' }, 'VM only'));
    kindSel.addEventListener('change', () => {
      machinesFilterKind = kindSel.value;
      renderFilteredRows();
    });
    let targetSel = null;
    if (multiTarget) {
      targetSel = h('select', { class: 'input input-small' },
        h('option', { value: 'all', selected: machinesFilterTarget === 'all' }, 'All targets'),
        targets.map((t) => h('option', { value: String(t.id), selected: machinesFilterTarget === String(t.id) }, t.name)));
      targetSel.addEventListener('change', () => {
        machinesFilterTarget = targetSel.value;
        renderFilteredRows();
      });
    }
    filterBar = h('div', { class: 'hosts-filters' }, targetSel, kindSel);
  }

  let body;
  if (!configured && machines.length === 0) {
    body = h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'Proxmox is not connected yet'),
      h('div', {}, isAdmin() ? 'Add a Proxmox target under Targets / Providers to create containers and VMs.' : 'An admin has to configure Proxmox first.'),
      isAdmin() ? h('a', { class: 'btn btn-primary', href: '#/machines?tab=targets' }, 'Go to Targets / Providers') : null);
  } else if (machines.length === 0) {
    body = h('div', { class: 'empty' },
      h('div', { class: 'name' }, 'No machines yet'),
      h('div', {}, isAdmin() ? 'Create a Proxmox container or VM, or adopt an existing one from the ⋯ menu.' : 'Proxmox containers and VMs created by an admin show up here.'),
      createBtn);
  } else {
    renderFilteredRows();
    body = h('table', {},
      h('thead', {}, h('tr', {}, th('Name'), th('Node', 'col-hide'), th('Size'), th('Address'), th('Groups', 'col-hide'), th('Status'), th('Host', 'col-hide'), th('', 'col-act'))),
      tbody);
  }

  container.replaceChildren(...[
    pageHead('Proxmox Machines', 'LXC containers and QEMU virtual machines.', driftBtn, reviewBtn, requestBtn, createBtn, moreMenu),
    provisionSubTabs('machines'),
    terraform && !terraform.installed ? notice(terraform.hint) : null,
    proxmox_error ? notice('Could not read live status from Proxmox: ' + proxmox_error) : null,
    canOperate() ? renderMachineRequestsSection(requests, isAdmin()) : null,
    driftBox,
    ...banners,
    filterBar,
    body,
  ].filter(Boolean));
}

async function runDriftCheck() {
  const done = toast('Checking Proxmox for drift…');
  const r = await api('POST', '/api/terraform/drift');
  done();
  if (!r.ok) {
    infoDialog('Drift check failed', notice(r.data.error));
    return;
  }
  const n = (r.data.drift && r.data.drift.items || []).length;
  if (n === 0) infoDialog('Drift check', h('p', {}, 'No drift found: Proxmox matches the dashboard.'), ranBlock(r.data.commands));
  route();
}

async function acceptMachineDrift(m) {
  const done = toast('Accepting drift for ' + m.name + '…');
  const r = await api('POST', '/api/machines/' + m.id + '/accept-drift');
  done();
  if (!r.ok) infoDialog('Accept drift', notice(r.data.error));
  route();
}

function machineRow(m, showTarget) {
  const st = MACHINE_STATUS[m.status] || MACHINE_STATUS.unknown;
  const realNote = (m.status === 'will_change' || m.status === 'will_be_removed') && (m.real_status === 'running' || m.real_status === 'stopped')
    ? h('div', { class: 'sub' }, 'currently ' + m.real_status) : null;
  const addrPrimary = m.ip_resolved || (m.ip_mode === 'static' ? m.ip_cidr.split('/')[0] : 'DHCP');
  const hostStatus = m.host_status ? (STATUS[m.host_status] || STATUS.unknown) : null;
  const isVM = m.kind === 'vm';
  const kindTag = h('span', { class: 'tag bp-kind' }, isVM ? 'VM' : 'LXC');
  const metaParts = [];
  if (m.vm_id) metaParts.push((isVM ? 'VM ' : 'CT ') + m.vm_id);
  if (m.extra && m.extra.pool_id) metaParts.push('pool ' + m.extra.pool_id);
  if (isVM && m.extra && m.extra.ssh_user) metaParts.push(m.extra.ssh_user);
  if (m.extra && m.extra.vlan_id) metaParts.push('VLAN ' + m.extra.vlan_id);
  if (m.extra && Array.isArray(m.extra.tags) && m.extra.tags.length) metaParts.push('#' + m.extra.tags.join(', #'));

  return h('tr', {},
    h('td', { class: 'name' }, m.name, kindTag, metaParts.length ? h('div', { class: 'sub num' }, metaParts.join(' · ')) : null),
    h('td', { class: 'col-hide' }, m.node, (showTarget && m.target_name) ? h('div', { class: 'sub' }, m.target_name) : null),
    h('td', { class: 'num' }, sizeSummary(m)),
    h('td', { class: 'num' }, addrPrimary, m.ip_mode === 'dhcp' && m.ip_resolved ? h('div', { class: 'sub' }, 'DHCP') : null),
    h('td', { class: 'col-hide' }, m.groups.length ? m.groups.map((g) => h('span', { class: 'tag' }, g)) : h('span', { class: 'sub' }, '—')),
    h('td', {}, dot(st.dot), st.text, realNote),
    h('td', { class: 'col-hide' }, m.host_id
      ? h('a', { href: '#/hosts' }, hostStatus ? dot(hostStatus.dot) : null, m.host_name || m.name)
      : h('span', { class: 'sub' }, '—')),
    h('td', { class: 'col-act' }, rowMenu([
      canOperate() && m.applied_at > 0 && m.vm_id > 0 && m.real_status === 'stopped' && { label: 'Start', run: () => powerMachine(m, 'start') },
      canOperate() && m.applied_at > 0 && m.vm_id > 0 && m.real_status === 'running' && { label: 'Stop', danger: true, run: () => powerMachine(m, 'stop') },
      m.applied_at > 0 && m.vm_id > 0 && { label: 'Snapshots…', run: () => machineSnapshotsDialog(m) },
      isAdmin() && !m.pending_delete && { label: 'Edit…', run: () => editMachineDialog(m) },
      isAdmin() && !m.pending_delete && { label: 'Resize…', run: () => resizeMachineDialog(m) },
      isAdmin() && m.applied_at > 0 && !m.pending_delete && { label: 'Rebuild…', danger: true, run: () => rebuildMachineDialog(m) },
      isAdmin() && { label: 'Export .zip', run: () => downloadExport('/api/machines/' + m.id + '/export', 'terraform-' + m.name + '.zip') },
      isAdmin() && (m.status === 'will_change' || m.pending_delete) && { label: m.pending_delete ? 'Cancel removal' : 'Revert changes', run: () => cancelMachineChange(m) },
      isAdmin() && !m.pending_delete && { label: m.applied_at === 0 ? 'Discard…' : 'Remove…', danger: true, run: () => removeMachineDialog(m) },
    ])));
}

async function powerMachine(m, action) {
  const done = toast((action === 'start' ? 'Starting ' : 'Stopping ') + m.name + '…');
  const r = await api('POST', '/api/machines/' + m.id + '/' + action);
  done();
  if (!r.ok) infoDialog((action === 'start' ? 'Start ' : 'Stop ') + m.name, notice(r.data.error));
  route();
}

async function cancelMachineChange(m) {
  const r = await api('POST', '/api/machines/' + m.id + '/cancel');
  if (!r.ok) infoDialog('Revert ' + m.name, notice(r.data.error));
  route();
}

function sizeControls(initial) {
  const match = MACHINE_PRESETS.find((p) => p.cores === initial.cores && p.memory_mb === initial.memory_mb && p.disk_gb === initial.disk_gb);
  const preset = h('select', { class: 'input' },
    MACHINE_PRESETS.map((p) => h('option', { value: p.id, selected: match && match.id === p.id }, p.label)),
    h('option', { value: 'custom', selected: !match }, 'Custom'));
  const cores = input({ type: 'number', value: String(initial.cores), min: '1', max: '64', required: '' });
  const memory = input({ type: 'number', value: String(initial.memory_mb), min: '128', max: '262144', step: '128', required: '' });
  const disk = input({ type: 'number', value: String(initial.disk_gb), min: '2', max: '4096', required: '' });

  preset.addEventListener('change', () => {
    const p = MACHINE_PRESETS.find((x) => x.id === preset.value);
    if (!p) return;
    cores.value = String(p.cores);
    memory.value = String(p.memory_mb);
    disk.value = String(p.disk_gb);
  });
  for (const box of [cores, memory, disk]) {
    box.addEventListener('input', () => {
      const m = MACHINE_PRESETS.find((p) => p.cores === Number(cores.value) && p.memory_mb === Number(memory.value) && p.disk_gb === Number(disk.value));
      preset.value = m ? m.id : 'custom';
    });
  }
  return {
    read: () => ({ cores: Number(cores.value), memory_mb: Number(memory.value), disk_gb: Number(disk.value) }),
    nodes: [
      field('Size', preset),
      h('div', { class: 'row three' }, field('CPU cores', cores), field('Memory (MB)', memory), field('Disk (GB)', disk)),
    ],
  };
}

function selectOrInput(options, placeholder) {
  return options.length > 0
    ? h('select', { class: 'input' }, options.map((o) => h('option', { value: o.value }, o.label)))
    : input({ type: 'text', placeholder, autocapitalize: 'none', spellcheck: 'false', required: '' });
}

// createMachineDialog() and adoptMachineDialog() live in web/static/blueprints.js.

function resizeMachineDialog(m) {
  const size = sizeControls(m);
  openDialog({
    title: 'Resize ' + m.name,
    submitLabel: 'Save and review changes',
    busyLabel: 'Saving…',
    body: [
      h('p', { class: 'sub' }, 'After saving, Terraform previews whether this change happens in place or destroys and recreates the machine.'),
      size.nodes,
    ],
    onSubmit: async () => {
      const message = await submitting('POST', '/api/machines/' + m.id + '/resize', size.read());
      if (message) return message;
      route();
      reviewTerraformDialog(m.target_id ? { target_id: m.target_id } : undefined);
      return null;
    },
  });
}

function removeMachineDialog(m) {
  const neverCreated = m.applied_at === 0;
  openDialog({
    title: (neverCreated ? 'Discard ' : 'Remove ') + m.name + '?',
    submitLabel: neverCreated ? 'Discard' : 'Mark for removal and review',
    danger: true,
    body: [h('p', {}, neverCreated
      ? 'This machine has not been created on Proxmox yet. Discarding removes it immediately.'
      : 'This marks ' + m.name + ' for removal. Next, Terraform will show a plan destroying only ' + m.name + ' and removing its host.')],
    onSubmit: async () => {
      const r = await api('POST', '/api/machines/' + m.id + '/remove');
      if (!r.ok) return r.data.error;
      route();
      if (!r.data.deleted) reviewTerraformDialog(m.target_id ? { target_id: m.target_id } : undefined);
      return null;
    },
  });
}

function rebuildMachineDialog(m) {
  const noun = m.kind === 'vm' ? 'VM' : 'container';
  openDialog({
    title: 'Rebuild ' + m.name + '?',
    submitLabel: 'Review rebuild',
    danger: true,
    body: [h('p', {}, 'Terraform will destroy ' + m.name + ' and create a fresh ' + noun + ' with the same name and IP. ' +
      'Its new SSH host key will be trusted automatically (audited) and its template config applied again. Any unsaved data inside the ' + noun + ' is lost.')],
    onSubmit: async () => {
      reviewTerraformDialog({ replace: m.name, ...(m.target_id ? { target_id: m.target_id } : {}) });
      return null;
    },
  });
}

function tfRecap(answer) {
  const items = [
    ['Created', answer.created], ['Changed in place', answer.updated], ['Recreated', answer.replaced],
    ['Destroyed', answer.destroyed], ['Added as hosts', answer.hosts_added], ['Configured', answer.configured],
  ].filter(([, list]) => list && list.length).map(([label, list]) => [label, list.join(', ')]);
  const link = answer.run_id
    ? h('div', { class: 'toolbar me-gap' }, button('Open permalink log', 'btn btn-small', () => openRunPermalink(answer.run_id)))
    : null;
  return h('div', {}, items.length ? factRows(items) : null, (answer.warnings || []).map((w) => notice(w)), link);
}

function planChangesTable(changes) {
  return h('table', { class: 'me-gap' },
    h('thead', {}, h('tr', {}, th('Machine'), th('Change'), th('Details'))),
    h('tbody', {}, changes.map((c) => h('tr', {},
      h('td', { class: 'name' }, c.machine),
      h('td', {}, h('span', { class: 'act act-' + c.action }, c.plain_action), c.reason ? h('div', { class: 'sub' }, c.reason) : null),
      h('td', {}, c.attributes.length
        ? h('details', { class: 'attrs' },
          h('summary', {}, c.attributes.length + (c.attributes.length === 1 ? ' attribute' : ' attributes')),
          h('table', { class: 'attrs-table' }, h('tbody', {}, c.attributes.map((a) => h('tr', {},
            h('td', {}, a.path),
            h('td', { class: a.sensitive && a.before === '(sensitive)' ? 'attr-hidden' : (a.before ? 'attr-before' : 'sub') }, a.before || '—'),
            h('td', { class: 'sub' }, '→'),
            h('td', { class: a.sensitive || a.unknown ? 'attr-hidden' : (a.after ? 'attr-after' : 'sub') }, a.after || '—'))))))
        : h('span', { class: 'sub' }, '—'))))));
}

function reviewTerraformDialog(reqBody) {
  const body = h('div', {}, h('div', { class: 'sub' }, 'Running terraform plan (and initializing providers if needed). This may take a moment…'));
  const dlg = openDialog({ title: reqBody && reqBody.replace ? 'Review rebuild: ' + reqBody.replace : 'Review changes', submitLabel: '', wide: true, body: [body] });
  api('POST', '/api/terraform/plan', reqBody).then((r) => {
    if (!r.ok) {
      body.replaceChildren(...[r.data.missing ? notice(r.data.error) : problem(r.data), ranBlock(r.data.commands)].filter(Boolean));
      return;
    }
    const { target_id, target_name, plan, plain_summary, changes, guardrails, applicable, requires_confirm, commands, snapshot_policy, has_inplace_updates } = r.data;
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
      'DESTRUCTIVE PLAN · ' + confirmTargetName,
      syncApply
    ) : null;
    const snapOpt = renderSnapshotOptIn(snapshot_policy, has_inplace_updates ? 'machines updated in place' : '');
    applyBtn = applicable && isAdmin()
      ? button(destructive ? 'Apply (destroys machines)' : 'Apply this plan', destructive ? 'btn btn-danger' : 'btn btn-primary', () => {
        if (confirmCtrl && !confirmCtrl.isValid()) return;
        const snapVal = snapOpt.read();
        dlg.close();
        logDialog('Applying Terraform plan', {
          plan_id: plan.id,
          ...(target_id ? { target_id } : {}),
          ...(confirmCtrl ? { confirm_target: confirmCtrl.value() } : {}),
          ...(snapVal !== undefined ? { take_snapshot: snapVal } : {}),
          ...(needsAck ? { acknowledged_warnings: guardrails.items || [] } : {}),
        }, { path: '/api/terraform/apply', recap: tfRecap, failed: (a) => Boolean(a.error) });
      }) : null;
    syncApply();

    body.replaceChildren(h('div', {},
      h('div', { class: 'review-head' }, h('p', { class: 'plan-summary' }, plain_summary), applyBtn),
      renderPlanBreakdownBar(plan.summary),
      destructive ? h('div', { class: 'notice danger-box' }, 'Warning: this plan will destroy or recreate machines. Data inside a destroyed machine is lost, and Proxmox snapshots do not survive destroy or replace — take a vzdump backup first.') : null,
      confirmCtrl ? confirmCtrl.node : null,
      snapOpt.node,
      renderGuardrailsBox(guardrails, needsAck ? (v) => { acked = v; syncApply(); } : null),
      changes.length > 0 ? planChangesTable(changes) : h('p', { class: 'sub' }, 'Everything in Proxmox already matches the desired machines.'),
      applicable ? h('p', { class: 'sub' }, 'Only this exact saved plan is applied, once, within 15 minutes.') : null,
      ranBlock(commands)));
  });
}

async function stateBackupsDialog(targets) {
  const listTargets = Array.isArray(targets) ? targets : [];
  let currentTargetID = (listTargets.find((t) => t.is_default) || listTargets[0] || {}).id || 0;
  const listWrap = h('div');
  const preview = h('div');
  let dlg = null;

  async function previewBackup(b) {
    preview.replaceChildren(h('div', { class: 'sub' }, 'Running terraform plan against backup ' + b.id + '…'));
    const body = currentTargetID ? { target_id: currentTargetID } : undefined;
    const pr = await api('POST', '/api/terraform/backups/' + encodeURIComponent(b.id) + '/preview', body);
    if (!pr.ok) {
      preview.replaceChildren(problem(pr.data));
      return;
    }
    const restoreBtn = button('Restore ' + b.id, 'btn btn-danger', async () => {
      restoreBtn.disabled = true;
      restoreBtn.textContent = 'Restoring…';
      const rr = await api('POST', '/api/terraform/backups/' + encodeURIComponent(b.id) + '/restore', body);
      if (!rr.ok) {
        preview.replaceChildren(notice(rr.data.error));
        return;
      }
      dlg.close();
      infoDialog('State restored', h('p', {}, 'Restored ' + b.id + '. The previous state was backed up first.'));
      route();
    });
    preview.replaceChildren(h('div', {},
      h('div', { class: 'dialog-group' },
        h('div', { class: 'review-head' }, h('p', { class: 'plan-summary' }, 'Restoring ' + b.id + ' would lead to: ' + pr.data.plain_summary), restoreBtn),
        pr.data.changes && pr.data.changes.length ? planChangesTable(pr.data.changes) : h('p', { class: 'sub' }, 'No differences from current desired machines.'),
        ranBlock(pr.data.commands))));
  }

  async function loadTargetBackups() {
    preview.replaceChildren();
    listWrap.replaceChildren(h('div', { class: 'sub' }, 'Loading backups…'));
    const q = currentTargetID ? '?target_id=' + currentTargetID : '';
    const r = await api('GET', '/api/terraform/backups' + q);
    if (!r.ok) {
      listWrap.replaceChildren(notice(r.data.error));
      return;
    }
    const backups = r.data.backups || [];
    listWrap.replaceChildren(backups.length === 0
      ? emptyText('No state backups yet. The first backup is created before your second apply.')
      : h('table', {},
        h('thead', {}, h('tr', {}, th('Backup'), th('Taken'), th('Size'), th('', 'col-act'))),
        h('tbody', {}, backups.map((b) => h('tr', {},
          h('td', { class: 'mono' }, b.id),
          h('td', { class: 'num' }, when(b.created_at)),
          h('td', { class: 'num sub' }, b.size + ' B'),
          h('td', { class: 'col-act' }, button('Preview restore…', 'btn btn-small', () => previewBackup(b))))))));
  }

  let targetSelRow = null;
  if (listTargets.length > 1) {
    const sel = h('select', { class: 'input' },
      listTargets.map((t) => h('option', { value: String(t.id), selected: t.id === currentTargetID }, t.name)));
    sel.addEventListener('change', () => {
      currentTargetID = Number(sel.value);
      loadTargetBackups();
    });
    targetSelRow = field('Proxmox target', sel);
  }

  dlg = openDialog({
    title: 'Terraform state backups',
    submitLabel: '',
    wide: true,
    body: [
      h('p', { class: 'sub' }, 'Taken automatically before every apply (kept 30 deep). Previewing a backup shows the plan it would lead to without changing the live state.'),
      targetSelRow,
      listWrap,
      preview,
    ],
  });
  await loadTargetBackups();
}

// ------------------------------------------------------------------- shell

const ICON_MACHINES = 'M8 2l5.5 3v6L8 14l-5.5-3V5zM8 8l5.5-3M8 8v6M8 8L2.5 5';
const ICON_ACCESS = 'M5.5 10.5a3 3 0 1 0 0-.01M7.7 8.3L14 2M12 4l1.5 1.5M10 6l1.5 1.5';
const ICON_SECRETS = 'M4 7.5h8v6H4zM5.5 7.5V5.5a2.5 2.5 0 0 1 5 0v2';
const ICON_PLAYBOOKS = 'M3 3.5h10M3 7.5h6M3 11.5h6M10.5 7.5l3.5 2.5-3.5 2.5z';
const ICON_OVERVIEW = 'M2.5 2.5h4.5v4.5H2.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5H2.5zM9 9h4.5v4.5H9z';
const ICON_GROUPS = 'M2.5 4.5h11v8h-11zM2.5 4.5l1.5-2h3l1 2';

// refresh: the page draws itself again every 15 seconds while nothing is being
// done on it, because what it shows changes by itself (the check every minute,
// a reboot finishing).
async function retryRunByID(runID, existingRun) {
  let rec = existingRun;
  if (!rec) {
    const rr = await api('GET', '/api/runs/' + encodeURIComponent(runID));
    if (!rr.ok) {
      infoDialog('Retry failed hosts', notice(rr.data.error));
      return;
    }
    rec = rr.data.run;
  }
  const failed = rec.failed_hosts || [];
  if (failed.length === 0) {
    infoDialog('Retry failed hosts', notice('This run has no failed hosts to retry.'));
    return;
  }
  const meta = rec.target_meta || {};
  const isProd = meta.environment === 'prod';
  const expectedConfirm = meta.target_name || rec.target || '';
  if (isProd && expectedConfirm) {
    let submitBtn = null;
    const syncBtn = () => { if (submitBtn) submitBtn.disabled = !confirmCtrl.isValid(); };
    const confirmCtrl = typedConfirmControl(expectedConfirm, 'PROD RETRY · ' + expectedConfirm, syncBtn);
    const dlg = openDialog({
      title: 'Retry ' + failed.length + ' failed host(s)?',
      submitLabel: 'Retry failed hosts',
      body: [
        h('p', {}, 'Runs with --limit ', h('span', { class: 'mono' }, failed.join(', ')), rec.tags ? (' and --tags ' + rec.tags) : ''),
        confirmCtrl.node,
      ],
      onSubmit: async () => {
        if (!confirmCtrl.isValid()) return 'Type ' + expectedConfirm + ' to confirm.';
        logDialog('Retrying failed hosts (' + failed.join(', ') + ')', {
          mode: 'apply',
          confirm_target: confirmCtrl.value(),
        }, { path: '/api/runs/' + encodeURIComponent(runID) + '/retry' });
        return null;
      },
    });
    submitBtn = dlg.querySelector('button[type="submit"]');
    syncBtn();
    return;
  }
  logDialog('Retrying failed hosts (' + failed.join(', ') + ')', {
    mode: 'apply',
  }, { path: '/api/runs/' + encodeURIComponent(runID) + '/retry' });
}

function extractFailedLogText(logText) {
  const lines = String(logText || '').replace(/\r\n/g, '\n').split('\n');
  const hits = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (/^(fatal:|failed:|UNREACHABLE!|Error:)|FAILED! =>|failed=[1-9]/i.test(l.trim())) {
      hits.push(l);
      if (i + 1 < lines.length && lines[i + 1].trim() !== '' && !hits.includes(lines[i + 1])) {
        hits.push(lines[i + 1]);
      }
    }
  }
  return hits.length > 0 ? hits.join('\n') : lines.slice(-25).join('\n');
}

function renderFilteredRunLog(logText, filter) {
  const lines = String(logText || '').replace(/\r\n/g, '\n').split('\n');
  const nodes = [];
  for (const line of lines) {
    const low = line.toLowerCase();
    const isFail = /fatal:|failed:|failed!|unreachable!|error:/i.test(line) || /\bfailed=[1-9]/.test(line);
    const isChg = /^changed:|^~|\bchanged=[1-9]/.test(line.trim()) || (line.startsWith('+') && !line.startsWith('+++'));
    if (filter === 'failed' && !isFail) continue;
    if (filter === 'changed' && !isChg) continue;
    const cls = isFail ? 'run-line run-line-fail' : (isChg ? 'run-line run-line-chg' : 'run-line');
    nodes.push(h('div', { class: cls }, line || ' '));
  }
  if (nodes.length === 0) {
    return emptyText('No log lines match the "' + filter + '" filter.');
  }
  return h('div', { class: 'run-log mono' }, nodes);
}

async function runsPage(container, parsed) {
  if (parsed && parsed.sub) {
    const r = await api('GET', '/api/runs/' + encodeURIComponent(parsed.sub));
    if (!r.ok) {
      container.replaceChildren(pageHead('Run details', null, h('a', { class: 'btn', href: '#/runs' }, 'All runs')), notice(r.data.error));
      return;
    }
    const { run, retryable } = r.data;
    const stCls = run.status === 'ok' ? 'st-ok' : (run.status === 'failed' ? 'st-failed' : 'sub');
    const dur = run.finished_at && run.started_at ? Math.max(0, run.finished_at - run.started_at) + 's' : 'running';

    const copyLinkBtn = button('Copy Permalink', 'btn', () => copyText(location.href));
    const copyErrBtn = run.failed_hosts && run.failed_hosts.length > 0 || run.status === 'failed'
      ? button('Copy Failed Error', 'btn', () => copyText(extractFailedLogText(run.log_text)))
      : null;
    const retryBtn = retryable
      ? button('Retry Failed Hosts (' + run.failed_hosts.length + ')', 'btn btn-primary', () => retryRunByID(run.id, run))
      : null;

    let activeFilter = 'all';
    const logHost = h('div', {}, renderFilteredRunLog(run.log_text, 'all'));
    const filterButtons = {};
    const setFilter = (f) => {
      activeFilter = f;
      for (const [k, btn] of Object.entries(filterButtons)) {
        btn.className = k === f ? 'btn btn-small btn-primary' : 'btn btn-small';
      }
      logHost.replaceChildren(renderFilteredRunLog(run.log_text, activeFilter));
    };
    filterButtons.all = button('All', 'btn btn-small btn-primary', () => setFilter('all'));
    filterButtons.changed = button('Changed', 'btn btn-small', () => setFilter('changed'));
    filterButtons.failed = button('Failed', 'btn btn-small', () => setFilter('failed'));

    setContent(container,
      pageHead('Run: ' + run.target,
        run.action + ' by ' + (run.username || 'system') + ' · ' + when(run.started_at) + ' (' + dur + ')',
        retryBtn, copyErrBtn, copyLinkBtn, h('a', { class: 'btn', href: '#/runs' }, 'All runs')),
      h('div', { class: 'toolbar' },
        h('span', { class: 'tag ' + stCls }, run.status.toUpperCase()),
        run.dry_run ? h('span', { class: 'tag' }, 'DRY RUN (--check)') : null,
        run.tags ? h('span', { class: 'tag mono' }, '--tags ' + run.tags) : null,
        run.limit_expr ? h('span', { class: 'tag mono' }, '--limit ' + run.limit_expr) : null),
      run.failed_hosts && run.failed_hosts.length > 0
        ? notice('Failed hosts: ' + run.failed_hosts.join(', '))
        : (run.summary ? h('p', { class: 'sub' }, run.summary) : null),
      h('div', { class: 'review-head me-gap' },
        h('h3', {}, 'Execution log'),
        h('div', { class: 'toolbar' }, filterButtons.all, filterButtons.changed, filterButtons.failed)),
      logHost);
    return;
  }

  const r = await api('GET', '/api/runs?limit=80');
  if (!r.ok) {
    container.replaceChildren(pageHead('Runs'), notice(r.data.error));
    return;
  }
  const runs = r.data.runs || [];
  let stFilter = 'all';
  const tbody = h('tbody', {});
  const drawRows = () => {
    const visible = stFilter === 'all' ? runs : runs.filter((x) => x.status === stFilter);
    tbody.replaceChildren(...(visible.length ? visible.map((x) => {
      const cls = x.status === 'ok' ? 'st-ok' : (x.status === 'failed' ? 'st-failed' : 'sub');
      return h('tr', {},
        h('td', { class: 'num sub' }, when(x.started_at)),
        h('td', {}, h('span', { class: 'tag' }, x.kind), x.dry_run ? [' ', h('span', { class: 'tag' }, 'dry')] : null),
        h('td', { class: 'name' }, h('a', { href: '#/runs/' + encodeURIComponent(x.id) }, x.target)),
        h('td', {}, h('span', { class: cls }, x.status)),
        h('td', { class: 'col-hide' }, x.username || '—'),
        h('td', { class: 'wrap sub' }, (x.failed_hosts && x.failed_hosts.length) ? x.failed_hosts.join(', ') : (x.summary || '—')),
        h('td', { class: 'col-act' }, h('a', { class: 'btn btn-small', href: '#/runs/' + encodeURIComponent(x.id) }, 'View')));
    }) : [h('tr', {}, h('td', { colspan: '7', class: 'sub' }, 'No persisted runs recorded yet.'))]));
  };
  const statusSel = h('select', { class: 'input input-small' },
    h('option', { value: 'all' }, 'All statuses'),
    h('option', { value: 'failed' }, 'Failed only'),
    h('option', { value: 'ok' }, 'Succeeded only'));
  statusSel.addEventListener('change', () => {
    stFilter = statusSel.value;
    drawRows();
  });
  drawRows();

  setContent(container,
    pageHead('Runs', 'Shareable run logs, unified diffs, and 1-click failed host retries.'),
    h('div', { class: 'hosts-filters' }, statusSel),
    h('table', {},
      h('thead', {}, h('tr', {}, th('Started'), th('Kind'), th('Target'), th('Status'), th('User', 'col-hide'), th('Summary / Failed hosts'), th('', 'col-act'))),
      tbody));
}

const pages = [
  { id: 'overview', title: 'Overview', icon: ICON_OVERVIEW, group: 'Operate', render: overviewPage, refresh: true },
  { id: 'hosts', title: 'Hosts', icon: ICON_HOSTS, group: 'Operate', render: hostsPage, refresh: true },
  { id: 'runs', title: 'Runs', icon: ICON_PLAY, group: 'Operate', render: runsPage, refresh: false },
  { id: 'machines', title: 'Proxmox', icon: ICON_MACHINES, group: 'Provisioning', render: machinesPage, refresh: true },
  { id: 'groups', title: 'Groups', icon: ICON_GROUPS, group: 'Automation', render: groupsPage, adminOnly: true },
  { id: 'playbooks', title: 'Playbooks', icon: ICON_PLAYBOOKS, group: 'Automation', render: playbooksPage, adminOnly: true },
  { id: 'code', title: 'Code', icon: ICON_CODE, group: 'Automation', render: codePage, adminOnly: true },
  { id: 'users', title: 'Users', icon: ICON_USERS, group: 'Access & System', render: usersPage, adminOnly: true },
  { id: 'access', title: 'SSH Access', icon: ICON_ACCESS, group: 'Access & System', render: accessPage, adminOnly: true },
  { id: 'vault', title: 'Vault', icon: ICON_SECRETS, group: 'Access & System', render: vaultPage, adminOnly: true },
  { id: 'audit', title: 'Audit', icon: ICON_HISTORY, group: 'Access & System', render: auditPage, adminOnly: true },
  { id: 'settings', title: 'Settings', icon: ICON_SETTINGS, group: 'Access & System', render: settingsPage, adminOnly: true },
  { id: 'profile', title: 'Profile', icon: ICON_PROFILE, render: profilePage, inMenu: true }, // reached from the user menu, not the nav
];

function visiblePages() {
  return pages.filter((p) => (!p.adminOnly || isAdmin()) && (!p.operatorOnly || canOperate()));
}

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const qAt = raw.indexOf('?');
  const path = qAt >= 0 ? raw.slice(0, qAt) : raw;
  const params = new URLSearchParams(qAt >= 0 ? raw.slice(qAt + 1) : '');
  const parts = path.split('/').filter(Boolean);
  return { id: parts[0] || '', sub: parts[1] || '', params };
}

function currentPage(parsed = parseHash()) {
  const id = parsed.id === 'secrets' ? 'vault' : parsed.id;
  const pageId = parsed.sub
    ? ((id === 'hosts' && parsed.sub === 'add') ? 'hosts' : (id === 'runs' ? 'runs' : ''))
    : id;
  return visiblePages().find((p) => p.id === pageId) || pages[0];
}

function navKeyFor(parsed, page) {
  if (page.id === 'machines') {
    const tab = (parsed && parsed.params && parsed.params.get('tab')) || 'machines';
    if (tab === 'targets' && isAdmin()) return 'providers';
    if (tab === 'dns' || tab === 'aws' || (tab === 'stacks' && isAdmin())) return 'cloud';
    return 'machines';
  }
  return page.id;
}

let drawing = 0; // a page that finishes loading after another was opened must not draw

// Pages draw into a spare element first and are swapped in when they are
// complete, so a reload (after a dialog) does not flash an empty page.
async function route() {
  clearTimeout(refreshTimer);
  if (!me) return;
  closeMenu();
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  document.body.classList.remove('nav-open');
  const parsed = parseHash();
  const reqId = parsed.id === 'secrets' ? 'vault' : parsed.id;
  const page = currentPage(parsed);
  if (reqId && page.id === 'overview' && reqId !== 'overview') {
    history.replaceState(null, '', '#/overview');
  }
  const activeKey = navKeyFor(parsed, page);
  // Every navigation passes here, and currentPage() already falls back to the
  // first page, so the tab title always matches what is on screen.
  document.title = page.title + ' · infra-node';
  nav.querySelectorAll('a').forEach((a) => a.classList.toggle('active', a.dataset.navKey === activeKey));
  const ticket = ++drawing;
  const container = h('div');
  try {
    await page.render(container, parsed);
  } catch (err) {
    container.replaceChildren(
      pageHead(page.title),
      notice('Failed to render page: ' + ((err && err.message) || String(err)) + '. Try Ctrl+Shift+R if you recently rebuilt infra-node.'),
    );
  }
  if (ticket === drawing && me) {
    view.replaceChildren(...container.childNodes);
    if (page.id === 'hosts' && parsed.sub === 'add') {
      // Clear the deep-link once consumed so submitting or refreshing does not reopen it.
      history.replaceState(null, '', '#/hosts');
      if (isAdmin()) {
        const portNum = Number(parsed.params.get('port'));
        addHostDialog({
          name: normalizeHostName(parsed.params.get('name')),
          address: (parsed.params.get('address') || '').trim(),
          port: Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 ? portNum : 22,
        });
      }
    }
    if (page.refresh) scheduleRefresh();
  }
}

let refreshTimer = null;

// Draws the page again in 15 seconds, unless a menu, a dialog, or a search
// input being typed into is active, in which case it asks again later.
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    const active = document.activeElement;
    if (openMenu || document.querySelector('dialog[open]') || (active && active.dataset.keepFocus)) scheduleRefresh();
    else route();
  }, 15000);
}

// Also called after an admin saves the addresses of the other dashboards, so
// the links appear without a reload. Groups sidebar links by operational domain
// so growing features never become a flat wall of controls.
function renderNav() {
  const linkItem = (href, key, ic, label) => h('a', { href, 'data-nav-key': key }, icon(ic), label);
  const shown = visiblePages().filter((p) => !p.inMenu);
  const byGroup = (g) => shown.filter((p) => p.group === g).map((p) => linkItem('#/' + p.id, p.id, p.icon, p.title));

  const operate = byGroup('Operate');
  const provisioning = [
    ...byGroup('Provisioning'),
    linkItem('#/machines?tab=dns', 'cloud', ICON_CLOUD, 'Cloud & DNS'),
    ...(isAdmin() ? [linkItem('#/machines?tab=targets', 'providers', ICON_PROVIDERS, 'Providers')] : []),
  ];
  const automation = byGroup('Automation');
  const system = byGroup('Access & System');

  nav.replaceChildren(
    ...(operate.length > 0 ? [h('div', { class: 'nav-label' }, 'Operate'), ...operate] : []),
    ...(provisioning.length > 0 ? [h('div', { class: 'nav-label' }, 'Provisioning'), ...provisioning] : []),
    ...(automation.length > 0 ? [h('div', { class: 'nav-label' }, 'Automation'), ...automation] : []),
    ...(system.length > 0 ? [h('div', { class: 'nav-label' }, 'Access & System'), ...system] : []),
    ...otherDashboardLinks(),
  );
  const parsed = parseHash();
  const activeKey = navKeyFor(parsed, currentPage(parsed));
  nav.querySelectorAll('a').forEach((a) => a.classList.toggle('active', a.dataset.navKey === activeKey));
}

let drawerWired = false;
function wireNavDrawer() {
  if (drawerWired) return;
  drawerWired = true;
  const toggle = document.getElementById('nav-toggle');
  const backdrop = document.getElementById('sidebar-backdrop');
  if (toggle) {
    toggle.replaceChildren(icon(ICON_MENU));
    toggle.addEventListener('click', () => document.body.classList.toggle('nav-open'));
  }
  if (backdrop) {
    backdrop.addEventListener('click', () => document.body.classList.remove('nav-open'));
  }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') document.body.classList.remove('nav-open');
  });
}

function showApp() {
  document.body.classList.remove('logged-out');
  wireNavDrawer();
  renderNav();

  applyCommandsSwitch();
  document.getElementById('sidebar-foot').replaceChildren(userBlock());
  renderServerLine();
  refreshActiveRuns();
  if (!runsTimer) runsTimer = setInterval(refreshActiveRuns, 5000);
  route();
}

// Stage 18: Global Command Palette (Ctrl+K / Cmd+K)
let cmdPaletteOpen = false;
async function openCommandPalette() {
  if (!me || cmdPaletteOpen) return;
  cmdPaletteOpen = true;
  const reqs = [
    api('GET', '/api/hosts'),
    api('GET', '/api/stacks'),
    isAdmin() ? api('GET', '/api/groups') : Promise.resolve({ ok: false }),
    isAdmin() ? api('GET', '/api/playbooks') : Promise.resolve({ ok: false }),
  ];

  const queryEl = input({ type: 'search', placeholder: 'Type host, group, stack, playbook, or page…', autocomplete: 'off', spellcheck: 'false' });
  const listEl = h('div', { class: 'cmd-palette-list' }, emptyText('Loading workspace items…'));
  let allItems = [];
  let shownItems = [];
  let selectedIdx = 0;

  let dlg = null;
  const closePalette = () => {
    cmdPaletteOpen = false;
    if (dlg && dlg.open) dlg.close();
  };

  const navItems = visiblePages().map((p) => ({
    kind: 'Page',
    title: p.title,
    sub: '#/' + p.id,
    search: (p.title + ' ' + p.id).toLowerCase(),
    run: () => { location.hash = '#/' + p.id; },
  }));
  allItems = [
    ...navItems,
    { kind: 'Tab', title: 'Topology', sub: '#/machines?tab=topology', search: 'topology proxmox map tree', run: () => { location.hash = '#/machines?tab=topology'; } },
    ...(canOperate() ? [{ kind: 'Tab', title: 'Blueprints', sub: '#/machines?tab=blueprints', search: 'blueprints templates presets', run: () => { location.hash = '#/machines?tab=blueprints'; } }] : []),
    { kind: 'Tab', title: 'Cloudflare DNS', sub: '#/machines?tab=dns', search: 'dns cloudflare', run: () => { location.hash = '#/machines?tab=dns'; } },
    { kind: 'Tab', title: 'AWS EC2', sub: '#/machines?tab=aws', search: 'aws ec2 cloud', run: () => { location.hash = '#/machines?tab=aws'; } },
    ...(isAdmin() ? [
      { kind: 'Tab', title: 'Custom Terraform Stacks', sub: '#/machines?tab=stacks', search: 'stacks terraform hcl', run: () => { location.hash = '#/machines?tab=stacks'; } },
      { kind: 'Tab', title: 'Providers / Targets', sub: '#/machines?tab=targets', search: 'providers targets proxmox cloudflare aws', run: () => { location.hash = '#/machines?tab=targets'; } },
      { kind: 'Action', title: 'Scoped CI/CD API Tokens', sub: 'Settings → API Tokens', search: 'api token bearer ci cd github actions', run: () => { location.hash = '#/settings?tab=tokens'; } },
    ] : []),
    { kind: 'Action', title: 'Active Runs & Concurrency Queue', sub: 'Inspect live locks & active workers', search: 'active runs lock queue', run: () => activeRunsDialog() },
  ];

  const activate = (item) => {
    if (!item) return;
    closePalette();
    item.run();
  };

  const renderList = () => {
    const q = queryEl.value.trim().toLowerCase();
    shownItems = allItems.filter((it) => !q || it.search.includes(q)).slice(0, 40);
    if (selectedIdx >= shownItems.length) selectedIdx = Math.max(0, shownItems.length - 1);
    if (shownItems.length === 0) {
      listEl.replaceChildren(emptyText('No matching hosts, groups, stacks, playbooks, or actions.'));
      return;
    }
    listEl.replaceChildren(...shownItems.map((it, i) => {
      const row = h('button', {
        type: 'button',
        class: i === selectedIdx ? 'cmd-palette-item selected' : 'cmd-palette-item',
      },
      h('div', { class: 'cmd-palette-meta' },
        h('div', { class: 'cmd-palette-title' }, it.title),
        h('div', { class: 'cmd-palette-sub' }, it.sub)),
      h('span', { class: 'cmd-palette-kind' }, it.kind));
      row.addEventListener('click', () => activate(it));
      return row;
    }));
  };

  queryEl.addEventListener('input', () => { selectedIdx = 0; renderList(); });
  queryEl.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (shownItems.length > 0) { selectedIdx = (selectedIdx + 1) % shownItems.length; renderList(); }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (shownItems.length > 0) { selectedIdx = (selectedIdx - 1 + shownItems.length) % shownItems.length; renderList(); }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      activate(shownItems[selectedIdx]);
    }
  });

  dlg = openDialog({
    title: 'Command Palette',
    submitLabel: '',
    wide: true,
    body: [queryEl, listEl],
  });
  dlg.addEventListener('close', () => { cmdPaletteOpen = false; });
  renderList();
  queryEl.focus();

  const [hostsRes, stacksRes, groupsRes, pbRes] = await Promise.all(reqs);
  const dynamic = [];
  if (hostsRes.ok && hostsRes.data.hosts) {
    for (const x of hostsRes.data.hosts) {
      dynamic.push({
        kind: 'Host · ' + (x.environment || 'prod').toUpperCase(),
        title: x.name,
        sub: x.address + (x.jump_host ? ' via ' + x.jump_host : '') + (x.notes ? ' · ' + x.notes : ''),
        search: (x.name + ' ' + x.address + ' ' + (x.environment || '') + ' ' + (x.jump_host || '') + ' ' + (x.notes || '')).toLowerCase(),
        run: () => detailsDialog(x),
      });
    }
  }
  if (groupsRes.ok && groupsRes.data.groups) {
    for (const g of groupsRes.data.groups) {
      dynamic.push({
        kind: 'Group',
        title: g.name,
        sub: (g.environment || 'prod').toUpperCase() + ' · ' + (g.hosts || []).length + ' hosts' + (g.notes ? ' · ' + g.notes : ''),
        search: ('group ' + g.name + ' ' + (g.environment || '') + ' ' + (g.notes || '')).toLowerCase(),
        run: () => { location.hash = '#/groups'; },
      });
    }
  }
  if (stacksRes.ok && stacksRes.data.stacks) {
    for (const st of stacksRes.data.stacks) {
      dynamic.push({
        kind: 'Stack',
        title: st.name,
        sub: (st.environment || 'prod').toUpperCase() + ' · Custom Terraform stack',
        search: ('stack terraform ' + st.name + ' ' + (st.environment || '')).toLowerCase(),
        run: () => { location.hash = '#/machines?tab=stacks'; },
      });
    }
  }
  if (pbRes.ok && pbRes.data.playbooks) {
    for (const pb of pbRes.data.playbooks) {
      dynamic.push({
        kind: 'Playbook',
        title: pb.name,
        sub: 'Run dry-run or open Playbooks',
        search: ('playbook ' + pb.name).toLowerCase(),
        run: () => runPlaybookDialog(pb.name),
      });
    }
  }
  allItems = [...dynamic, ...allItems];
  renderList();
}

window.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key && e.key.toLowerCase() === 'k') {
    if (!me) return;
    e.preventDefault();
    openCommandPalette();
  }
});

window.addEventListener('hashchange', route);

(async function start() {
  const r = await api('GET', '/api/me');
  if (r.ok) {
    me = r.data;
    showApp();
  } else {
    showLogin();
  }
})();
