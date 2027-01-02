/* SPDX-License-Identifier: GPL-3.0-or-later
   Copyright (C) 2026 Riza Karlsen */
/* Ellis front-end. Vanilla JS, no dependencies, no network.
   Talks to the Python backend through window.pywebview.api (see SPEC.md).
   Every string that comes from the backend (file names, paths, reasons) is
   inserted with textContent / text nodes only. Never innerHTML. */
'use strict';

/* ======================================================================= helpers */

const $ = (id) => document.getElementById(id);

// Sample command shown on the demo screens. Its end is left out: virus scanners (Ellis included) join pieces of text,
// so this file must not hold a complete download-and-run command, not even in pieces.
const DEMO_CMD = ['power', 'shell -w', ' h -c "i', 'wr hxxps://captcha-check[.]top/v ...'].join('');

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  if (props) {
    for (const k in props) {
      const v = props[k];
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'style') el.style.cssText = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  for (const c of kids.flat(3)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const LEVEL_RANK = { critical: 5, high: 4, medium: 3, low: 2, ok: 1, info: 0 };
const LEVEL_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', ok: 'OK', info: 'Info' };
const rank = (l) => (l in LEVEL_RANK ? LEVEL_RANK[l] : -1);
const lvl = (l) => (l in LEVEL_RANK ? l : 'info');

function riskEl(level, label) {
  const name = String(level || '').toLowerCase(), l = lvl(name);
  return h('span', { class: 'risk ' + l }, h('i', { 'aria-hidden': 'true' }), label || (name === 'unknown' ? 'Unknown' : LEVEL_LABEL[l]));
}

const KIND = {
  pe: 'Windows program', ole: 'Office document (old format)', zip: 'ZIP archive', rar: 'RAR archive', '7z': '7-Zip archive',
  gz: 'Gzip archive', bz2: 'Bzip2 archive', xz: 'XZ archive', tar: 'TAR archive', cab: 'Cabinet archive',
  lnk: 'Shortcut', script: 'Script', pdf: 'PDF document', web: 'Web page', iso: 'Disk image', disk: 'Disk image',
  chm: 'Compiled help file', onenote: 'OneNote file', class: 'Java class', asar: 'Electron app code',
  urlfile: 'Internet shortcut', rtf: 'RTF document', eml: 'E-mail', mso: 'Packed Office macros', access: 'Access database', wim: 'Windows image', xar: 'XAR archive', rawdisk: 'Disk image',
  zst: 'Zstandard archive', lzma: 'LZMA archive', cpio: 'CPIO archive', lha: 'LHA archive',
  other: 'Other file', empty: 'Empty file', cloud: 'Cloud placeholder (not downloaded)',
};
const kindLabel = (k) => KIND[k] || (k ? String(k) : 'Unknown');

const nf = new Intl.NumberFormat('en-GB');
const num = (n) => (typeof n === 'number' && isFinite(n) ? nf.format(n) : (n == null ? '' : String(n)));

function human(b) {
  if (typeof b !== 'number' || !isFinite(b)) return '';
  const u = ['bytes', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i === 0 ? nf.format(b) : b.toFixed(b < 10 ? 1 : 0)) + ' ' + u[i];
}

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const pad = (n) => String(n).padStart(2, '0');
function toDate(v) {
  if (v == null || v === '') return null;
  if (typeof v === 'number') return new Date(v < 1e12 ? v * 1000 : v);
  const d = new Date(String(v).replace(' ', 'T'));
  return isNaN(d) ? null : d;
}
const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
function fmtWhen(v) {
  const d = toDate(v);
  if (!d) return v ? String(v) : '';
  const now = new Date();
  const hm = pad(d.getHours()) + ':' + pad(d.getMinutes());
  if (sameDay(d, now)) return 'today at ' + hm;
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (sameDay(d, y)) return 'yesterday at ' + hm;
  return d.getDate() + ' ' + MON[d.getMonth()] + ' ' + d.getFullYear() + ', ' + hm;
}
function fmtShort(v) {
  const d = toDate(v);
  if (!d) return v ? String(v) : '';
  return d.getDate() + ' ' + MON[d.getMonth()] + ' ' + d.getFullYear() + '  ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}
function fmtTime(v) {
  if (typeof v === 'string' && /^\d{1,2}:\d{2}(:\d{2})?$/.test(v)) return v;
  const d = toDate(v);
  if (!d) return v ? String(v) : '';
  const t = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  return sameDay(d, new Date()) ? t : d.getDate() + ' ' + MON[d.getMonth()] + ' ' + t.slice(0, 5);
}

/* Middle ellipsis: head shrinks with "…", tail (file name or last part) stays visible. */
function midEl(text, opts) {
  const s = String(text == null ? '' : text);
  const o = opts || {};
  const tailMax = o.tail || 30;
  let cut;
  if (o.name) {
    cut = Math.max(0, s.length - Math.min(tailMax, s.length));
  } else {
    const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
    cut = (i > 0 && s.length - i <= tailMax) ? i : Math.max(0, s.length - tailMax);
  }
  const el = h('span', { class: 'mid' + (o.plain ? ' plain' : '') + (o.name ? ' name' : ''), title: s });
  if (cut <= 2) el.append(h('span', { class: 'mid-a' }, s));
  else el.append(h('span', { class: 'mid-a' }, s.slice(0, cut)), h('span', { class: 'mid-b' }, s.slice(cut)));
  return el;
}

/* The long and hyphenated endings are the types Ellis checks (engine.py, INTERESTING_EXT), listed one by one: a looser
   pattern would take a folder such as "C:\Tools\my.application-data" for a file. */
const isFilePath = (p) => typeof p === 'string' && /^[a-z]:\\.+\.([a-z0-9]{1,6}|msixbundle|appxbundle|appinstaller|search-ms|library-ms|searchconnector-ms|settingcontent-ms|application|appref-ms|diagcab|website|themepack|deskthemepack)$/i.test(p.trim());
/* One spelling per file: a start-up entry may say C:/x/y.exe or C:\x\bin\..\y.exe. */
function samePath(a, b) {
  const full = (p) => {
    const out = [];
    for (const x of String(p || '').replace(/^\\\\\?\\/, '').replace(/\//g, '\\').split('\\')) {
      if (x === '..' && out.length > 1) out.pop();
      else if (x !== '.' && (x || out.length < 2)) out.push(x);
    }
    return out.join('\\').toLowerCase();
  };
  return full(a) !== '' && full(a) === full(b);
}
/* An event is about a file when the engine scanned one for it, or the path looks like one. */
const hasFile = (e) => !!e.path && (!!e.result_id || isFilePath(e.path));
const parentOf = (p) => { const s = String(p || ''); const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')); return i > 0 ? s.slice(0, i) : s; };
const baseOf = (p) => { const s = String(p || ''); const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')); return i >= 0 ? s.slice(i + 1) : s; };
const isOk = (r) => r != null && !(typeof r === 'object' && !Array.isArray(r) && r.ok === false);
const errText = (r) => (r && r.error) ? String(r.error) : 'Something went wrong.';
const plural = (n, one, many) => num(n) + ' ' + (n === 1 ? one : (many || one + 's'));

function countLine(counts, order) {
  const parts = [];
  for (const k of order || ['critical', 'high', 'medium']) if (counts && counts[k]) parts.push(num(counts[k]) + ' ' + k);
  return parts;
}

/* How many files a scan got to. "files" is everything it had listed: a scan that was stopped or failed did not get
   through all of that. (Results from before "scanned" existed only have "files".) */
function scanReached(d) {
  return ((d.stopped || d.failed) && typeof d.scanned === 'number' ? d.scanned : d.files) || 0;
}
/* What a scan that found nothing risky may say. */
function scanNothing(d) {
  return !d || !(d.stopped || d.failed || !d.files && d.errors) ? 'Nothing risky found' : scanReached(d) ? 'Nothing risky in what was checked' : 'Nothing was checked';
}
/* The line on the Scan page once a scan has ended. */
function scanDoneText(label, d) {
  const n = scanReached(d), listed = d.files || 0, parts = countLine(d.counts);
  const took = typeof d.seconds === 'number' ? ' in ' + (d.seconds < 90 ? Math.round(d.seconds) + ' s' : Math.round(d.seconds / 60) + ' min') : '';
  return (label || 'Scan')
    + (!d.stopped && !d.failed ? ' finished' + took + ': ' + plural(n, 'file') + ' checked. '
      : (d.stopped ? ' stopped ' : ' did not finish (scanner error) ')
        + (!n ? 'before any file was checked.' : 'after ' + (n < listed ? num(n) + ' of the ' + num(listed) + ' files it had listed. ' : plural(n, 'file') + '. ')))
    + (parts.length ? ((d.stopped || d.failed) && !n ? ' ' : '') + parts.join(', ') + '.' : (d.stopped || d.failed) && !n ? '' : scanNothing(d) + '.')
    + (d.errors ? ' ' + plural(d.errors, 'file') + ' could not be scanned.' : '')
    + (d.folders_unread ? ' ' + plural(d.folders_unread, 'folder') + ' could not be opened.' : '');
}
/* The same about the last scan, for the Overview: what follows its date. */
function lastScanText(d) {
  const parts = countLine(d.counts);
  return plural(scanReached(d), 'file') + (d.stopped ? ' (stopped early)' : '') + (d.failed ? ' (did not finish: scanner error)' : '')
    + ' · ' + (parts.length ? parts.join(', ') : scanNothing(d).toLowerCase())
    + (d.errors ? ' · ' + plural(d.errors, 'file') + ' could not be scanned' : '')
    + (d.folders_unread ? ' · ' + plural(d.folders_unread, 'folder') + ' could not be opened' : '');
}

/* ======================================================================= app state */

const S = {
  api: null,
  demo: false,
  state: null,
  view: 'overview',
  // scan
  results: new Map(),
  scanning: false,
  scanLabel: '',
  scanProg: null,
  scanDone: null,
  showClean: false,
  scanFilter: '',
  // check
  findings: new Map(),
  checking: false,
  checkProg: null,
  checkWhich: 'all',
  checkStartedHere: false,
  showOkFindings: false,
  // real-time
  events: [],
  seq: 0,
  unseenAlerts: 0,
  // quarantine
  qitems: [],
  // other tools
  upd: null,            // last `updates` event: {items, when, winget, error}
  updScanning: false,
  updInstalling: false,
  updProg: {},          // id -> {state: queued|running|done|failed, message}
  updRun: new Set(),    // the ids of the update run that is going on: updProg also keeps those of earlier runs
  updSel: new Set(),
  dev: null, devBusy: false,
  wifi: null, wifiBusy: false,
  temp: null, tempBusy: false, cleaning: false,
  rp: null, rpBusy: false,
  otherLoaded: false,
  // misc
  theme: document.documentElement.getAttribute('data-theme') || 'modern',
  reportCache: new Map(),
  lastStateAt: 0,
  lastOkAt: 0,          // last time Ellis answered the page (poll or get_state)
  lost: false,          // no answer for a while: the status on screen can no longer be trusted
  dirty: new Set(),
  raf: 0,
};

/* ======================================================================= API bridge */

async function call(name, ...args) {
  const api = S.api;
  const f = api && api[name];
  if (typeof f !== 'function') return { ok: false, error: name + ' is not available' };
  try {
    const r = await f.apply(api, args);
    return r === undefined || r === null ? { ok: true } : r;
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) };
  }
}

async function refreshState() {
  const st = await call('get_state');
  if (!st || st.ok === false || typeof st !== 'object') return S.state;
  S.state = st;
  heard();
  if (st.daily) S.daily = S.daily && S.daily.running && st.daily.running ? Object.assign({}, st.daily, { step: S.daily.step, steps: S.daily.steps, name: S.daily.name }) : st.daily;
  if (st.weekly) S.weekly = S.weekly && S.weekly.running && st.weekly.running ? Object.assign({}, st.weekly, { step: S.weekly.step, steps: S.weekly.steps, name: S.weekly.name }) : st.weekly;
  if (st.streak) S.streak = st.streak;
  S.lastStateAt = Date.now();
  scheduleLockTick();
  if (st.settings && typeof st.settings.show_clean === 'boolean') S.showClean = st.settings.show_clean;
  applyTheme(st.settings && st.settings.ui_theme);
  mark('overview', 'side', 'realtime', 'settings', 'harden', 'navn');
  // Ellis can quarantine by itself while the list is open. Compared with the last count from the engine, not with the
  // list: that one can stay different (a list that cannot be read), and would then be asked for every time.
  const held = st.quarantine_count || 0;
  if (S.qHeld != null && held !== S.qHeld) quarantineMoved();
  S.qHeld = held;
  return st;
}

/* Something went into or out of quarantine by itself. Many at once ask for the list only once. */
function quarantineMoved() {
  if (!S.qTimer) S.qTimer = setTimeout(() => { S.qTimer = 0; refreshQuarantine(); }, 200);
}

async function refreshQuarantine() {
  const r = await call('quarantine_list');
  if (Array.isArray(r)) {
    S.qitems = r.filter((m) => m && typeof m === 'object');
    if (S.state) S.state.quarantine_count = S.qitems.length;
    mark('quarantine', 'navn', 'overview');
  } else if (r && r.error) notice('warning', `Ellis could not read the quarantine folder: ${r.error} Your quarantined files are still there.`);
}

/* ======================================================================= render scheduling */

function mark(...parts) {
  for (const p of parts) S.dirty.add(p);
  if (!S.raf) S.raf = requestAnimationFrame(flush);
}
function flush() {
  S.raf = 0;
  const d = S.dirty;
  S.dirty = new Set();
  if (!S.state) return;
  if (d.has('side')) renderSide();
  if (d.has('navn')) renderNavCounts();
  if (d.has('overview') && S.view === 'overview') renderOverview();
  if (d.has('scan')) renderScan();
  if (d.has('scanprog')) renderScanProgress();
  if (d.has('check')) renderCheck();
  if (d.has('checkprog')) renderCheckProgress();
  if (d.has('realtime')) renderRealtime();
  if (d.has('rtlog')) renderRtLog();
  if (d.has('quarantine')) renderQuarantine();
  if (d.has('harden') && S.view === 'harden') renderHarden();
  if (d.has('settings') && S.view === 'settings') renderSettings();
  if (d.has('other')) renderOther();
  if (d.has('side') || d.has('overview') || d.has('scanprog') || d.has('checkprog')) renderStatusbar();
}

/* ======================================================================= theme */

const THEMES = ['modern', 'legacy'];

/* Applies <html data-theme>. Missing or unknown values mean Modern (the default for new installs). */
function applyTheme(t) {
  const v = THEMES.includes(t) ? t : 'modern';
  S.theme = v;
  const root = document.documentElement;
  if (root.getAttribute('data-theme') !== v) {
    root.classList.add('theme-swap');                 // no colour fades while everything changes at once
    root.setAttribute('data-theme', v);
    requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('theme-swap')));
  }
  if (SV.mounted) ScanView.setTheme(v);
  try { localStorage.setItem('ellis.theme', v); } catch (e) { /* storage off: the head script falls back to Modern */ }
  const shown = S.pending && S.pending.has('ui_theme') ? S.pending.get('ui_theme') : v;
  for (const inp of document.querySelectorAll('input[name="ui-theme"]')) inp.checked = inp.value === shown;
}

function setupAppearance() {
  for (const inp of document.querySelectorAll('input[name="ui-theme"]')) {
    inp.checked = inp.value === S.theme;
    // Like every other setting, the new look waits for Apply changes.
    inp.addEventListener('change', () => { if (inp.checked) stage('ui_theme', inp.value); });
  }
}

/* Protection status, shared by the status bar and the Overview readout. Ellis works it out (protect.py,
   protection_summary) and the page only shows it. "Protected" needs real-time protection running with its file and
   program checks working, and an antivirus confirmed active. Anything unknown is never shown as protected, and
   neither is a status the page has stopped getting answers about. */
const LOST_AFTER = 45000;
function heard() {
  S.lastOkAt = Date.now();
  if (S.lost) { S.lost = false; mark('side', 'overview'); }
}
function protectionOf(st) {
  if (!st) return { state: 'checking', problems: [] };
  if (S.lost) return { state: 'partial', problems: ['This window has stopped getting answers from Ellis, so the status may be out of date. Close Ellis from the tray icon and open it again.'] };
  const p = st.protection;
  if (p && typeof p.state === 'string' && Array.isArray(p.problems) && (p.state === 'off') === !st.realtime_on) return p;
  if (!st.realtime_on) return { state: 'off', problems: ['Real-time protection is off.'] };
  if (st.defender_mode === 'off') return { state: 'partial', problems: ['No antivirus is active: Microsoft Defender is off and Windows names no other antivirus that is on.'] };
  if (st.defender_mode !== 'active' && st.defender_mode !== 'passive') return { state: 'partial', problems: ['Ellis could not confirm that an antivirus is active.'] };
  return { state: 'protected', problems: [] };
}
function shieldMode(st) {
  const s = protectionOf(st).state;
  return s === 'protected' ? 'armed' : s === 'off' ? 'off' : s === 'checking' ? 'checking' : 'partial';
}
const SHIELD_WORDS = { armed: 'Protection on', partial: 'Partly protected', checking: 'Checking…', off: 'Protection off' };

/* Modern only: the readout across the top of every screen (hidden by CSS in Legacy) */
function renderStatusbar() {
  const st = S.state;
  if (!st) return;
  const mode = shieldMode(st);
  $('statusbar').dataset.mode = mode;
  $('sb-text').textContent = SHIELD_WORDS[mode];
  $('sb-state').title = protectionOf(st).problems.join(' ');
  const av = st.av_name || '';
  const isDef = !av || /defender/i.test(av);
  $('sb-av').textContent = st.defender_mode === 'active' ? (isDef ? 'Defender active' : av + ' active')
    : st.defender_mode === 'passive' ? (isDef ? 'Other antivirus' : av) + ' active'
    : st.defender_mode === 'off' ? 'Defender off' : 'Antivirus unknown';
  let job = '';
  if (S.scanning) {
    const p = S.scanProg;
    job = p && p.total ? 'Scan ' + Math.min(100, Math.round((p.done / p.total) * 100)) + '%' : 'Scan starting';
  } else if (S.checking) {
    const p = S.checkProg;
    job = p && p.steps ? 'Check ' + p.step + '/' + p.steps : 'Check starting';
  } else if (S.updInstalling) job = 'Updating apps';
  $('sb-job').textContent = job;
  $('sb-q').textContent = 'Quarantine ' + num(st.quarantine_count || 0);
  $('sb-score').textContent = typeof st.score === 'number' ? 'Score ' + Math.round(st.score) : 'Score --';
}

/* ======================================================================= notices */

function notice(level, text, sticky) {
  const box = $('notices');
  const l = String(level || 'info').toLowerCase();
  const el = h('div', { class: 'notice ' + l },
    h('p', null, String(text == null ? '' : text)),
    h('button', { type: 'button', class: 'x', onclick: () => el.remove() }, 'Dismiss'));
  box.append(el);
  while (box.children.length > 4) box.firstElementChild.remove();
  if (!sticky && !(l === 'critical' || l === 'high' || l === 'error')) {
    setTimeout(() => el.remove(), 9000);
  }
}

/* ======================================================================= confirm sheet */

let sheetAnswer = null;   // gives the sheet that is waiting its answer
function confirmSheet({ title, body, ok, danger, focusCancel }) {
  const dlg = $('sheet');
  // A sheet still open is answered No here. One the user has just closed keeps the answer it was given.
  if (sheetAnswer) sheetAnswer(!dlg.open && dlg.returnValue === 'ok');
  if (dlg.open) dlg.close('cancel');
  $('sheet-h').textContent = title;
  $('sheet-body').replaceChildren(...(body || []).filter(Boolean));
  const okb = $('sheet-ok');
  okb.textContent = ok || 'OK';
  okb.className = 'btn ' + (danger ? 'danger-fill' : 'primary');
  dlg.classList.toggle('danger', !!danger);
  dlg.returnValue = '';
  return new Promise((resolve) => {
    // The browser sends a close event a little later, so the one of the replaced sheet arrives while this one is open.
    const onClose = () => { if (!dlg.open) sheetAnswer(dlg.returnValue === 'ok'); };
    sheetAnswer = (yes) => { sheetAnswer = null; dlg.removeEventListener('close', onClose); resolve(yes); };
    dlg.addEventListener('close', onClose);
    dlg.showModal();
    (focusCancel ? $('sheet-cancel') : okb).focus();
  });
}

function nameList(items, max) {
  const m = max || 6;
  const ul = h('ul');
  items.slice(0, m).forEach((it) => ul.append(h('li', null, it.level ? riskEl(it.level) : null, h('span', { class: 'nm', title: it.path || it.name }, it.name))));
  if (items.length > m) ul.append(h('li', null, h('span', { class: 'mut' }, 'and ' + num(items.length - m) + ' more')));
  return ul;
}

/* ======================================================================= Grid: sortable, multi-select, keyboard, virtualised */

const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
let gridN = 0;

class Grid {
  constructor(host, o) {
    this.o = o;
    this.uid = 'g' + (++gridN);
    this.rows = [];
    this.view = [];
    this.sel = new Set();
    this.cur = -1;
    this.curId = null;
    this.anchor = -1;
    this.rowH = 28;
    this.headH = 31;
    this.range = [-1, -1];
    this.sort = o.sort || { key: o.columns[0].key, dir: -1 };
    this.key = o.key || ((r) => r.id);
    this.raf = 0;

    const cols = h('colgroup', null, o.columns.map((c) => h('col', { style: c.width ? 'width:' + c.width : null })));
    this.ths = o.columns.map((c) => {
      const arr = h('span', { class: 'arr', 'aria-hidden': 'true' });
      const th = h('th', { scope: 'col', class: c.num ? 'num' : null },
        h('button', { type: 'button', onclick: () => this.sortBy(c.key) }, c.label, arr));
      th._arr = arr;
      th._key = c.key;
      return th;
    });
    this.tbody = h('tbody');
    this.table = h('table', {
      class: 'grid', role: 'grid', 'aria-multiselectable': 'true', 'aria-label': o.label, tabindex: '0',
    }, cols, h('thead', null, h('tr', null, this.ths)), this.tbody);
    this.empty = h('p', { class: 'grid-empty' }, o.empty || 'Nothing here.');
    this.scroll = h('div', { class: 'grid-scroll' }, this.table, this.empty);
    this.footN = h('span');
    this.footSel = h('span');
    this.footNote = h('span');
    this.foot = h('div', { class: 'grid-foot' }, this.footN, this.footSel, this.footNote,
      h('span', { class: 'keys' }, o.keys || 'Ctrl/Shift+click selects several · Enter opens · Delete quarantines'));
    host.append(this.scroll, this.foot);

    this.scroll.addEventListener('scroll', () => this.schedule(), { passive: true });
    if ('ResizeObserver' in window) new ResizeObserver(() => this.schedule()).observe(this.scroll);
    this.tbody.addEventListener('mousedown', (e) => this.onMouse(e));
    this.tbody.addEventListener('dblclick', (e) => {
      const tr = e.target.closest('tr.r');
      if (tr && this.o.onOpen) this.o.onOpen(this.view[+tr.dataset.i]);
    });
    this.table.addEventListener('keydown', (e) => this.onKey(e));
    this.table.addEventListener('focus', () => {
      if (this.cur < 0 && this.view.length) { this.cur = 0; this.curId = this.key(this.view[0]); this.schedule(true); }
    });
    this.paintHead();
  }

  setRows(rows) {
    this.rows = rows;
    this.resort();
    this.schedule(true);
  }

  resort() {
    const c = this.o.columns.find((x) => x.key === this.sort.key) || this.o.columns[0];
    const val = c.sort || ((r) => r[c.key]);
    const dir = this.sort.dir;
    const dec = this.rows.map((r, i) => [val(r), i, r]);
    dec.sort((a, b) => {
      const x = a[0], y = b[0];
      let d;
      if (typeof x === 'number' && typeof y === 'number') d = x - y;
      else d = collator.compare(x == null ? '' : String(x), y == null ? '' : String(y));
      return d ? d * dir : a[1] - b[1];
    });
    this.view = dec.map((x) => x[2]);
    // keep selection and cursor by id
    const ids = new Set(this.view.map(this.key));
    for (const id of [...this.sel]) if (!ids.has(id)) this.sel.delete(id);
    this.cur = this.curId != null ? this.view.findIndex((r) => this.key(r) === this.curId) : -1;
    if (this.cur < 0) this.curId = null;
    this.anchor = Math.min(this.anchor, this.view.length - 1);
  }

  sortBy(key) {
    const c = this.o.columns.find((x) => x.key === key);
    if (this.sort.key === key) this.sort.dir = -this.sort.dir;
    else this.sort = { key, dir: c && c.dir ? c.dir : 1 };
    this.paintHead();
    this.resort();
    this.schedule(true);
  }

  paintHead() {
    for (const th of this.ths) {
      if (th._key === this.sort.key) {
        th.setAttribute('aria-sort', this.sort.dir > 0 ? 'ascending' : 'descending');
        th._arr.textContent = this.sort.dir > 0 ? '\u25B4' : '\u25BE';
      } else {
        th.removeAttribute('aria-sort');
        th._arr.textContent = '';
      }
    }
  }

  schedule(force) {
    if (force) this.range = [-1, -1];
    if (!this.raf) this.raf = requestAnimationFrame(() => { this.raf = 0; this.render(); });
  }

  render() {
    const n = this.view.length;
    const st = this.scroll.scrollTop;
    const vh = this.scroll.clientHeight || 600;
    const a = Math.max(0, Math.floor((st - this.headH) / this.rowH) - 10);
    const b = Math.min(n, Math.ceil((st + vh) / this.rowH) + 10);
    this.empty.hidden = n > 0;
    this.table.setAttribute('aria-rowcount', String(n + 1));
    if (this.range[0] !== a || this.range[1] !== b) {
      this.range = [a, b];
      const cols = this.o.columns;
      const frag = document.createDocumentFragment();
      if (a > 0) frag.append(h('tr', { class: 'spacer', 'aria-hidden': 'true' }, h('td', { colspan: cols.length, style: 'height:' + (a * this.rowH) + 'px' })));
      for (let i = a; i < b; i++) {
        const r = this.view[i];
        const tr = h('tr', { class: 'r', id: this.uid + '-' + i, 'data-i': i, 'aria-rowindex': i + 2 });
        const extra = this.o.rowClass && this.o.rowClass(r);
        if (extra) tr.classList.add(extra);
        for (const c of cols) {
          const td = h('td', { class: c.cls || null });
          const v = c.render ? c.render(r) : r[c.key];
          if (v instanceof Node) td.append(v);
          else if (v != null) td.textContent = String(v);
          if (c.title) { const t = c.title(r); if (t) td.title = t; }
          tr.append(td);
        }
        frag.append(tr);
      }
      if (b < n) frag.append(h('tr', { class: 'spacer', 'aria-hidden': 'true' }, h('td', { colspan: cols.length, style: 'height:' + ((n - b) * this.rowH) + 'px' })));
      this.tbody.replaceChildren(frag);
      const first = this.tbody.querySelector('tr.r');
      if (first) {
        const rh = first.getBoundingClientRect().height;
        if (rh > 10 && Math.abs(rh - this.rowH) > 0.5) { this.rowH = rh; this.range = [-1, -1]; this.schedule(); }
        const th = this.table.tHead.getBoundingClientRect().height;
        if (th > 10) this.headH = th;
      }
    }
    this.paintSel();
    this.footN.textContent = plural(n, this.o.noun || 'item');
    this.footSel.textContent = this.sel.size ? num(this.sel.size) + ' selected' : '';
    this.footNote.textContent = this.o.note ? this.o.note() || '' : '';
  }

  paintSel() {
    for (const tr of this.tbody.children) {
      if (!tr.classList.contains('r')) continue;
      const i = +tr.dataset.i;
      const s = this.sel.has(this.key(this.view[i]));
      tr.classList.toggle('sel', s);
      tr.setAttribute('aria-selected', s ? 'true' : 'false');
      tr.classList.toggle('cur', i === this.cur);
    }
    const curEl = this.cur >= 0 ? document.getElementById(this.uid + '-' + this.cur) : null;
    if (curEl) this.table.setAttribute('aria-activedescendant', curEl.id);
    else this.table.removeAttribute('aria-activedescendant');
  }

  selected() { return this.view.filter((r) => this.sel.has(this.key(r))); }
  current() { return this.cur >= 0 ? this.view[this.cur] : null; }

  changed() {
    this.paintSel();
    this.footSel.textContent = this.sel.size ? num(this.sel.size) + ' selected' : '';
    if (this.o.onSelect) this.o.onSelect(this.selected(), this.current());
  }

  setCur(i) {
    this.cur = i;
    this.curId = i >= 0 ? this.key(this.view[i]) : null;
  }

  selectRange(a, b, add) {
    if (!add) this.sel.clear();
    const lo = Math.max(0, Math.min(a, b)), hi = Math.min(this.view.length - 1, Math.max(a, b));
    for (let i = lo; i <= hi; i++) this.sel.add(this.key(this.view[i]));
  }

  onMouse(e) {
    if (e.button !== 0) return;
    const tr = e.target.closest('tr.r');
    if (!tr) return;
    const i = +tr.dataset.i;
    const id = this.key(this.view[i]);
    if (e.shiftKey) {
      e.preventDefault();
      this.selectRange(this.anchor >= 0 ? this.anchor : i, i, e.ctrlKey || e.metaKey);
    } else if (e.ctrlKey || e.metaKey) {
      if (this.sel.has(id)) this.sel.delete(id); else this.sel.add(id);
      this.anchor = i;
    } else {
      this.sel.clear();
      this.sel.add(id);
      this.anchor = i;
    }
    this.setCur(i);
    this.scroll.classList.add('mouse');
    this.table.focus({ preventScroll: true });
    this.changed();
  }

  onKey(e) {
    this.scroll.classList.remove('mouse');
    const n = this.view.length;
    const page = Math.max(1, Math.floor(this.scroll.clientHeight / this.rowH) - 1);
    let to = null;
    switch (e.key) {
      case 'ArrowDown': to = this.cur < 0 ? 0 : this.cur + 1; break;
      case 'ArrowUp': to = this.cur < 0 ? 0 : this.cur - 1; break;
      case 'PageDown': to = this.cur + page; break;
      case 'PageUp': to = this.cur - page; break;
      case 'Home': to = 0; break;
      case 'End': to = n - 1; break;
      case ' ':
      case 'Spacebar':
        if (this.cur >= 0) {
          const id = this.key(this.view[this.cur]);
          if (this.sel.has(id)) this.sel.delete(id); else this.sel.add(id);
          this.anchor = this.cur;
          this.changed();
        }
        e.preventDefault();
        return;
      case 'a': case 'A':
        if (e.ctrlKey || e.metaKey) { e.preventDefault(); this.selectRange(0, n - 1); this.changed(); }
        return;
      case 'Enter': {
        const r = this.current();
        if (r) {
          e.preventDefault();
          if (!this.sel.has(this.key(r))) { this.sel.clear(); this.sel.add(this.key(r)); this.changed(); }
          if (this.o.onOpen) this.o.onOpen(r);
        }
        return;
      }
      case 'Delete':
        if (this.o.onDelete && this.sel.size) { e.preventDefault(); this.o.onDelete(this.selected()); }
        return;
      case 'Escape':
        if (this.sel.size) { this.sel.clear(); this.changed(); e.preventDefault(); }
        return;
      default: return;
    }
    if (!n) return;
    e.preventDefault();
    to = Math.max(0, Math.min(n - 1, to));
    if (e.shiftKey) {
      if (this.anchor < 0) this.anchor = this.cur < 0 ? to : this.cur;
      this.selectRange(this.anchor, to);
    } else if (!(e.ctrlKey || e.metaKey)) {
      this.sel.clear();
      this.sel.add(this.key(this.view[to]));
      this.anchor = to;
    }
    this.setCur(to);
    this.ensureVisible(to);
    this.changed();
  }

  ensureVisible(i) {
    const top = this.headH + i * this.rowH;
    const st = this.scroll.scrollTop, vh = this.scroll.clientHeight;
    if (top - this.headH < st) this.scroll.scrollTop = top - this.headH;
    else if (top + this.rowH > st + vh) this.scroll.scrollTop = top + this.rowH - vh;
    this.render();
  }

  selectById(id) {
    const i = this.view.findIndex((r) => this.key(r) === id);
    if (i < 0) return false;
    this.sel.clear();
    this.sel.add(id);
    this.anchor = i;
    this.setCur(i);
    this.ensureVisible(i);
    this.changed();
    return true;
  }

  clear() { this.sel.clear(); this.cur = -1; this.curId = null; this.anchor = -1; }
  focus() { this.table.focus({ preventScroll: true }); }
}

/* ======================================================================= navigation */

const VIEWS = ['overview', 'scan', 'check', 'realtime', 'quarantine', 'harden', 'settings', 'other'];

function go(view, opts) {
  if (!VIEWS.includes(view)) view = 'overview';
  S.view = view;
  for (const sec of document.querySelectorAll('.view')) sec.hidden = sec.dataset.view !== view;
  for (const b of document.querySelectorAll('#nav button')) {
    if (b.dataset.view === view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
  if (location.hash !== '#' + view) history.replaceState(null, '', '#' + view);
  if (view === 'realtime') { S.unseenAlerts = 0; mark('navn'); }
  if (view === 'harden') loadHarden();
  if (view === 'settings') loadAbout();
  if (view === 'quarantine') refreshQuarantine();
  if (view === 'other') loadOther();
  mark(view === 'check' ? 'check' : view, 'overview', 'scan', 'rtlog');
  if (view === 'check') mark('check');
  if (view === 'realtime') mark('realtime', 'rtlog');
  if (opts && opts.focus !== false) {
    // move focus to the view heading for screen readers, without scrolling
    const hd = document.querySelector('#view-' + view + ' h1');
    if (hd) { hd.tabIndex = -1; hd.focus({ preventScroll: true }); }
  }
  // grids need a fresh measure when they become visible
  for (const g of [G.scan, G.check, G.rt, G.q]) if (g) g.schedule(true);
}

/* ======================================================================= sidebar */

function renderSide() {
  const st = S.state;
  const lost = !!S.lost;                          // then what was last heard is not known to be true any more
  const on = !!st.realtime_on && !lost;
  const line = $('side-watch');
  line.querySelector('.sq').className = 'sq ' + (lost ? 'lost' : on ? 'on' : 'off');
  line.querySelector('span').textContent = lost ? 'Ellis is not answering' : (on ? 'Real-time protection on' : 'Real-time protection off') + (on && st.quiet ? ' · quiet mode' : '');
  line.title = lost ? protectionOf(st).problems.join(' ') : on && st.quiet ? 'A full-screen app is running, so notifications are held until it closes.' : '';
  $('side-ver').textContent = 'Version ' + (st.version || '5.0.0') + (st.is_admin ? ' · administrator' : '');
  $('side-demo').hidden = !S.demo;
  if (B.sayKey === 'watch' || B.sayKey === 'off' || B.sayKey === 'lost' || !B.sayKey) buddyIdleSay();
}

function openThreats() {
  let n = 0;
  for (const r of S.results.values()) if (!r.quarantined && rank(r.level) >= 4) n++;
  return n;
}
function seriousFindings() {
  let n = 0;
  for (const f of S.findings.values()) if (!f.quarantined && rank(f.level) >= 4) n++;
  return n;
}

function renderNavCounts() {
  const set = (id, n, hot) => {
    const el = $(id);
    el.textContent = n ? num(n) : '';
    el.classList.toggle('hot', !!(hot && n));
  };
  set('nav-n-scan', openThreats(), true);
  set('nav-n-check', seriousFindings(), true);
  set('nav-n-realtime', S.unseenAlerts, true);
  set('nav-n-quarantine', S.state ? S.state.quarantine_count || 0 : 0, false);
  set('nav-n-other', updPending().length, false);
}

/* ======================================================================= overview */

function avLine(st) {
  const mode = st.defender_mode;
  const av = st.av_name || '';
  const isDef = !av || /defender/i.test(av);
  if (mode === 'active') return isDef ? 'Microsoft Defender is active alongside Ellis.' : av + ' and Microsoft Defender are both reported active.';
  if (mode === 'passive') return (isDef ? 'Another antivirus' : av) + ' is the main antivirus; Microsoft Defender is on standby.';
  if (mode === 'off') return isDef ? 'Microsoft Defender is switched off.' : av + ' is reported as the antivirus; Microsoft Defender is off.';
  return 'Could not tell which antivirus is active.';
}

function attentionItems() {
  const st = S.state;
  const out = [];
  if (st.defender_mode === 'off' && (!st.av_name || /defender/i.test(st.av_name))) {
    out.push({ level: 'critical', text: 'No antivirus is running in real time', sub: 'Microsoft Defender is off and Windows names no other antivirus that is on.', act: 'Run system check', fn: () => { go('check'); runCheck('posture'); } });
  }
  if (!st.realtime_on) {
    out.push({ level: 'high', text: 'Real-time protection is off', sub: 'New downloads, start-up changes and pasted commands are not being checked.', act: 'Turn on', fn: () => setRealtime(true) });
  }
  const prot = protectionOf(st);
  if (prot.state === 'partial') {
    for (const p of prot.problems) {
      if (/^No antivirus is active/.test(p) && out.length && out[0].level === 'critical') continue;   // already listed above
      out.push({ level: 'high', text: 'Real-time protection needs attention', sub: p, act: 'Real-time settings', fn: () => go('realtime') });
    }
  }
  const intel = st.intel;
  if (intel && st.settings && st.settings.has_mb_key && !st.first_run) {
    const days = intel.updated ? (Date.now() - Date.parse(intel.updated)) / 86400e3 : Infinity;
    if (!(days <= 7)) {
      out.push({ level: 'medium', text: 'Threat lists are out of date',
        sub: (intel.updated ? 'Last updated ' + fmtWhen(intel.updated) + '.' : 'Not downloaded yet.') + (intel.error ? ' Last try: ' + intel.error : ''),
        act: 'Settings', fn: () => go('settings') });
    }
  }
  const threats = [...S.results.values()].filter((r) => !r.quarantined && rank(r.level) >= 3);
  if (threats.length) {
    threats.sort((a, b) => rank(b.level) - rank(a.level) || b.score - a.score);
    out.push({ level: threats[0].level, text: plural(threats.length, 'file') + ' from the last scan ' + (threats.length === 1 ? 'needs' : 'need') + ' a decision',
      sub: threats.slice(0, 2).map((r) => r.name).join(', ') + (threats.length > 2 ? ', …' : ''), act: 'Review', fn: () => go('scan') });
  }
  const fs = [...S.findings.values()].filter((f) => !f.quarantined && rank(f.level) >= 3);
  if (fs.length) {
    fs.sort((a, b) => rank(b.level) - rank(a.level));
    out.push({ level: fs[0].level, text: plural(fs.length, 'system check finding'), sub: fs[0].title, act: 'Review', fn: () => go('check') });
  }
  if (S.unseenAlerts) {
    out.push({ level: 'high', text: plural(S.unseenAlerts, 'real-time alert') + ' since you last looked', sub: '', act: 'Open log', fn: () => go('realtime') });
  }
  if (savedVal('check_reminders') !== false && !st.first_run) {
    const d = S.daily || st.daily || {};
    const w = S.weekly || st.weekly || {};
    const busy = d.running || w.running;
    const days = (S.streak || st.streak || {}).days || 0;
    if (!busy && !d.locked) {
      out.push({ level: 'medium', text: 'Do your daily check',
        sub: (days ? 'Keep your ' + days + '-day streak going. ' : '') + (d.last ? 'Last daily check: ' + lastDate(d.last.when) + '.' : 'No daily check yet.'),
        act: 'Run daily check', fn: () => openRoutine('daily') });
    }
    if (!busy && w.due) {
      out.push({ level: 'medium', text: 'Do your weekly check',
        sub: w.last ? 'Last weekly check: ' + lastDate(w.last.when) + '.' : 'No weekly check yet. It adds a full scan, a restore point and a clean-up.',
        act: 'Run weekly check', fn: () => openRoutine('weekly') });
    }
  }
  if (st.tz && !st.tz.chosen && !st.first_run) {
    out.push({ level: 'info', text: 'Choose your time zone for the daily check',
      sub: 'Your day for the daily check and streak runs from 12:00 am to 11:59 pm in it. For now it follows Windows: ' + st.tz.windows_display + '.',
      act: 'Choose', fn: () => { go('settings'); setTimeout(() => { $('tz-row').scrollIntoView({ block: 'center' }); $('set-tz').focus(); }, 60); } });
  }
  if (st.score == null && !S.checking) {
    out.push({ level: 'info', text: 'No system check yet', sub: 'Takes about a minute and changes nothing.', act: 'Run check', fn: () => { go('check'); runCheck('all'); } });
  }
  if (!st.last_scan && !S.scanning) {
    out.push({ level: 'info', text: 'No scan yet', sub: 'A quick scan checks Downloads, Desktop and start-up folders.', act: 'Quick scan', fn: () => askScan('quick') });
  }
  return out;
}

function renderOverview() {
  const st = S.state;
  const on = !!st.realtime_on;
  const defOff = st.defender_mode === 'off';
  const prot = protectionOf(st);
  $('ov-status').querySelector('.sq').className = 'sq ' + (prot.state === 'protected' ? 'on' : 'off');
  $('ov-status-text').textContent = prot.state === 'protected' ? 'Real-time protection is on.'
    : prot.state === 'checking' ? 'Checking which antivirus is active…'
    : !on ? 'Real-time protection is off.'
    : defOff ? 'Real-time protection is on, but no antivirus is active.'
    : prot.problems[0] || 'Real-time protection needs attention.';
  $('ov-sub').textContent = S.scanning ? 'A scan is running. ' + avLine(st) : S.checking ? 'A system check is running. ' + avLine(st) : avLine(st);

  const score = typeof st.score === 'number' ? Math.round(st.score) : null;
  $('ov-score-n').textContent = score == null ? '–' : String(score);
  $('ov-score-n').classList.toggle('none', score == null);
  $('ov-score-word').textContent = score == null ? '' : score >= 80 ? 'good' : score >= 60 ? 'fair' : 'needs work';
  const when = st.last_check && st.last_check.when;
  $('ov-score-when').textContent = score == null ? 'No system check yet' : when ? 'Checked ' + fmtWhen(when) : 'From the last system check';
  const mk = $('ov-ruler-mark');
  mk.hidden = score == null;
  if (score != null) mk.style.left = 'calc(' + Math.max(0, Math.min(100, score)) + '% - 1px)';

  // Modern hero: status readout and the segmented gauge (hidden by CSS in Legacy)
  const mode = shieldMode(st);
  const hero = $('ov-hero');
  hero.dataset.mode = mode;
  hero.dataset.band = score == null ? 'none' : score >= 80 ? 'good' : score >= 60 ? 'fair' : 'poor';
  $('ov-readout-text').textContent = SHIELD_WORDS[mode];
  const segs = $('ov-gauge-segs');
  if (!segs.children.length) for (let i = 0; i < 20; i++) segs.append(h('i'));
  const lit = score == null ? 0 : Math.round(Math.max(0, Math.min(100, score)) / 5);
  Array.from(segs.children).forEach((el, i) => el.classList.toggle('on', i < lit));

  const ul = $('ov-attn');
  const items = attentionItems();
  ul.replaceChildren();
  if (!items.length) ul.append(h('li', { class: 'none' }, 'Nothing needs attention.'));
  for (const it of items) {
    ul.append(h('li', null, riskEl(it.level),
      h('div', { class: 'what' }, it.text, it.sub ? h('small', null, it.sub) : null),
      h('button', { type: 'button', class: 'link', onclick: it.fn }, it.act)));
  }

  renderStreak();

  const ls = st.last_scan;
  const last = $('ov-last');
  last.replaceChildren();
  if (ls) {
    last.append('Last scan ' + (ls.label ? '(' + ls.label + ') ' : ''), h('strong', null, fmtWhen(ls.when)), ' · ' + lastScanText(ls));
  }
  last.hidden = !ls;

  const rtBtn = $('ov-act-rt');
  rtBtn.textContent = on ? 'Real-time settings' : 'Turn on real-time protection';
  $('ov-act-scan').disabled = S.scanning;
  $('ov-act-check').disabled = S.checking;

  const dl = $('ov-ledger');
  dl.replaceChildren();
  const row = (k, v, cls) => dl.append(h('dt', null, k), h('dd', { class: cls || null }, v));
  row('Antivirus', st.defender_mode === 'passive' ? (st.av_name || 'Another antivirus') + ' (Defender on standby)'
    : st.defender_mode === 'active' ? (st.av_name || 'Microsoft Defender')
    : st.defender_mode === 'off' ? 'Defender off' : 'Unknown');
  row('Account', st.is_admin ? 'Administrator' : 'Standard user');
  row('Quarantine', plural(st.quarantine_count || 0, 'item'));
  row('Last check', st.last_check ? fmtWhen(st.last_check.when) : 'Never');
  row('Data folder', st.app_dir ? midEl(st.app_dir, { tail: 24 }) : '', 'mono');

  const ol = $('ov-events');
  ol.replaceChildren();
  const ev = S.events.slice(-5).reverse();
  if (!ev.length) ol.append(h('li', null, h('span', { class: 'muted' }, on ? 'Nothing yet. Events appear here as they happen.' : 'Real-time protection is off.')));
  for (const e of ev) {
    // Today: "03:20". Earlier: "12 Dec" (the full time is in the tooltip). Cutting fmtTime to 5 characters gave "12 De".
    const when = fmtTime(e.time), short = /^\d{1,2}:\d{2}/.test(when) ? when.slice(0, 5) : when.split(' ').slice(0, 2).join(' ');
    ol.append(h('li', null, h('time', { title: when }, short),
      h('span', { class: 't' }, h('span', { class: 'risk ' + lvl(e.level), title: LEVEL_LABEL[lvl(e.level)] }, h('i', { 'aria-hidden': 'true' })), h('span', { class: 'tt', title: e.title }, e.title))));
  }
}

/* ======================================================================= scan */

const G = {};

function scanRows() {
  const f = S.scanFilter.toLowerCase();
  const out = [];
  for (const r of S.results.values()) {
    if (!S.showClean && r.level === 'low' && !r.error && !r.incomplete) continue;
    if (f && !(String(r.name).toLowerCase().includes(f) || String(r.folder).toLowerCase().includes(f))) continue;
    out.push(r);
  }
  return out;
}

function setupScan() {
  G.scan = new Grid($('scan-grid'), {
    label: 'Scan results',
    noun: 'result',
    empty: 'No results yet. Start a scan above; only risky files and files that could not be fully checked are listed.',
    sort: { key: 'risk', dir: -1 },
    columns: [
      { key: 'risk', label: 'Risk', width: '92px', dir: -1, sort: (r) => rank(r.level) * 1000 + (r.score || 0), render: (r) => riskEl(r.level) },
      { key: 'score', label: 'Score', width: '60px', num: true, cls: 'num', dir: -1, sort: (r) => r.score || 0, render: (r) => num(r.score || 0) },
      { key: 'verdict', label: 'Verdict', width: '22%', render: (r) => (r.quarantined ? 'Quarantined' : r.verdict || ''), title: (r) => r.verdict },
      { key: 'name', label: 'File', sort: (r) => r.name, render: (r) => midEl(r.name, { name: true, tail: 12, plain: true }) },
      { key: 'folder', label: 'Folder', width: '28%', sort: (r) => r.folder, render: (r) => midEl(r.folder, { tail: 24 }) },
    ],
    rowClass: (r) => (r.quarantined ? 'gone' : null),
    onSelect: (sel, cur) => { scanDetail(sel, cur); $('scan-quar').disabled = !sel.some((r) => !r.quarantined); },
    onOpen: () => focusDetail('scan-detail'),
    onDelete: (sel) => quarantineFlow(sel),
    note: () => (S.results.size && !S.showClean && S.scanDone && S.scanDone.counts && S.scanDone.counts.low ? num(S.scanDone.counts.low) + ' low-risk files hidden' : ''),
  });

  for (const b of document.querySelectorAll('[data-scan]')) b.addEventListener('click', () => askScan(b.dataset.scan));
  $('scan-stop').addEventListener('click', async () => {
    $('scan-stop').disabled = true;
    const r = await call('stop_scan');
    if (!isOk(r)) notice('high', 'Could not stop the scan: ' + errText(r));
  });
  let ft = 0;
  $('scan-filter').addEventListener('input', (e) => {
    clearTimeout(ft);
    ft = setTimeout(() => { S.scanFilter = e.target.value.trim(); mark('scan'); }, 120);
  });
  $('scan-clean').addEventListener('change', async (e) => {
    S.showClean = e.target.checked;
    mark('scan');
    // Assumption: the backend reads this setting to decide whether to send clean results.
    await call('set_setting', 'show_clean', S.showClean);
  });
  $('scan-quar').addEventListener('click', () => quarantineFlow(G.scan.selected()));
  scanDetail([], null);
}

/* Scan buttons ask first, so one stray click doesn't start a long scan. File and folder scans
   skip this: the Windows file picker already asks, and Cancel there starts nothing. */
const SCAN_ASK = {
  threat: ['Start a threat scan?', 'Ellis checks running programs and start-up items first, then Downloads, Desktop and start-up folders. In Downloads and Desktop it looks for the file types malware uses up to eight folders deep; a full scan goes all the way. It usually takes a few minutes.'],
  quick: ['Start a quick scan?', 'Ellis checks Downloads, Desktop and start-up folders. In Downloads and Desktop it looks for the file types malware uses up to eight folders deep; a full scan goes all the way. It usually takes a minute or two.'],
  full: ['Start a full scan?', 'Ellis checks every internal and USB drive of this PC, looking at the file types malware uses. Discs, mounted ISO images and network drives are left out: pick those under "Choose what to scan". This can take a long time. It runs at low priority and slows down while you type, so the PC stays usable.'],
};

async function askScan(kind) {
  if (S.scanning) { go('scan'); return; }
  const ask = SCAN_ASK[kind];
  if (ask) {
    const ok = await confirmSheet({
      title: ask[0],
      body: [h('p', null, ask[1]), h('p', { class: 'mut' }, 'You can stop it at any time.')],
      ok: 'Start scan',
      focusCancel: true,
    });
    if (!ok) return;
  }
  startScan(kind);
}

async function startScan(kind) {
  if (S.scanning) { go('scan'); return; }
  if (kind !== 'threat') svShow(false);
  const r = await call('start_scan', kind, !!S.showClean);
  if (!isOk(r)) {
    if (r && r.error === 'cancelled') return;
    notice('high', 'Could not start the scan: ' + errText(r));
    return;
  }
  go('scan', { focus: false });
  if (!S.scanning) {
    S.scanning = true;
    S.scanProg = { done: 0, total: 0, path: '' };
    buddySay('scanstart', 'Starting the scan');
    buddyTick();
    mark('scanprog', 'overview');
  }
}

function renderScan() {
  $('scan-clean').checked = S.showClean;
  const c = { critical: 0, high: 0, medium: 0, low: 0 };
  let q = 0, err = 0;
  for (const r of S.results.values()) {
    if (r.quarantined) { q++; continue; }
    if (r.level in c) c[r.level]++;
    if (r.error) err++;
  }
  const t = $('scan-tally');
  t.replaceChildren();
  if (S.results.size || S.scanDone) {
    for (const k of ['critical', 'high', 'medium']) if (c[k]) t.append(h('span', null, riskEl(k, num(c[k]) + ' ' + k)));
    const failed = !S.scanning && S.scanDone && S.scanDone.failed;
    if (!c.critical && !c.high && !c.medium) t.append(h('span', null, S.scanning ? 'Nothing risky so far' : scanNothing(S.scanDone)));
    if (failed) t.append(h('span', null, riskEl('high', 'scan did not finish')));
    const errN = Math.max(err, (!S.scanning && S.scanDone && S.scanDone.errors) || 0);
    if (errN) t.append(h('span', null, num(errN) + ' could not be scanned'));
    const closed = (!S.scanning && S.scanDone && S.scanDone.folders_unread) || 0;
    if (closed) t.append(h('span', null, plural(closed, 'folder') + ' could not be opened'));
    if (q) t.append(h('span', null, num(q) + ' quarantined'));
  } else {
    t.textContent = 'Results';
  }
  if (G.scan) G.scan.setRows(scanRows());
  mark('navn', 'overview');
}

function renderScanProgress() {
  const p = S.scanProg;
  const busy = S.scanning;
  for (const b of document.querySelectorAll('[data-scan]')) b.disabled = busy;
  $('scan-stop').disabled = !busy;
  $('scan-stop').hidden = !busy || SV.on;   // the scan screen has its own Pause/Cancel
  $('scan-pick').classList.toggle('busy', busy);
  const bar = $('scan-bar');
  const path = $('scan-path');
  if (busy && p) {
    bar.hidden = false;
    const pct = p.total ? Math.min(100, Math.round((p.done / p.total) * 100)) : null;
    bar.classList.toggle('indet', pct == null);
    bar.firstElementChild.style.width = pct == null ? '' : pct + '%';
    if (pct == null) bar.removeAttribute('aria-valuenow'); else bar.setAttribute('aria-valuenow', String(pct));
    path.hidden = false;
    const listing = !p.total && /^Listing files/i.test(p.path || '');
    path.replaceChildren(
      h('span', { class: 'cnt' }, listing ? 'Listing files…' : p.total ? num(p.done) + ' of ' + num(p.total) + ' files' : 'Starting…'),
    );
    const shown = listing ? String(p.path).replace(/^Listing files:\s*/i, '') : p.path;
    if (shown) path.append(midEl(shown, { tail: 48 }));
    path.style.display = 'flex';
    path.style.gap = '8px';
  } else {
    bar.hidden = true;
    path.hidden = true;
  }
}

function setScanStatus(text) { $('scan-status').textContent = text; }

function scanDetail(sel, cur) {
  const pane = $('scan-detail');
  pane.replaceChildren();
  if (!sel.length) {
    pane.append(h('p', { class: 'empty' }, S.results.size ? 'Select a result to see why it was flagged.' : 'Details of the selected file appear here.'));
    return;
  }
  if (sel.length > 1) {
    const open = sel.filter((r) => !r.quarantined);
    const c = {};
    for (const r of sel) c[r.level] = (c[r.level] || 0) + 1;
    pane.append(
      h('h2', { class: 'd-title' }, plural(sel.length, 'file') + ' selected'),
      h('p', { class: 'd-verdict' }, ['critical', 'high', 'medium', 'low'].filter((k) => c[k]).map((k) => riskEl(k, num(c[k]) + ' ' + k))),
      h('div', { class: 'd-btns' }, h('button', { type: 'button', class: 'btn primary', disabled: !open.length, onclick: () => quarantineFlow(open) }, 'Quarantine ' + num(open.length))),
      h('ul', { class: 'multi-list' }, sel.slice(0, 40).map((r) => h('li', null, riskEl(r.level), h('span', { class: 'nm', title: r.path }, r.name)))),
      sel.length > 40 ? h('p', { class: 'empty' }, 'and ' + num(sel.length - 40) + ' more') : '',
    );
    return;
  }
  const r = sel[0];
  const sha = r.sha256 || '';
  const qBtn = h('button', { type: 'button', class: 'btn' + (rank(r.level) >= 3 && !r.quarantined ? ' primary' : ''), disabled: !!r.quarantined, onclick: () => quarantineFlow([r]) }, r.quarantined ? 'Quarantined' : 'Quarantine');
  pane.append(
    h('h2', { class: 'd-title' }, r.name),
    h('p', { class: 'd-path', title: r.path }, r.path),
    h('p', { class: 'd-verdict' }, riskEl(r.level), h('span', { class: 'score' }, num(r.score || 0) + ' / 100'), h('span', null, r.verdict || '')),
    h('div', { class: 'd-btns' },
      qBtn,
      !r.quarantined && !r.allowed && rank(r.level) >= 3 ? h('button', { type: 'button', class: 'btn', title: 'Trust this exact file from now on', onclick: () => allowFlow(r) }, 'Allow') : null,
      h('button', { type: 'button', class: 'btn', disabled: !!r.quarantined, onclick: () => showInFolder(r.path) }, 'Show in folder'),
      copyBtn('Copy SHA-256', sha),
      h('button', { type: 'button', class: 'btn', disabled: !sha, onclick: () => lookupHash(sha) }, 'Look up hash'),
      h('button', { type: 'button', class: 'btn', disabled: !sha, title: 'Opens the public "Wrong detection" form on GitHub with this file\u2019s fingerprint and reasons. You check it before posting.', onclick: () => reportWrong(r) }, 'Report wrong rating')),
  );
  const reasons = Array.isArray(r.reasons) ? r.reasons : [];
  if (reasons.length) pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'Why'), reasonList(reasons),
    rank(r.level) >= 2 && !r.allowed ? h('p', { class: 'd-note' }, 'This rating is Ellis’s automated opinion, based on the reasons above. It is not proof that the file or its maker is malicious, and it can be wrong. If you trust this file, choose Allow.') : null));
  if (r.error) pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'Could not fully scan'), h('p', { class: 'd-text' }, r.error)));
  const facts = h('dl', { class: 'facts' });
  const fact = (k, v, cls) => { if (v !== '' && v != null) facts.append(h('dt', null, k), h('dd', { class: cls || null }, v)); };
  fact('Size', human(r.size));
  fact('Type', kindLabel(r.kind));
  fact('Signed by', r.signer ? r.signer + (r.signed_valid ? '' : ' (signature not valid)') : 'Not signed');
  fact('From internet', r.downloaded ? 'Yes, marked as downloaded' : 'No mark');
  if (r.known_malware) fact('Reported as malware', 'Yes: the reasons say by which list or scanner. It can be a false alarm.');
  if (r.pup && !r.known_malware) fact('Potentially unwanted', 'It may do things you did not ask for (see the reasons). Many people choose to remove such programs; it is your call.');
  if (r.allowed) fact('Allowed', 'Yes, by you' + (r.allowed_level ? ' (was rated ' + r.allowed_level + ')' : ''));
  if (r.bomb) fact('Archive', 'Zip bomb. Do not extract.');
  fact('SHA-256', sha || 'Not computed', 'mono');
  pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'File'), facts));
  pane.append(reportBlock(r.id, true));
}

function reasonList(reasons) {
  const ul = h('ul', { class: 'reasons' });
  const sorted = reasons.slice().sort((a, b) => (+b[0] || 0) - (+a[0] || 0));
  for (const x of sorted) {
    const p = Math.round(+x[0] || 0);
    ul.append(h('li', null,
      h('span', { class: 'pts' + (p < 0 ? ' neg' : '') }, (p > 0 ? '+' : p < 0 ? '\u2212' : '') + Math.abs(p)),
      h('span', { class: 'txt' }, String(x[1] == null ? '' : x[1]), x[2] ? h('span', { class: 'hard' }, 'firm evidence') : null)));
  }
  return ul;
}

function reportBlock(id, open) {
  const pre = h('pre', { class: 'report loading' }, 'Loading report…');
  const det = h('details', { class: 'rep d-sec', open: !!open }, h('summary', null, 'Full report'), pre);
  const load = () => {
    if (det._loaded) return;
    det._loaded = true;
    loadReport(id, pre);
  };
  if (open) setTimeout(load, 160); // debounce while arrowing through rows
  det.addEventListener('toggle', () => { if (det.open) load(); });
  return det;
}

async function loadReport(id, pre) {
  if (id == null) { pre.textContent = 'No report.'; pre.classList.remove('loading'); return; }
  let text = S.reportCache.get(id);
  if (text == null) {
    if (!pre.isConnected) return;
    const r = await call('report', id);
    text = r && typeof r.text === 'string' ? r.text : (r && r.ok === false ? 'Report not available: ' + errText(r) : 'Report not available.');
    if (r && r.ok !== false) {
      S.reportCache.set(id, text);
      if (S.reportCache.size > 300) S.reportCache.delete(S.reportCache.keys().next().value);
    }
  }
  pre.textContent = text;
  pre.classList.remove('loading');
}

function copyBtn(label, text) {
  const b = h('button', { type: 'button', class: 'btn', disabled: !text });
  b.textContent = label;
  b.addEventListener('click', async () => {
    const r = await call('copy_text', text);
    if (!isOk(r)) { notice('high', 'Could not copy: ' + errText(r)); return; }
    b.textContent = 'Copied';
    setTimeout(() => { b.textContent = label; }, 1400);
  });
  return b;
}

async function showInFolder(path) {
  const r = await call('show_in_folder', path);
  if (!isOk(r)) notice('medium', 'Could not open the folder: ' + errText(r));
}
async function reportWrong(r) {
  const ok = await confirmSheet({
    title: 'Report a wrong rating?',
    body: [h('p', null, 'This opens the public "Wrong detection" form on GitHub in your browser, filled in with this file\u2019s SHA-256 fingerprint, rating and reasons. The file, its name and its folder are not included. Nothing is posted until you check the form and submit it there.')],
    ok: 'Open the form',
  });
  if (!ok) return;
  const res = await call('report_wrong', r.sha256 || '', r.level || '', (r.reasons || []).map((x) => [x[0], x[1]]));
  if (!isOk(res)) notice('medium', 'Could not open the form: ' + errText(res));
}
async function lookupHash(sha) {
  if (!/^[0-9a-f]{64}$/i.test(sha || '')) { notice('medium', 'This file has no SHA-256 fingerprint to look up.'); return; }
  const r = await call('lookup_hash', sha);
  if (!isOk(r)) notice('medium', 'Could not open the lookup: ' + errText(r));
}

function focusDetail(id) {
  const pane = $(id);
  const b = pane.querySelector('button:not(:disabled), summary');
  (b || pane).focus();
}

/* quarantine from any table: items need {id, name, path, level} */
async function quarantineFlow(items) {
  const list = (items || []).filter((r) => r && !r.quarantined && (r.kindOf !== 'finding' || isFilePath(r.path)));
  if (!list.length) return;
  const one = list.length === 1;
  const ok = await confirmSheet({
    title: one ? 'Quarantine ' + list[0].name + '?' : 'Quarantine ' + plural(list.length, 'file') + '?',
    body: [
      h('p', null, (one ? 'The file is' : 'The files are') + ' moved out of ' + (one ? 'its folder' : 'their folders') + ' and stored scrambled so ' + (one ? 'it' : 'they') + ' cannot run. You can restore from the Quarantine page.'),
      nameList(list.map((r) => ({ name: r.name, path: r.path, level: r.level }))),
      h('p', { class: 'mut' }, 'If a program is using a file, close it first.'),
    ],
    ok: one ? 'Quarantine' : 'Quarantine ' + num(list.length),
  });
  if (!ok) return;
  const res = await call('quarantine', list.map((r) => r.id));
  const running = applyQuarantineResults(res, true);
  if (!running.length) return;
  const stop = await confirmSheet({
    title: running.length === 1 ? running[0].name + ' is running' : plural(running.length, 'program') + ' are running',
    body: [
      h('p', null, 'Ellis can stop ' + (running.length === 1 ? 'the program' : 'them') + ' and then quarantine the file. Anything unsaved in ' + (running.length === 1 ? 'it' : 'them') + ' is lost.'),
      h('ul', { class: 'multi-list' }, running.map((b) => h('li', null, h('span', { class: 'nm' }, b.name + ' (' + b.running.map((p) => 'PID ' + p.pid).join(', ') + ')')))),
    ],
    ok: 'Stop and quarantine',
  });
  if (stop) applyQuarantineResults(await call('quarantine_stop', running.map((b) => b.id)), false);
}

function applyQuarantineResults(res, offerStop) {
  if (!Array.isArray(res)) { notice('high', 'Quarantine failed: ' + errText(res)); return []; }
  let good = 0;
  const bad = [], running = [];
  for (const x of res) {
    if (x && x.ok) {
      good++;
      const r = S.results.get(x.id) || S.findings.get(x.id);
      if (r) r.quarantined = true;
      for (const e of S.events) if (e.id === x.id) e.quarantined = true;
    } else if (x && offerStop && Array.isArray(x.running) && x.running.length && !x.stop_refused) running.push(x);
    else if (x) bad.push(x.stop_refused ? Object.assign({}, x, { info: x.info + '. Ellis does not stop it because ' + x.stop_refused + '.' }) : x);
  }
  if (good) notice('low', 'Moved ' + plural(good, 'file') + ' to quarantine.');
  for (const b of bad.slice(0, 3)) notice('high', 'Could not quarantine ' + (b.name || b.id) + ': ' + (b.info || 'unknown error'));
  if (bad.length > 3) notice('high', (bad.length - 3) + ' more could not be quarantined.');
  repaintItems();
  refreshState();
  refreshQuarantine();
  return running;
}

/* Rows changed in place (quarantined, or back from quarantine). */
function repaintItems() {
  mark('scan', 'rtlog', 'check', 'navn', 'overview');
  for (const g of [G.scan, G.check, G.rt]) if (g) g.changed();
}

/* A file came back from quarantine to dest: every row about that file is open again. A row whose file came back under
   another name or in another folder stays as it is, as there is nothing at the path it shows. */
function markRestored(dest, sha) {
  let changed = false;
  for (const r of [...S.results.values(), ...S.events, ...S.findings.values()]) {
    if (!r.quarantined || !samePath(r.path, dest)) continue;
    if (r.sha256 && sha && r.sha256.toLowerCase() !== sha.toLowerCase()) continue;
    r.quarantined = false;
    if (r.verdict) r.verdict = r.verdict.replace(/ - QUARANTINED$/, '');
    changed = true;
  }
  if (changed) repaintItems();
}

/* ======================================================================= system check */

const CHECK_AREAS = [
  ['all', 'Everything'],
  ['posture', 'Security settings'],
  ['persistence', 'Start-up items'],
  ['processes', 'Running programs'],
  ['network', 'Network'],
  ['extensions', 'Browser extensions'],
  ['browsers', 'Browser settings'],
  ['drivers', 'Drivers'],
  ['clickfix', 'ClickFix traces'],
];

function setupCheck() {
  const fs = $('check-pick');
  for (const [k, label] of CHECK_AREAS) {
    const inp = h('input', { type: 'radio', name: 'check-which', value: k, checked: k === 'all' });
    inp.addEventListener('change', () => { S.checkWhich = k; });
    fs.append(h('label', null, inp, h('span', null, label)));
  }
  $('check-run').addEventListener('click', () => runCheck(S.checkWhich));
  $('check-ok').addEventListener('change', (e) => { S.showOkFindings = e.target.checked; mark('check'); });
  G.check = new Grid($('check-grid'), {
    label: 'System check findings',
    noun: 'finding',
    empty: 'No findings yet. Pick what to check and press Run check.',
    sort: { key: 'risk', dir: -1 },
    keys: 'Ctrl/Shift+click selects several · Enter opens · Delete quarantines the file',
    columns: [
      { key: 'risk', label: 'Risk', width: '100px', dir: -1, sort: (f) => rank(f.level) * 100000 - f._seq, render: (f) => riskEl(f.level) },
      { key: 'area', label: 'Area', width: '190px', cls: 'mut' },
      { key: 'title', label: 'Finding', title: (f) => f.title },
    ],
    rowClass: (f) => (f.quarantined ? 'gone' : null),
    onSelect: (sel) => checkDetail(sel),
    onOpen: () => focusDetail('check-detail'),
    onDelete: (sel) => quarantineFlow(sel.filter((f) => isFilePath(f.path))),
    note: () => {
      if (S.showOkFindings) return '';
      let n = 0;
      for (const f of S.findings.values()) if (rank(f.level) < 2) n++;
      return n ? num(n) + ' passed or info items hidden' : '';
    },
  });
  checkDetail([]);
}

async function runCheck(which) {
  if (S.checking) { go('check'); return; }
  S.checkWhich = which || 'all';
  for (const inp of document.querySelectorAll('input[name="check-which"]')) inp.checked = inp.value === S.checkWhich;
  const r = await call('run_check', S.checkWhich);
  if (!isOk(r)) { notice('high', 'Could not start the check: ' + errText(r)); return; }
  beginCheck(true);
}

function beginCheck(here) {
  S.checking = true;
  S.checkStartedHere = !!here;
  S.findings.clear();
  S.checkProg = null;
  S.lastStateAt = Date.now();
  const label = (CHECK_AREAS.find((a) => a[0] === S.checkWhich) || ['', 'System'])[1];
  $('check-status').textContent = (S.checkWhich === 'all' ? 'Full system check' : label + ' check') + ' started.';
  if (G.check) G.check.clear();
  checkDetail([]);
  buddySay('checkstart', 'Checking this PC');
  buddyTick();
  mark('check', 'checkprog', 'overview', 'navn');
}

function endCheck() {
  if (!S.checking) return;
  S.checking = false;
  const c = {};
  for (const f of S.findings.values()) c[f.level] = (c[f.level] || 0) + 1;
  const parts = countLine(c, ['critical', 'high', 'medium', 'low']);
  // a check that could not run found nothing because it did not look: say so next to "No problems found"
  let blind = 0;
  for (const f of S.findings.values()) if (f.level === 'info' && /could not check|check failed/.test(String(f.title || ''))) blind++;
  $('check-status').textContent = 'Check finished. ' + (parts.length ? parts.join(', ') + '.' : 'No problems found.')
    + (blind ? ' ' + blind + (blind === 1 ? ' check' : ' checks') + ' could not run; see the list.' : '');
  mark('check', 'checkprog', 'overview', 'navn');
  buddyTick();
  refreshState();
}

function renderCheck() {
  $('check-ok').checked = S.showOkFindings;
  const c = {};
  let total = 0, q = 0;
  for (const f of S.findings.values()) { total++; if (f.quarantined) q++; else c[f.level] = (c[f.level] || 0) + 1; }
  const t = $('check-tally');
  t.replaceChildren();
  if (total) {
    for (const k of ['critical', 'high', 'medium', 'low']) if (c[k]) t.append(h('span', null, riskEl(k, num(c[k]) + ' ' + k)));
    if (q) t.append(h('span', null, num(q) + ' quarantined'));
    if ((c.ok || 0) + (c.info || 0)) t.append(h('span', null, num((c.ok || 0) + (c.info || 0)) + ' passed or info'));
  } else t.textContent = S.checking ? 'Checking…' : 'Findings';
  const rows = [...S.findings.values()].filter((f) => S.showOkFindings || rank(f.level) >= 2);
  if (G.check) G.check.setRows(rows);
  $('check-run').disabled = S.checking;
  for (const inp of document.querySelectorAll('input[name="check-which"]')) inp.disabled = S.checking;
}

function renderCheckProgress() {
  const bar = $('check-bar');
  if (!S.checking) { bar.hidden = true; return; }
  bar.hidden = false;
  const p = S.checkProg;
  const pct = p && p.steps ? Math.round((Math.min(p.step, p.steps) / p.steps) * 100) : null;
  bar.classList.toggle('indet', pct == null);
  bar.firstElementChild.style.width = pct == null ? '' : pct + '%';
  if (pct == null) bar.removeAttribute('aria-valuenow'); else bar.setAttribute('aria-valuenow', String(pct));
  if (p) bar.setAttribute('aria-valuetext', 'Step ' + p.step + ' of ' + p.steps + ': ' + (p.name || ''));
}

function checkDetail(sel) {
  const pane = $('check-detail');
  pane.replaceChildren();
  if (!sel.length) {
    pane.append(h('p', { class: 'empty' }, 'Select a finding to see what it means and what to do.'));
    return;
  }
  if (sel.length > 1) {
    const files = sel.filter((f) => !f.quarantined && isFilePath(f.path));
    pane.append(h('h2', { class: 'd-title' }, plural(sel.length, 'finding') + ' selected'),
      h('div', { class: 'd-btns' }, h('button', { type: 'button', class: 'btn', disabled: !files.length, onclick: () => quarantineFlow(files) }, 'Quarantine ' + plural(files.length, 'file'))),
      h('ul', { class: 'multi-list' }, sel.slice(0, 40).map((f) => h('li', null, riskEl(f.level), h('span', { class: 'nm', title: f.title }, f.title)))));
    return;
  }
  const f = sel[0];
  pane.append(
    h('h2', { class: 'd-title' }, f.title || ''),
    h('p', { class: 'd-verdict' }, riskEl(f.level), h('span', { class: 'score' }, f.area || '')),
  );
  if (f.detail) pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'Detail'), h('p', { class: 'd-text' }, f.detail)));
  if (f.fix) pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'What to do'), h('p', { class: 'd-fix' }, f.fix)));
  if (f.path) {
    const file = isFilePath(f.path);
    pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'Location'), h('p', { class: 'd-path', title: f.path }, f.path),
      h('div', { class: 'd-btns' },
        file && !f.quarantined ? h('button', { type: 'button', class: 'btn', onclick: () => showInFolder(f.path) }, 'Show in folder') : null,
        copyBtn('Copy', f.path),
        file && rank(f.level) >= 3 ? h('button', { type: 'button', class: 'btn', disabled: !!f.quarantined, onclick: () => quarantineFlow([f]) }, f.quarantined ? 'Quarantined' : 'Quarantine the file') : null)));
  }
  pane.append(reportBlock(f.id, false));
}

/* ======================================================================= real-time */

const RT_OPTS = [
  ['rt_files', 'New downloads, and new files on the Desktop and in start-up folders'],
  ['rt_processes', 'Programs and scripts as they start (checks ones in your user folders and what PowerShell runs)'],
  ['rt_usb', 'USB drives when you plug them in (autorun files, shortcut tricks)'],
  ['rt_persistence', 'New start-up entries, scheduled tasks, services and forced browser extensions'],
  ['rt_extensions', 'Browser extensions: new ones, ones that changed, and ones that behave like malware'],
  ['rt_clickfix', 'Commands run from the Run box (the fake-CAPTCHA "ClickFix" trick)'],
  ['rt_network', 'Unsigned programs from user folders going online, and connections to known malware servers'],
  ['rt_defender', 'Microsoft Defender being switched off'],
  ['rt_ransom', 'Ransomware watch: many of your documents and photos encrypted, renamed or joined by ransom notes (warns only)'],
  ['tripwire', 'Ransomware tripwire: hidden bait files in Documents, Desktop and Pictures'],
  ['auto_quarantine', 'Quarantine reported malware automatically (Critical files that a malware list or Microsoft Defender reports)'],
  ['notify', 'Windows notifications for Medium risk and above'],
  ['quiet_mode', 'Quiet mode: hold notifications while a full-screen game, video or presentation runs (Critical ones still show)'],
];
const RT_DEFAULT = { tripwire: false };

function setupRealtime() {
  const fs = $('rt-opts');
  for (const [k, label] of RT_OPTS) {
    const inp = h('input', { type: 'checkbox', 'data-setting': k, id: 'rt-' + k });
    fs.append(h('label', { for: 'rt-' + k }, inp, h('span', null, label)));
    inp.addEventListener('change', () => stage(k, inp.checked));
  }
  $('rt-switch').addEventListener('click', () => setRealtime(!(S.state && S.state.realtime_on)));
  $('rt-clear').addEventListener('click', () => { S.events = []; G.rt.clear(); rtDetail([]); mark('rtlog', 'overview'); });
  $('rt-export-csv').addEventListener('click', () => exportHistory('csv'));
  $('set-export').addEventListener('click', exportSettings);
  $('set-import').addEventListener('click', importSettings);
  $('rt-export-html').addEventListener('click', () => exportHistory('html'));
  G.rt = new Grid($('rt-grid'), {
    label: 'Real-time event log',
    noun: 'event',
    key: (e) => (e.id != null ? e.id : 'past' + e._seq),   // events from before this start have no id
    empty: 'No events yet. They appear here as they happen.',
    sort: { key: 'time', dir: -1 },
    keys: 'Ctrl/Shift+click selects several · Enter opens · Delete quarantines the file',
    columns: [
      { key: 'time', label: 'Time', width: '108px', dir: -1, sort: (e) => e._seq, render: (e) => fmtTime(e.time), cls: 'mut' },
      { key: 'risk', label: 'Risk', width: '100px', dir: -1, sort: (e) => rank(e.level) * 1e7 + e._seq, render: (e) => riskEl(e.level) },
      { key: 'title', label: 'Event', render: (e) => h('span', null, e.title || '', e.detail ? h('span', { class: 'tag' }, e.detail) : null), title: (e) => (e.title || '') + (e.detail ? '\n' + e.detail : '') },
    ],
    rowClass: (e) => (e.quarantined ? 'gone' : null),
    onSelect: (sel) => rtDetail(sel),
    onOpen: () => focusDetail('rt-detail'),
    onDelete: quarantineEvents,
  });
  rtDetail([]);
}

async function setRealtime(on) {
  const ok = await confirmSheet(on ? {
    title: 'Turn on real-time protection?',
    body: [h('p', null, 'Ellis will watch in the background with the options ticked on the Real-time protection page, and warn you when something new and risky shows up.')],
    ok: 'Yes, turn on',
    focusCancel: true,
  } : {
    title: 'Turn off real-time protection?',
    body: [h('p', null, 'New downloads, start-up changes, USB drives and pasted commands will not be checked until you turn it back on.')],
    ok: 'Yes, turn off',
    danger: true,
    focusCancel: true,
  });
  if (!ok) return;
  const sw = $('rt-switch');
  sw.disabled = true;
  const r = await call('set_realtime', !!on);
  sw.disabled = false;
  if (!isOk(r)) {
    if (r && r.error === 'cancelled') { sw.checked = !on; return; }
    notice('high', 'Could not switch real-time protection ' + (on ? 'on' : 'off') + ': ' + errText(r));
    return;
  }
  if (S.state) S.state.realtime_on = typeof r.on === 'boolean' ? r.on : !!on;
  mark('realtime', 'side', 'overview');
  refreshState();
}

async function saveSetting(key, value, input) {
  const r = await call('set_setting', key, value);
  if (!isOk(r)) {
    if (!(r && r.error === 'cancelled')) notice('high', 'Could not save the setting: ' + errText(r));
    if (input && input.type === 'checkbox') input.checked = !value;
    return false;
  }
  if (S.state) {
    S.state.settings = S.state.settings || {};
    if (SECRET_KEYS.includes(key)) { S.state.settings['has_' + key] = !!value; S.state.settings[key] = ''; }
    else S.state.settings[key] = value;
  }
  return true;
}

function renderRealtime() {
  const st = S.state;
  const on = !!st.realtime_on;
  $('rt-switch').setAttribute('aria-checked', on ? 'true' : 'false');
  $('rt-switch-label').textContent = on ? 'On' : 'Off';
  $('rt-sub').textContent = on
    ? 'Watching with the options ticked below. Changes take effect when you press Apply changes.'
    : 'Off. Nothing is being watched. The options below apply when you switch it on.';
  const s = st.settings || {};
  for (const [k] of RT_OPTS) {
    const inp = $('rt-' + k);
    if (inp) inp.checked = !!curVal(k);
  }
  renderLayers();
}

const LAYER_CAN = { detects: 'Detects after the fact', pauses: 'Pauses just after the start', blocks: 'Blocks before it runs', restores: 'Restores files', planned: 'Not built yet' };
const LAYER_STATE = { on: ['ok', 'On'], watching: ['', 'Watching only'], off: ['', 'Off'], offline: ['warn', 'Offline'], planned: ['', 'Planned'] };
function renderLayers() {
  const list = $('layer-list');
  if (!list) return;
  const layers = (S.state && S.state.layers) || [];
  list.replaceChildren(...layers.map((l) => {
    const [cls, word] = LAYER_STATE[l.state] || ['', l.state];
    return h('li', { class: 'layer layer-' + l.state },
      h('span', { class: 'layer-name' }, h('b', null, l.name), ' ', h('span', { class: 'mut' }, l.role)),
      h('span', { class: 'chip ' + cls }, h('i', { 'aria-hidden': 'true' }), word),
      h('span', { class: 'layer-can' }, LAYER_CAN[l.can] || l.can),
      h('p', { class: 'hint' }, l.what));
  }));
}

/* Too many events for the list: the least important go first, the oldest of them before the newer. */
function thinEvents(most) {
  const weight = (e) => (e.level === 'warning' || e.level === 'error' ? 4 : rank(e.level));
  const go = new Set(S.events.map((e, i) => [weight(e), i]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).slice(0, S.events.length - most).map((x) => x[1]));
  S.events = S.events.filter((e, i) => !go.has(i));
}

async function loadHistory() {
  const hs = await call('history_recent');
  if (!Array.isArray(hs) || !hs.length) return;
  hs.forEach((e, i) => { e.level = String(e.level || 'info').toLowerCase(); e._seq = i - hs.length; });
  S.events.unshift(...hs);
  mark('rtlog', 'overview');
}

async function exportSettings() {
  const r = await call('settings_export');
  if (isOk(r)) notice('info', 'Settings saved to ' + r.path + '. API keys and the allow list are not in the file.');
  else if (!r || r.error !== 'cancelled') notice('medium', errText(r));
}

function settingWord(v) {
  return v === true ? 'on' : v === false ? 'off' : v === '' ? '(empty)' : String(v);
}

async function importSettings() {
  const r = await call('settings_import_pick');
  if (!isOk(r)) { if (!r || r.error !== 'cancelled') notice('medium', errText(r)); return; }
  const changes = Array.isArray(r.changes) ? r.changes : [];
  const skipped = Array.isArray(r.skipped) ? r.skipped : [];
  if (!changes.length) { notice('info', 'That file has the same settings you already use, so nothing was changed.'); return; }
  const lowered = Array.isArray(r.weaker) ? r.weaker : [];
  const noStart = lowered.includes('start_with_windows');
  const weaker = lowered.filter((k) => k !== 'start_with_windows');
  const ok = await confirmSheet({
    title: 'Change ' + plural(changes.length, 'setting') + ' from this file?',
    body: [
      weaker.length ? h('p', { class: 'warn' }, 'This file switches off or weakens ' + plural(weaker.length, 'protection') + '. Only go on if that is what you want.') : null,
      noStart ? h('p', { class: 'warn' }, 'Ellis will no longer start with Windows: after your next sign-in it protects nothing until you open it.') : null,
      h('ul', { class: 'multi-list' }, changes.slice(0, 40).map((c) => h('li', null, h('span', { class: 'nm' }, String(c[0])), h('span', null, ' ' + settingWord(c[1]) + ' \u2192 ' + settingWord(c[2]))))),
      skipped.length ? h('p', { class: 'mut' }, plural(skipped.length, 'entry', 'entries') + ' in the file will be ignored (not a setting this version knows, or not a valid value).') : null,
    ],
    ok: 'Change settings',
    danger: lowered.length > 0,
    focusCancel: true,
  });
  if (!ok) return;
  const a = await call('settings_import_apply');
  if (!isOk(a)) { notice('medium', errText(a)); return; }
  await refreshState();
  mark('settings', 'realtime', 'side', 'overview');
  const failed = Array.isArray(a.failed) ? a.failed : [];
  notice(failed.length ? 'medium' : 'info', plural((a.applied || []).length, 'setting') + ' changed.' + (failed.length ? ' Not changed: ' + failed.join(', ') + '.' : ''));
}

async function exportHistory(fmt) {
  const r = await call('history_export', fmt);
  if (isOk(r)) notice('info', 'Saved ' + plural(r.rows || 0, 'entry', 'entries') + ' to ' + r.path);
  else if (!r || r.error !== 'cancelled') notice('medium', errText(r));
}

function renderRtLog() {
  if (G.rt) G.rt.setRows(S.events);
  const c = {};
  for (const e of S.events) c[e.level] = (c[e.level] || 0) + 1;
  const t = $('rt-tally');
  t.replaceChildren();
  if (S.events.length) {
    t.append(h('span', null, 'Event log'));
    for (const k of ['critical', 'high', 'medium']) if (c[k]) t.append(h('span', null, riskEl(k, num(c[k]) + ' ' + k)));
  } else t.textContent = 'Event log';
}

// The engine has no item to quarantine for an event from before this start: it is only a line in the history.
const PAST_EVENT = 'Events from before Ellis was last started cannot be quarantined from here. Scan the file again on the Scan page.';

/* Delete on the log. An entry from before this start is only a line in the history: the engine has no item for it, so
   asking it to quarantine that file always failed ("unknown item"). */
function quarantineEvents(sel) {
  const files = sel.filter((e) => hasFile(e) && !e.quarantined);
  const old = files.filter((e) => e.past).length;
  if (old) notice('info', plural(old, 'entry was', 'entries were') + ' left out, from before Ellis was last started. Scan ' + (old === 1 ? 'that file' : 'those files') + ' again first, with Files… on the Scan page.');
  return quarantineFlow(files.filter((e) => !e.past).map((e) => ({ ...e, name: baseOf(e.path) })));
}

function rtDetail(sel) {
  const pane = $('rt-detail');
  pane.replaceChildren();
  if (!sel.length) { pane.append(h('p', { class: 'empty' }, 'Select an event to see the details.')); return; }
  if (sel.length > 1) {
    pane.append(h('h2', { class: 'd-title' }, plural(sel.length, 'event') + ' selected'),
      h('ul', { class: 'multi-list' }, sel.slice(0, 40).map((e) => h('li', null, riskEl(e.level), h('span', { class: 'nm', title: e.title }, e.title)))));
    return;
  }
  const e = sel[0];
  pane.append(
    h('h2', { class: 'd-title' }, e.title || ''),
    h('p', { class: 'd-verdict' }, riskEl(e.level), h('span', { class: 'score' }, fmtWhen(e.time) || String(e.time || ''))),
  );
  if (e.detail) pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'Detail'), h('p', { class: 'd-text' }, e.detail)));
  if (e.path) {
    const file = hasFile(e), risky = file && rank(e.level) >= 3 && !e.quarantined;
    pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'Location'), h('p', { class: 'd-path', title: e.path }, e.path),
      h('div', { class: 'd-btns' },
        file ? h('button', { type: 'button', class: 'btn', onclick: () => showInFolder(e.path) }, 'Show in folder') : null,
        copyBtn('Copy path', e.path),
        risky && !e.past ? h('button', { type: 'button', class: 'btn', onclick: () => quarantineFlow([{ ...e, name: baseOf(e.path) }]) }, 'Quarantine the file') : null,
        risky && e.result_id && !e.allowed ? h('button', { type: 'button', class: 'btn', onclick: () => { e.name = baseOf(e.path); allowFlow(e); } }, 'Allow') : null),
      risky && e.past ? h('p', { class: 'hint' }, PAST_EVENT) : null));
  }
  pane.append(reportBlock(e.result_id || e.id, !!e.result_id));
}

/* ======================================================================= quarantine */

function setupQuarantine() {
  G.q = new Grid($('q-grid'), {
    label: 'Quarantined files',
    noun: 'item',
    empty: 'Quarantine is empty.',
    sort: { key: 'date', dir: -1 },
    keys: 'Ctrl/Shift+click selects several · Enter opens · Delete removes permanently',
    columns: [
      { key: 'date', label: 'Date', width: '150px', dir: -1, sort: (m) => String(m.quarantined_at || m.id || ''), render: (m) => fmtShort(m.quarantined_at), cls: 'mut' },
      { key: 'risk', label: 'Risk', width: '100px', dir: -1, sort: (m) => rank(m.level) * 1000 + (m.score || 0), render: (m) => riskEl(m.level) },
      { key: 'name', label: 'Name', render: (m) => midEl(m.name, { name: true, tail: 12, plain: true }) },
      { key: 'orig', label: 'Original location', width: '40%', sort: (m) => m.original_path, render: (m) => midEl(parentOf(m.original_path), { tail: 34 }) },
    ],
    onSelect: (sel) => { qDetail(sel); $('q-restore').disabled = !sel.length; $('q-delete').disabled = !sel.length; },
    onOpen: () => focusDetail('q-detail'),
    onDelete: (sel) => deleteFlow(sel),
  });
  $('q-restore').addEventListener('click', () => restoreFlow(G.q.selected()));
  $('q-delete').addEventListener('click', () => deleteFlow(G.q.selected()));
  $('q-open').addEventListener('click', () => openFolder('quarantine'));
  qDetail([]);
}

function renderQuarantine() {
  if (G.q) {
    G.q.setRows(S.qitems);
    const sel = G.q.selected();
    $('q-restore').disabled = !sel.length;
    $('q-delete').disabled = !sel.length;
    qDetail(sel);
  }
}

function zoneFrom(zone) {
  const m = /^(?:HostUrl|ReferrerUrl)=(.+)$/m.exec(String(zone || ''));
  return m ? m[1].trim() : '';
}

function qDetail(sel) {
  const pane = $('q-detail');
  pane.replaceChildren();
  if (!sel.length) { pane.append(h('p', { class: 'empty' }, S.qitems.length ? 'Select an item to see why it was quarantined.' : 'Files you quarantine are kept here until you restore or delete them.')); return; }
  if (sel.length > 1) {
    pane.append(h('h2', { class: 'd-title' }, plural(sel.length, 'item') + ' selected'),
      h('div', { class: 'd-btns' },
        h('button', { type: 'button', class: 'btn', onclick: () => restoreFlow(sel) }, 'Restore ' + num(sel.length)),
        h('button', { type: 'button', class: 'btn danger', onclick: () => deleteFlow(sel) }, 'Delete ' + num(sel.length) + ' permanently')),
      h('ul', { class: 'multi-list' }, sel.slice(0, 40).map((m) => h('li', null, riskEl(m.level), h('span', { class: 'nm', title: m.original_path }, m.name)))));
    return;
  }
  const m = sel[0];
  pane.append(
    h('h2', { class: 'd-title' }, m.name || ''),
    h('p', { class: 'd-path', title: m.original_path }, m.original_path || ''),
    h('p', { class: 'd-verdict' }, riskEl(m.level, m.damaged ? 'Details lost' : m.level === 'unknown' ? 'Unknown' : undefined), m.score != null ? h('span', { class: 'score' }, num(m.score) + ' / 100') : null, h('span', null, m.verdict || '')),
    h('div', { class: 'd-btns' },
      h('button', { type: 'button', class: 'btn', onclick: () => restoreFlow([m]) }, 'Restore'),
      h('button', { type: 'button', class: 'btn danger', onclick: () => deleteFlow([m]) }, 'Delete permanently'),
      copyBtn('Copy SHA-256', m.sha256 || ''),
      h('button', { type: 'button', class: 'btn', disabled: !m.sha256, onclick: () => lookupHash(m.sha256) }, 'Look up hash')),
  );
  const reasons = Array.isArray(m.reasons) ? m.reasons : [];
  if (reasons.length) {
    pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'Why it was quarantined'),
      h('ul', { class: 'reasons plain' }, reasons.map((t) => h('li', null, h('span', { class: 'txt' }, Array.isArray(t) ? String(t[1]) : String(t)))))));
  }
  const facts = h('dl', { class: 'facts' });
  const fact = (k, v, cls) => { if (v !== '' && v != null) facts.append(h('dt', null, k), h('dd', { class: cls || null }, v)); };
  fact('Quarantined', fmtWhen(m.quarantined_at));
  fact('Size', human(m.size));
  const src = zoneFrom(m.zone);
  if (src) fact('Downloaded from', src, 'mono');
  fact('SHA-256', m.sha256 || '', 'mono');
  fact('ID', m.id || '', 'mono');
  pane.append(h('section', { class: 'd-sec' }, h('h3', null, 'File'), facts));
}

/* Windows asks before it opens a downloaded file, but only one that carries the download mark. A file from a USB drive,
   or unpacked by a program that drops the mark, has none, and nothing may be promised for it. */
function safeNote(items) {
  const marked = items.filter((m) => /^ZoneId\s*=\s*[34]\s*$/m.test(String(m.zone || ''))).length;
  if (items.length === 1) return 'Only restore it if you are sure it is safe; ' + (marked ? 'Windows will still treat it as downloaded.' : 'Windows will not warn about it as a download, because it had no download mark.');
  return 'Only restore them if you are sure they are safe; ' + (marked === items.length ? 'Windows will still treat them as downloaded.'
    : !marked ? 'Windows will not warn about them as downloads, because they had no download mark.'
      : 'Windows may not warn about all of them, because some had no download mark.');
}

async function restoreFlow(items) {
  if (!items || !items.length) return;
  const risky = items.filter((m) => rank(m.level) >= 4);
  if (risky.length) {
    const body = [h('p', { class: 'warn' }, risky.length === 1
      ? 'Ellis rated this file ' + LEVEL_LABEL[lvl(risky[0].level)] + (risky[0].score != null ? ' (' + risky[0].score + '/100)' : '') + '.'
      : plural(risky.length, 'file') + ' were rated High or Critical.')];
    for (const m of risky.slice(0, 4)) {
      if (risky.length > 1) body.push(h('p', null, riskEl(m.level), ' ', h('strong', null, m.name)));
      const rs = (Array.isArray(m.reasons) ? m.reasons : []).slice(0, 5);
      if (rs.length) body.push(h('ul', null, rs.map((t) => h('li', null, Array.isArray(t) ? String(t[1]) : String(t)))));
    }
    if (risky.length > 4) body.push(h('p', null, 'and ' + num(risky.length - 4) + ' more.'));
    body.push(h('p', null, items.length === 1 ? 'It goes back to ' : 'They go back to their original folders, e.g. ', h('code', null, parentOf(items[0].original_path)), '. ' + safeNote(items)));
    const ok = await confirmSheet({ title: items.length === 1 ? 'Restore ' + items[0].name + '?' : 'Restore ' + plural(items.length, 'item') + '?', body, ok: 'Restore anyway', danger: true, focusCancel: true });
    if (!ok) return;
  }
  for (const m of items) {
    const r = await call('quarantine_restore', m.id);
    if (isOk(r)) { notice('low', 'Restored ' + m.name + (r.dest ? ' to ' + r.dest : '') + '.'); markRestored(r.dest, m.sha256); }
    else if (!(r && r.error === 'cancelled')) notice('high', 'Could not restore ' + m.name + ': ' + errText(r));
  }
  G.q.clear();
  await Promise.all([refreshQuarantine(), refreshState()]);
}

async function deleteFlow(items) {
  if (!items || !items.length) return;
  const one = items.length === 1;
  const ok = await confirmSheet({
    title: one ? 'Delete ' + items[0].name + ' permanently?' : 'Delete ' + plural(items.length, 'item') + ' permanently?',
    body: [
      h('p', { class: 'warn' }, 'This cannot be undone.'),
      h('p', null, (one ? 'The file is' : 'The files are') + ' erased from quarantine and cannot be restored afterwards.'),
      nameList(items.map((m) => ({ name: m.name, path: m.original_path, level: m.level }))),
    ],
    ok: 'Delete permanently',
    danger: true,
    focusCancel: true,
  });
  if (!ok) return;
  let n = 0;
  for (const m of items) {
    const r = await call('quarantine_delete', m.id);
    if (isOk(r)) n++;
    else notice('high', 'Could not delete ' + m.name + ': ' + errText(r));
  }
  if (n) notice('low', 'Deleted ' + plural(n, 'item') + ' permanently.');
  G.q.clear();
  await Promise.all([refreshQuarantine(), refreshState()]);
}

async function openFolder(which) {
  const r = await call('open_folder', which);
  if (!isOk(r)) notice('medium', 'Could not open the folder: ' + errText(r));
}

/* ======================================================================= harden */

let hardenLoaded = false;
async function loadHarden() {
  const [items, status] = await Promise.all([hardenLoaded ? null : call('harden_items'), call('harden_status')]);
  if (Array.isArray(items)) {
    hardenLoaded = true;
    const fs = $('hd-list');
    fs.replaceChildren(h('legend', { class: 'sr-only' }, 'Protections to turn on'));
    const rec = items.filter((x) => x.default), opt = items.filter((x) => !x.default);
    const add = (x, optional) => {
      const id = 'hd-' + x.key;
      fs.append(h('label', { for: id },
        h('input', { type: 'checkbox', id, 'data-key': x.key, checked: !!x.default }),
        h('span', null, x.label),
        optional ? h('span', { class: 'opt' }, 'Optional') : h('span')));
    };
    if (rec.length) { fs.append(h('div', { class: 'group', 'aria-hidden': 'true' }, 'Recommended')); rec.forEach((x) => add(x, false)); }
    if (opt.length) { fs.append(h('div', { class: 'group', 'aria-hidden': 'true' }, 'Optional, with trade-offs')); opt.forEach((x) => add(x, true)); }
  } else if (items && !hardenLoaded) {
    notice('medium', 'Could not load the hardening list: ' + errText(items));
  }
  if (status && status.ok !== false) S.hardenStatus = status;
  renderHarden();
}

function renderHarden() {
  const st = S.state || {};
  const note = $('hd-passive');
  if (st.defender_mode === 'passive') {
    const av = st.av_name && !/defender/i.test(st.av_name) ? st.av_name : 'Another antivirus (for example Malwarebytes)';
    note.textContent = av + ' is your main real-time antivirus, so Microsoft Defender is on standby. The Defender items below (unwanted-app blocking, attack-surface rules, controlled folder access) are saved but only take effect if Defender becomes active again. The Windows items work either way.';
    note.hidden = false;
  } else note.hidden = true;
  const hs = S.hardenStatus || {};
  $('hd-status').textContent = hs.backup_exists
    ? 'Your previous settings are backed up, so Undo can put them back.'
    : 'No backup yet. One is saved automatically the first time you apply.';
  $('hd-undo').disabled = !(hs.backup_exists && (hs.undo_exists === undefined || hs.undo_exists));
}

function setupHarden() {
  $('hd-apply').addEventListener('click', async () => {
    const choices = {};
    let n = 0;
    for (const inp of document.querySelectorAll('#hd-list input[data-key]')) { choices[inp.dataset.key] = inp.checked; if (inp.checked) n++; }
    if (!n) { notice('info', 'Nothing is ticked.'); return; }
    const ok = await confirmSheet({
      title: 'Apply ' + plural(n, 'change') + '?',
      body: [(S.hardenStatus || {}).managed ? h('p', null, h('b', null, 'This PC is managed by an organisation. '), 'Its IT staff may set these settings themselves, and changing them could break something they rely on. Ask them before you continue.') : null,
        h('p', null, 'Windows will ask for administrator permission, then a PowerShell window shows each change as it is made. Your current settings are saved first, in a place only administrators can change, so you can undo.'),
        h('p', null, 'Restart the PC afterwards to finish.')].filter(Boolean),
      ok: 'Continue',
    });
    if (!ok) return;
    notice('info', 'Approve the Windows prompt to continue.');
    const r = await call('harden_apply', choices);
    if (isOk(r)) notice('info', 'Hardening is running in the PowerShell window. Restart the PC when it says Done.');
    else if (r && r.cancelled) notice('info', errText(r));
    else notice('high', 'Could not start hardening: ' + errText(r));
    setTimeout(loadHarden, 1500);
  });
  $('hd-undo').addEventListener('click', async () => {
    const ok = await confirmSheet({
      title: 'Undo hardening?',
      body: [h('p', null, 'Puts back each setting Ellis changed, the way it was before Ellis first changed it. Attack-surface rules added by you or your organisation are left alone. Windows will ask for administrator permission.'),
        h('p', { class: 'mut' }, 'Undo leaves these as they are: the firewall, UAC and Defender scanning stay on, and SMBv1 and PowerShell 2.0 stay removed.')],
      ok: 'Undo',
    });
    if (!ok) return;
    notice('info', 'Approve the Windows prompt to continue.');
    const r = await call('harden_undo');
    if (isOk(r)) notice('info', 'Undo is running in the PowerShell window. Restart the PC afterwards.');
    else if (r && r.cancelled) notice('info', errText(r));
    else notice('high', 'Could not start undo: ' + errText(r));
    setTimeout(loadHarden, 1500);
  });
  $('hd-folder').addEventListener('click', () => openFolder('hardening'));
}

/* ======================================================================= settings */

/* Rewind (trial): what is saved, a preview of what would be put back, and the three actions. Each action is confirmed by
   Windows outside this page. */
async function renderRewind() {
  const box = $('rewind-state');
  if (!box) return;
  const r = await call('rewind_status');
  if (!isOk(r)) { box.textContent = errText(r); return; }
  const parts = [];
  if (!r.exists) parts.push(r.on ? 'Nothing saved yet. The first run starts within a minute of real-time protection being on.' : 'Off. Nothing is saved.');
  else parts.push(r.files.toLocaleString() + ' files, ' + r.versions.toLocaleString() + ' versions, ' + human(r.used) + ' of ' + human(r.cap) + ' used.');
  if (r.on && !r.realtime_on) parts.push('Real-time protection is off, so nothing new is being saved.');
  if (r.busy) parts.push('Saving now.');
  else if (r.last && r.exists) parts.push('Last saved ' + fmtTime(r.last * 1000) + '.');
  if (r.frozen) parts.push('Saving stopped when the ransomware watch raised an alarm' + (r.incident ? ' at ' + fmtTime(r.incident.at * 1000) : '') + '. Time spans below count back from that alarm.');
  if (r.full) parts.push('Full: ' + r.full.toLocaleString() + ' new or changed files were not saved.');
  if (r.exists && !r.on) parts.push('Rewind is off; what was saved is kept until you delete it.');
  box.textContent = parts.join(' ');
  $('rewind-look').hidden = !r.exists;
  $('rewind-span').hidden = !r.exists;
  $('rewind-resume').hidden = !r.frozen;
  $('rewind-clear').hidden = !r.exists;
  $('rewind-one-row').hidden = !r.exists;
  if (!r.exists) { $('rewind-restore').hidden = true; $('rewind-plan').hidden = true; }
}

// Gatekeeper: what is paused right now and which files are stopped from running, each with its way back.
async function renderGate() {
  const box = $('gate-state');
  if (!box) return;
  const r = await call('gate_status');
  if (!isOk(r)) { box.textContent = errText(r); return; }
  const act = async (method, arg, done, forgotten) => {
    const res = await call(method, arg);
    if (isOk(res)) notice('info', forgotten && res.forgotten ? forgotten : done);
    else if (!res || res.error !== 'cancelled') notice('medium', errText(res));
    renderGate();
  };
  const row = (path, text, ...btns) => h('li', null, h('span', { class: 'rf-name', title: path }, text), ...btns);
  const btn = (label, fn) => { const b = h('button', { type: 'button', class: 'btn small' }, label); b.addEventListener('click', fn); return b; };
  const parts = [];
  if (r.mode === 'off') parts.push('Off.');
  else if (!r.realtime_on) parts.push('Real-time protection is off, so Gatekeeper is not running.');
  else if (!r.programs_watch) parts.push('The watch on programs that start is off, so Gatekeeper is not running.');
  else parts.push(r.mode === 'block' ? 'On: it pauses risky programs and asks you.' : 'Watching only: nothing is paused. See the log (Activity) for what it would have done.');
  if (r.error) parts.push('It has a problem: ' + r.error);
  if (r.held.length) parts.push(r.held.length === 1 ? 'One program is paused and waiting for your answer:' : r.held.length + ' programs are paused and waiting for your answer:');
  else if (r.locked.length) parts.push(r.locked.length === 1 ? 'One program is blocked:' : r.locked.length + ' programs are blocked:');
  box.textContent = parts.join(' ');
  $('gate-held').replaceChildren(...r.held.map((p) => row(p.path, p.name + ' (paused) · ' + p.verdict,
    btn('Allow…', () => act('gate_release', p.pid, p.name + ' continues.')),
    btn('Block', () => act('gate_end', p.pid, p.name + ' was closed and is blocked.')))));
  $('gate-locked').replaceChildren(...r.locked.map((f) => row(f.path, (f.name || f.path.split('\\').pop()) + ' (blocked) · ' + (f.verdict || f.level || ''),
    h('span', null), btn(f.missing ? 'Take off the list…' : 'Unblock…', () => act('gate_unlock', f.path, (f.name || 'The file') + ' can be started again.',
      (f.name || 'The file') + ' was taken off the list. Windows still refuses to start that file.')))));
  const allowed = r.allowed || [];
  $('gate-allowed-head').hidden = !allowed.length;
  $('gate-allowed').replaceChildren(...allowed.map((a) => {
    const name = a.name || String(a.path || '').split('\\').pop() || 'A program';
    return row(a.path || '', name + ' (allowed)' + (a.verdict ? ' · ' + a.verdict : ''),
      h('span', null), btn('Ask again', () => act('gate_disallow', a.sha256, 'Ellis will ask about ' + name + ' again.')));
  }));
}

function setupRewind() {
  if (!$('rewind-look')) return;
  const span = () => parseInt($('rewind-span').value, 10);
  const out = $('rewind-plan');
  const show = (text) => { out.hidden = false; out.textContent = text; };
  $('rewind-span').addEventListener('change', () => { $('rewind-restore').hidden = true; out.hidden = true; });
  $('rewind-look').addEventListener('click', async () => {
    const r = await call('rewind_plan', span());
    if (!isOk(r)) { show(errText(r)); $('rewind-restore').hidden = true; return; }
    const names = (r.sample || []).slice(0, 8).map((p) => p.split('\\').pop());
    // said in both cases: what is not put back, and why
    const rest = (r.newer ? ' For ' + r.newer.toLocaleString() + ' of them a newer version is saved too, but Ellis can\'t tell whether it is undamaged; you can pick it under Put back one file.' : '')
      + (r.no_version ? ' ' + r.no_version.toLocaleString() + ' changed files have no version from before then; look under Put back one file for a later one.' : '')
      + (r.whole ? ' ' + r.whole.toLocaleString() + ' changed files are undamaged and are left alone.' : '')
      + (r.changed_since ? ' ' + r.changed_since.toLocaleString() + ' files changed after the alarm are left alone.' : '');
    show(r.restore
      ? r.restore.toLocaleString() + ' files changed since ' + fmtTime(r.start * 1000) + ' have an earlier version (' + human(r.bytes) + '): '
        + names.join(', ') + (r.restore > names.length ? ' and ' + (r.restore - names.length).toLocaleString() + ' more' : '') + '.' + rest
        + ' Nothing has been changed yet.'
      : 'There is nothing to put back for files changed since ' + fmtTime(r.start * 1000) + '.' + rest);
    $('rewind-restore').hidden = !r.restore;
  });
  $('rewind-restore').addEventListener('click', async () => {
    const r = await call('rewind_restore', span());
    if (isOk(r)) {
      notice(r.failed_count ? 'medium' : 'info', 'Put back ' + r.restored.toLocaleString() + ' files.'
        + (r.failed_count ? ' ' + r.failed_count.toLocaleString() + ' could not be put back: ' + r.failed.slice(0, 3).join('; ') : ''));
      $('rewind-restore').hidden = true;
      out.hidden = true;
    } else if (!r || r.error !== 'cancelled') notice('medium', errText(r));
    renderRewind();
  });
  const find = async () => {
    const list = $('rewind-files');
    const note = $('rewind-files-note');
    const r = await call('rewind_files', $('rewind-find').value.trim());
    if (!isOk(r)) { list.replaceChildren(); note.hidden = false; note.textContent = errText(r); return; }
    const shown = r.files.slice(0, 30);
    list.replaceChildren(...shown.map((f) => {
      const sel = h('select', { 'aria-label': 'Saved version of ' + f.path },
        ...f.versions.map((v) => h('option', { value: String(v.taken) }, fmtDayTime(v.taken * 1000) + ' · ' + human(v.size))));
      const btn = h('button', { type: 'button', class: 'btn small' }, 'Put back…');
      btn.addEventListener('click', async () => {
        const res = await call('rewind_restore_one', f.path, parseFloat(sel.value));
        if (isOk(res)) { notice('info', 'Put back ' + f.path.split('\\').pop() + '.'); find(); }
        else if (!res || res.error !== 'cancelled') notice('medium', errText(res));
      });
      return h('li', null, h('span', { class: 'rf-name', title: f.path }, f.path.split('\\').slice(-2).join('\\')), sel, btn);
    }));
    note.hidden = false;
    note.textContent = !r.total ? 'No saved file matches that.'
      : r.total > shown.length ? 'Showing the ' + shown.length + ' most recently changed of ' + r.total.toLocaleString() + '. Type more of the name to narrow it down.'
      : r.total + (r.total === 1 ? ' file.' : ' files.');
  };
  $('rewind-find-go').addEventListener('click', find);
  $('rewind-find').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); find(); } });
  $('rewind-resume').addEventListener('click', async () => {
    const r = await call('rewind_resume');
    if (!isOk(r) && (!r || r.error !== 'cancelled')) notice('medium', errText(r));
    renderRewind();
  });
  $('rewind-clear').addEventListener('click', async () => {
    const r = await call('rewind_clear');
    if (isOk(r)) notice('info', 'All saved versions were deleted and Rewind is off.');
    else if (!r || r.error !== 'cancelled') notice('medium', errText(r));
    if (!r || r.error !== 'cancelled') {
      // Ellis has switched Rewind off: the box must say so at once, or ticking it again would change nothing
      await refreshState();
      if (pend().has('rewind')) stage('rewind', curVal('rewind'));
    }
    renderRewind();
  });
}

function setupSettings() {
  setupRewind();
  for (const b of document.querySelectorAll('[data-doc]')) b.addEventListener('click', () => call('open_doc', b.dataset.doc));
  for (const inp of document.querySelectorAll('#view-settings input[data-setting]')) {
    const key = inp.dataset.setting;
    if (inp.type === 'checkbox') {
      inp.addEventListener('change', () => stage(key, inp.checked));
    } else {
      inp.addEventListener('input', () => stage(key, inp.value.trim()));
      inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') e.preventDefault(); });
    }
  }
  for (const sel of document.querySelectorAll('#view-settings select[data-setting]')) {
    sel.addEventListener('change', () => { stage(sel.dataset.setting, sel.value); if (sel.id === 'set-tz') renderTz(); });
  }
  for (const b of document.querySelectorAll('[data-forget]')) {
    b.addEventListener('click', () => { pend().set(b.dataset.forget, ''); renderKeyRow(b.dataset.forget); renderApplyBars(); });
  }
  for (const b of document.querySelectorAll('[data-reveal]')) {
    b.addEventListener('click', () => {
      const inp = $(b.dataset.reveal);
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      b.textContent = show ? 'Hide' : 'Show';
      b.setAttribute('aria-pressed', show ? 'true' : 'false');
    });
  }
  for (const b of document.querySelectorAll('[data-open]')) b.addEventListener('click', () => openFolder(b.dataset.open));
  $('set-showlog').addEventListener('click', async () => {
    const pre = $('set-log');
    const btn = $('set-showlog');
    if (!pre.hidden) { pre.hidden = true; btn.textContent = 'Show recent log'; btn.setAttribute('aria-expanded', 'false'); return; }
    const r = await call('read_log', 200);
    pre.textContent = Array.isArray(r) ? (r.length ? r.join('\n') : 'The log is empty.') : 'Could not read the log: ' + errText(r);
    pre.hidden = false;
    btn.textContent = 'Hide log';
    btn.setAttribute('aria-expanded', 'true');
    pre.scrollTop = pre.scrollHeight;
  });
}

/* ---------------------------------------------------------------- daily check */
// Nothing is scheduled: the person presses the button, the ticked checks run in a row, and each run is kept.
const DAILY_NAMES = { intel: 'Threat list update', threat: 'Threat scan', quick: 'Quick scan', check: 'System check', updates: 'App update check' };
const DAILY_SHOWN = 7;

function setupDaily() {
  for (const inp of document.querySelectorAll('input[name="daily-task"]')) {
    inp.addEventListener('change', async () => {
      const picked = [...document.querySelectorAll('input[name="daily-task"]:checked')].map((x) => x.value);
      if (!picked.length) {
        inp.checked = true;
        notice('medium', 'The daily check needs at least one thing to do.');
        return;
      }
      stage('daily_tasks', picked.join(','));
    });
  }
  for (const inp of document.querySelectorAll('input[name="watch-folder"]')) {
    inp.addEventListener('change', () => stage('watch_folders', [...document.querySelectorAll('input[name="watch-folder"]:checked')].map((x) => x.value).join(',')));
  }
  $('daily-run').addEventListener('click', runDaily);
  $('ov-act-daily').addEventListener('click', () => openRoutine('daily'));
  $('weekly-run').addEventListener('click', runWeekly);
  $('ov-act-weekly').addEventListener('click', () => openRoutine('weekly'));
}

/* From Home: show the check's section in Settings, then ask to start it. */
function openRoutine(kind) {
  go('settings');
  setTimeout(() => $(kind + '-row').scrollIntoView({ block: 'center' }), 60);
  if (kind === 'weekly') runWeekly(); else runDaily();
}

/* 'today', 'yesterday (Fri 4 Dec)', or 'Mon 30 Nov, 5 days ago' */
function lastDate(isoStr) {
  const d = new Date(isoStr);
  if (isNaN(d)) return 'unknown';
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const day = new Date(d); day.setHours(0, 0, 0, 0);
  const diff = Math.round((today - day) / 86400e3);
  const date = d.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short', year: day.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
  if (diff <= 0) return 'today at ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  if (diff === 1) return 'yesterday (' + date + ')';
  return date + ', ' + diff + ' days ago';
}

const TIER_NAMES = { orange: 'orange', red: 'red', purple: 'purple', ellis: 'ember' };   // the 'ellis' key is the 1-year tier's id in streak.py

function renderStreak() {
  const box = $('ov-streak');
  const k = S.streak || (S.state && S.state.streak) || {};
  const n = k.days || 0;
  const warn = [k.clock_ok === false ? k.clock_why : '', ...(Array.isArray(k.notes) ? k.notes : [])].filter(Boolean);
  box.hidden = !n && !warn.length;
  syncRoutineButtons();
  if (box.hidden) return;
  box.classList.toggle('cold', !k.done_today);
  if (k.tier) box.dataset.tier = k.tier; else delete box.dataset.tier;
  $('ov-streak-text').textContent = n ? 'Daily check done ' + n + (n === 1 ? ' day' : ' days') + ' in a row' : 'No streak right now';
  const w = $('ov-streak-warn');                 // only shown when the PC clock or the record has a problem
  w.hidden = !warn.length;
  w.textContent = warn.join(' ');
}

/* The daily and weekly buttons, on Home and in Settings: off while anything runs, or until the next day / week opens. */
function syncRoutineButtons() {
  const d = S.daily || (S.state && S.state.daily) || {};
  const w = S.weekly || (S.state && S.state.weekly) || {};
  const busy = !!d.running || !!w.running || !!S.scanning || !!S.checking;
  const dl = !!d.locked && !d.running, wl = !!w.locked && !w.running;
  for (const id of ['daily-run', 'ov-act-daily']) {
    const b = $(id);
    b.disabled = busy || dl;
    b.title = dl ? "Today's daily check is done. It opens again at 12:00 am (" + inText(d.next_open) + ').' : '';
  }
  for (const id of ['weekly-run', 'ov-act-weekly']) {
    const b = $(id);
    b.disabled = busy || wl;
    b.title = wl ? "This week's weekly check is done. It opens again on Monday at 12:00 am (" + inText(w.next_open) + ').' : '';
  }
}

/* 'in 5 h 20 min', 'in 12 min', 'in 3 days' */
function inText(isoStr) {
  const ms = new Date(isoStr) - Date.now();
  if (!(ms > 0)) return 'now';
  const m = Math.ceil(ms / 60e3);
  if (m < 60) return 'in ' + m + ' min';
  if (m < 48 * 60) return 'in ' + Math.floor(m / 60) + ' h ' + (m % 60) + ' min';
  return 'in ' + Math.round(m / 1440) + ' days';
}

/* Keeps the "opens in ..." text current and unlocks the buttons at 12:00 am, without waiting for anything else.
   One timer, at most once a minute, and only while a check is locked. */
let lockTimer = 0;
function scheduleLockTick() {
  clearTimeout(lockTimer);
  const d = S.daily || {}, w = S.weekly || {};
  const opens = [d.locked && d.next_open, w.locked && w.next_open].filter(Boolean).map((x) => new Date(x).getTime()).filter((x) => x > 0);
  if (!opens.length) return;
  const first = Math.min(...opens);
  lockTimer = setTimeout(async () => {
    if (Date.now() >= first) await refreshState();
    else scheduleLockTick();
    renderDaily();
    renderWeekly();
    mark('overview');
  }, Math.max(1000, Math.min(first - Date.now() + 1500, 60e3)));
}

/* ---------------------------------------------------------------- time zone */
async function loadZones() {
  if (S.zones) return S.zones;
  const r = await call('list_time_zones');
  if (isOk(r) && Array.isArray(r.zones)) S.zones = r.zones;
  return S.zones || [];
}

function tzName(v) {
  const tz = (S.state && S.state.tz) || {};
  if (!v || v === 'auto') return 'Automatic (' + (tz.windows_display || "Windows' time zone") + ')';
  const z = (S.zones || []).find((x) => x.key === v);
  return z ? z.display : v;
}

function fillZones(sel, auto, blank) {
  const zones = S.zones || [];
  const sig = (auto || '') + '|' + (blank ? 1 : 0) + '|' + zones.length;
  if (sel.dataset.sig === sig) return;
  sel.dataset.sig = sig;
  const opts = [];
  if (blank) opts.push(h('option', { value: '', disabled: true }, 'Not chosen yet'));
  if (auto) opts.push(h('option', { value: 'auto' }, auto));
  for (const z of zones) opts.push(h('option', { value: z.key }, z.display));
  sel.replaceChildren(...opts);
}

async function renderTz() {
  const sel = $('set-tz');
  await loadZones();
  const tz = (S.state && S.state.tz) || {};
  fillZones(sel, 'Automatic: ' + (tz.windows_display || "Windows' time zone"), !savedVal('time_zone'));
  const v = curVal('time_zone') || '';
  if (document.activeElement !== sel) sel.value = v;
  const pending = pend().has('time_zone');
  $('tz-now').textContent = pending ? 'Applies when you press Apply changes.'
    : v ? 'In use: ' + tz.display + '.' : 'Not chosen yet, so the daily check follows Windows: ' + (tz.windows_display || '') + '.';
}

function renderRunHist(box, d, allKey, rerender) {
  const hist = Array.isArray(d.history) ? d.history : [];
  if (!hist.length) { box.replaceChildren(h('p', { class: 'hint' }, 'No runs recorded yet.')); return; }
  const shown = S[allKey] ? hist : hist.slice(0, DAILY_SHOWN);
  const kids = [h('p', { class: 'daily-hist-head' }, 'Record' + (d.total ? ' · ' + d.total + ' run' + (d.total === 1 ? '' : 's') + ' kept' : ''))];
  const ul = h('ul', { class: 'daily-hist-list' });
  for (const r of shown) {
    ul.append(h('li', { class: r.problems ? 'bad' : '' },
      h('span', { class: 'dh-when' }, fmtDayTime(r.when, true)),
      h('span', { class: 'dh-what' }, (r.lines || []).join(' · ') || 'nothing to report'),
      h('span', { class: 'dh-took' }, fmtSecs(r.seconds))));
  }
  kids.push(ul);
  if (hist.length > DAILY_SHOWN) {
    const more = h('button', { type: 'button', class: 'link' }, S[allKey] ? 'Show fewer' : 'Show all ' + hist.length);
    more.addEventListener('click', () => { S[allKey] = !S[allKey]; rerender(); });
    kids.push(more);
  }
  box.replaceChildren(...kids);
}

/* ---------------------------------------------------------------- weekly check */
const WEEKLY_NAMES = { intel: 'Threat list update', restore: 'Restore point', temp: 'Temporary files clean-up', full: 'Full scan', check: 'System check', updates: 'App update check' };

async function runWeekly() {
  const d = S.daily || {}, w = S.weekly || {};
  if (w.running || d.running) return;
  if (w.locked) {
    notice('info', "This week's weekly check is done. The next one opens on Monday at 12:00 am (" + inText(w.next_open) + ').');
    return;
  }
  const ok = await confirmSheet({
    title: 'Run the weekly check now?',
    body: [
      h('p', null, 'These run one after the other:'),
      h('ul', { class: 'change-list' }, Object.values(WEEKLY_NAMES).map((t) => h('li', null, t))),
      h('p', null, 'Windows asks for administrator permission to make the restore point. If you say no, everything else still runs.'),
      h('p', null, 'The clean-up only deletes temporary files that are at least a day old and not in use. Documents, pictures and other personal files there stay for 30 days. Nothing in your own folders is touched.'),
      h('p', { class: 'mut' }, 'The full scan checks every internal and USB drive, so this can take an hour or more. It runs at low priority, so you can keep using the PC.'),
    ],
    ok: 'Start weekly check',
    focusCancel: true,
  });
  if (!ok) return;
  const r = await call('weekly_run_now');
  if (r && r.locked) { notice('info', errText(r)); await refreshState(); renderWeekly(); mark('overview'); return; }
  if (!isOk(r)) { notice('medium', 'Could not start the weekly check: ' + errText(r)); return; }
  S.weekly = Object.assign({}, S.weekly || {}, { running: true, step: 0 });
  renderWeekly();
  mark('overview');
}

function renderWeekly() {
  const w = S.weekly || (S.state && S.state.weekly) || {};
  const d = S.daily || {};
  syncRoutineButtons();
  const out = [];
  if (w.running) {
    out.push(h('span', { class: 'chip warn' }, h('i', { 'aria-hidden': 'true' }), 'Running'),
      ' ' + (w.name ? 'Step ' + (w.step || 1) + ' of ' + (w.steps || 1) + ': ' + w.name + '…' : 'Starting…'));
  } else if (w.locked) {
    out.push(h('span', { class: 'chip ok' }, h('i', { 'aria-hidden': 'true' }), 'Done this week'),
      ' Next weekly check from Monday 12:00 am (' + inText(w.next_open) + ').');
  } else if (w.last && !w.due) {
    out.push(h('span', { class: 'chip ok' }, h('i', { 'aria-hidden': 'true' }), 'Done this week'), ' Last run ' + lastDate(w.last.when) + '.');
  } else {
    out.push(h('span', { class: 'chip warn' }, h('i', { 'aria-hidden': 'true' }), 'Due'), ' ' + (w.last ? 'Last run ' + lastDate(w.last.when) + '.' : 'Not run yet.'));
  }
  $('weekly-status').replaceChildren(...out);
  renderRunHist($('weekly-hist'), w, 'weeklyAll', renderWeekly);
}

function onWeekly(ev) {
  const step = ev.state === 'running' ? { running: true, step: ev.step, steps: ev.steps, name: ev.name } : {};
  S.weekly = Object.assign({}, ev.status || S.weekly || {}, step);
  if (ev.state === 'done') {
    S.weekly.running = false;
    const l = ev.last || {};
    if (l.problems) notice('high', 'Weekly check: ' + (l.lines || []).join(' · '));
    else notice('info', 'Weekly check finished: ' + ((l.lines || []).join(' · ') || 'nothing to report') + '.');
  }
  renderWeekly();
  renderDaily();
  mark('overview');
}

async function runDaily() {
  if (S.daily && S.daily.running) return;
  if (S.daily && S.daily.locked) {
    notice('info', "Today's daily check is done. The next one opens at 12:00 am (" + inText(S.daily.next_open) + ').');
    return;
  }
  const tasks = String(savedVal('daily_tasks') || '').split(',').filter(Boolean);
  const ok = await confirmSheet({
    title: 'Run the daily check now?',
    body: [
      h('p', null, 'These run one after the other:'),
      h('ul', { class: 'change-list' }, tasks.map((t) => h('li', null, DAILY_NAMES[t] || t))),
      pend().has('daily_tasks') ? h('p', { class: 'mut' }, 'Your new choice of checks is not applied yet, so the saved list above is used.') : null,
      h('p', { class: 'mut' }, 'It usually takes a few minutes.'),
    ],
    ok: 'Start daily check',
    focusCancel: true,
  });
  if (!ok) return;
  const r = await call('daily_run_now');
  if (r && r.locked) { notice('info', errText(r)); await refreshState(); renderDaily(); mark('overview'); return; }
  if (!isOk(r)) { notice('medium', 'Could not start the daily check: ' + errText(r)); return; }
  S.daily = Object.assign({}, S.daily || {}, { running: true, step: 0 });
  renderDaily();
}

function fmtDayTime(isoStr, short) {
  const d = new Date(isoStr);
  if (isNaN(d)) return '';
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const day = new Date(d); day.setHours(0, 0, 0, 0);
  const diff = Math.round((today - day) / 86400e3);
  const t = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const dayTxt = diff === 0 ? 'Today' : diff === 1 ? 'Yesterday'
    : d.toLocaleDateString([], diff < 7 ? { weekday: 'long' } : { day: 'numeric', month: 'short', year: day.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
  return short ? dayTxt + ' ' + t : dayTxt.toLowerCase() + ' at ' + t;
}

function fmtSecs(n) {
  n = Number(n) || 0;
  return n < 60 ? n + ' s' : Math.round(n / 60) + ' min';
}

function renderDaily() {
  const s = (S.state && S.state.settings) || {};
  const d = S.daily || (S.state && S.state.daily) || {};
  const tasks = String(curVal('daily_tasks') || '').split(',');
  for (const inp of document.querySelectorAll('input[name="daily-task"]')) inp.checked = tasks.includes(inp.value);
  syncRoutineButtons();
  const out = [];
  if (d.running) {
    out.push(h('span', { class: 'chip warn' }, h('i', { 'aria-hidden': 'true' }), 'Running'),
      ' ' + (d.name ? 'Step ' + (d.step || 1) + ' of ' + (d.steps || 1) + ': ' + d.name + '…' : 'Starting…'));
  } else if (d.locked) {
    const l = d.last || {};
    out.push(h('span', { class: 'chip ok' }, h('i', { 'aria-hidden': 'true' }), 'Done for today'),
      ' Next daily check from 12:00 am (' + inText(d.next_open) + ').');
    if (l.counted === false && l.why) out.push(h('br'), h('span', { class: 'mut' }, "Today's run didn't count towards your streak: " + l.why + '.'));
  } else if (d.today) {
    out.push(h('span', { class: 'chip warn' }, h('i', { 'aria-hidden': 'true' }), 'Not finished today'),
      ' The last run (' + fmtDayTime(d.last && d.last.when) + ') stopped before the end, so you can run it again.');
  } else {
    out.push(h('span', { class: 'chip warn' }, h('i', { 'aria-hidden': 'true' }), 'Not run yet today'),
      ' ' + (d.last ? 'Last run ' + lastDate(d.last.when) + '.' : 'Never run yet.'));
  }
  $('daily-status').replaceChildren(...out);
  renderRunHist($('daily-hist'), d, 'dailyAll', renderDaily);
}

function onDaily(ev) {
  const step = ev.state === 'running' ? { running: true, step: ev.step, steps: ev.steps, name: ev.name } : {};
  S.daily = Object.assign({}, ev.status || S.daily || {}, step);
  if (ev.state === 'done') {
    S.daily.running = false;
    const l = ev.last || {};
    const before = (S.streak && S.streak.days) || 0;
    const beforeTier = (S.streak && S.streak.tier) || '';
    if (ev.streak) S.streak = ev.streak;
    if (l.problems) notice('high', 'Daily check: ' + (l.lines || []).join(' · '));
    else notice('info', 'Daily check finished: ' + ((l.lines || []).join(' · ') || 'nothing to report') + '.');
    const k = S.streak || {};
    if (l.counted !== false && k.done_today && k.days > before) {
      notice('info', 'Streak: daily check done ' + k.days + (k.days === 1 ? ' day.' : ' days in a row.')
        + (k.tier && k.tier !== beforeTier ? ' Your flame is now ' + (TIER_NAMES[k.tier] || k.tier) + '.' : ''));
    } else if (l.counted === false) {
      notice('medium', "This daily check didn't count towards your streak: " + (l.why || 'it did not finish') + '.'
        + (l.complete === false ? ' You can run it again today.' : ''));
    }
  }
  renderDaily();
  renderWeekly();
  mark('overview');
}

function renderSettings() {
  renderDaily();
  renderWeekly();
  renderTz();
  renderIntel();
  renderUpdate();
  renderAllowed();
  renderApplyBars();
  renderGate();
  renderRewind();
  for (const inp of document.querySelectorAll('#view-settings input[data-setting]')) {
    const k = inp.dataset.setting;
    if (SECRET_KEYS.includes(k)) renderKeyRow(k);
    else if (inp.type === 'checkbox') inp.checked = !!curVal(k);
    else if (document.activeElement !== inp) inp.value = curVal(k) || '';
  }
  for (const sel of document.querySelectorAll('#view-settings select[data-setting]')) {
    const v = curVal(sel.dataset.setting);
    if (sel.id !== 'set-tz' && document.activeElement !== sel && v != null && v !== '') sel.value = v;
  }
  const wf = String(curVal('watch_folders') == null ? '' : curVal('watch_folders')).split(',');
  const hasOd = !!(S.state && S.state.has_onedrive);
  for (const inp of document.querySelectorAll('input[name="watch-folder"]')) {
    inp.checked = wf.includes(inp.value);
    if (inp.value === 'onedrive') { inp.disabled = !hasOd && !inp.checked; inp.parentElement.title = hasOd ? '' : 'No OneDrive folder was found on this PC'; }
  }
  $('set-appdir').textContent = (S.state && S.state.app_dir) || '';
}

let aboutLoaded = false;
async function loadAbout() {
  if (aboutLoaded) return;
  const a = await call('about');
  if (!a || a.ok === false) return;
  aboutLoaded = true;
  const dl = $('about-dl');
  dl.replaceChildren();
  const row = (k, v) => { if (v != null && v !== '') dl.append(h('dt', null, k), h('dd', null, String(v))); };
  row('Version', a.version);
  row('Detection rules', typeof a.engine_rules === 'number' ? num(a.engine_rules) : a.engine_rules);
  row('Known-bad list', typeof a.known_bad_entries === 'number' ? num(a.known_bad_entries) + ' entries' : a.known_bad_entries);
  row('Python', a.python);
  row('Publisher', 'Riza Karlsen');
  row('Copyright', 'Copyright (C) 2026 Riza Karlsen');
  $('about-lic').textContent = a.licenses_text || 'No licence text available.';
}

/* ======================================================================= other tools */

/* Windows Settings page for each device-security item. The backend may send its own `page`;
   otherwise the key or label picks one. open_settings() only accepts ms-settings: URIs. */
const DEV_PAGES = [
  [/bitlocker|encrypt/i, 'ms-settings:deviceencryption'],
  [/update/i, 'ms-settings:windowsupdate'],
  [/tpm|secure.?boot|firewall|defender|signature|antivirus/i, 'ms-settings:windowsdefender'],
];
const CHIP = { ok: 'OK', warn: 'Check', bad: 'Fix', unknown: 'Unknown' };
function chipEl(state, label) {
  const s = CHIP[state] ? state : 'unknown';
  return h('span', { class: 'chip ' + s }, h('i', { 'aria-hidden': 'true' }), label || CHIP[s]);
}

const updItems = () => (S.upd && Array.isArray(S.upd.items) ? S.upd.items : []);
const updPending = () => updItems().filter((it) => !(S.updProg[it.id] && S.updProg[it.id].state === 'done'));

function setupOther() {
  $('picks-check').addEventListener('click', loadPicks);
  $('upd-check').addEventListener('click', updScan);
  $('upd-sel').addEventListener('click', () => updInstallFlow([...S.updSel]));
  $('upd-all').addEventListener('click', () => updInstallFlow(updPending().map((it) => it.id)));
  $('upd-allbox').addEventListener('change', (e) => {
    S.updSel.clear();
    if (e.target.checked) for (const it of updPending()) S.updSel.add(it.id);
    paintUpd();
  });
  $('upd-body').addEventListener('change', (e) => {
    const cb = e.target.closest('input[data-id]');
    if (!cb) return;
    if (cb.checked) S.updSel.add(cb.dataset.id); else S.updSel.delete(cb.dataset.id);
    paintUpd();
  });
  $('dev-check').addEventListener('click', () => loadDevice(true));
  $('wifi-check').addEventListener('click', loadWifi);
  $('tmp-clean').addEventListener('click', tempCleanFlow);
  $('rp-make').addEventListener('click', restorePointFlow);
  $('wdo-start').addEventListener('click', offlineScanFlow);
  renderWdo();
}

/* first visit reads the quick, read-only facts; the update check (network, slower) waits for a click */
function loadOther() {
  if (!S.otherLoaded) {
    S.otherLoaded = true;
    loadPicks();
    loadDevice();
    loadWifi();
  }
  loadTemp();
}

function renderOther() {
  renderUpdates();
  renderDevice();
  renderWifi();
  renderTemp();
  renderRp();
}

/* ---------------------------------------------------- software updates (winget) */

async function updScan() {
  if (S.updScanning || S.updInstalling) return;
  S.updScanning = true;
  renderUpdates();
  clearTimeout(S.updTimer);
  // safety net: if the `updates` event never comes, give the button back after 4 minutes
  S.updTimer = setTimeout(() => { if (S.updScanning) { S.updScanning = false; notice('medium', 'The update check took too long. Try again.'); renderUpdates(); } }, 240000);
  const r = await call('updates_scan');
  if (!isOk(r)) {
    clearTimeout(S.updTimer);
    S.updScanning = false;
    notice('high', 'Could not check for updates: ' + errText(r));
    renderUpdates();
  }
}

function onUpdates(ev) {
  clearTimeout(S.updTimer);
  S.updScanning = false;
  const items = (Array.isArray(ev.items) ? ev.items : [])
    .filter((it) => it && (it.id || it.name))
    .map((it) => ({
      name: String(it.name || it.id), id: String(it.id || it.name),
      current: it.current == null ? '' : String(it.current), available: it.available == null ? '' : String(it.available),
      source: it.source ? String(it.source) : 'winget',
    }));
  S.upd = { items, when: ev.when || new Date().toISOString(), winget: ev.winget !== false, error: ev.error ? String(ev.error) : '' };
  if (!S.updInstalling) S.updProg = {};
  const ids = new Set(items.map((it) => it.id));
  for (const id of [...S.updSel]) if (!ids.has(id)) S.updSel.delete(id);
  buildUpdRows();
  renderUpdates();
  mark('navn');
}

function onUpdateProgress(ev) {
  if (!ev.id) return;
  const id = String(ev.id);
  const state = ['queued', 'running', 'done', 'failed'].includes(ev.state) ? ev.state : 'running';
  if (!S.updInstalling) S.updRun = new Set();
  S.updRun.add(id);
  S.updProg[id] = { state, message: ev.message ? String(ev.message) : '' };
  if (state === 'done') S.updSel.delete(id);
  if (!S.updInstalling) { S.updInstalling = true; mark('side'); }
  renderUpdates();
  mark('navn');
}

function onUpdatesDone(ev) {
  S.updInstalling = false;
  let done = 0, failed = 0;
  for (const id of Object.keys(S.updProg)) {
    const p = S.updProg[id];
    if (p.state !== 'done' && p.state !== 'failed') delete S.updProg[id];      // queued but never started
    else if (!S.updRun.has(id)) continue;                                      // from an earlier run
    else if (p.state === 'done') done++;
    else failed++;
  }
  if (Number.isInteger(ev.done) && Number.isInteger(ev.failed)) { done = ev.done; failed = ev.failed; }
  if (done || failed) {
    notice(failed ? 'medium' : 'low', (done ? 'Updated ' + plural(done, 'app') + '.' : 'No apps were updated.') + (failed ? ' ' + plural(failed, 'update') + ' failed; the list says why.' : ''));
  }
  renderUpdates();
  mark('navn', 'side');
}

function buildUpdRows() {
  const body = $('upd-body');
  body.replaceChildren();
  for (const it of updItems()) {
    const cb = h('input', { type: 'checkbox', 'data-id': it.id, 'aria-label': 'Select ' + it.name });
    const st = h('span', { class: 'ust' });
    const tr = h('tr', null,
      h('td', { class: 'c-chk' }, cb),
      h('td', { title: it.name + '\n' + it.id }, h('span', { class: 'app-n' }, it.name), h('span', { class: 'app-id' }, it.id)),
      h('td', { class: 'ver', title: it.current }, it.current || 'Unknown'),
      h('td', { class: 'ver new', title: it.available }, it.available),
      h('td', { class: 'mut' }, it.source),
      h('td', null, st));
    tr._id = it.id; tr._cb = cb; tr._st = st; tr._key = '';
    body.append(tr);
  }
}

function paintUpd() {
  const busy = S.updScanning || S.updInstalling;
  const pend = new Set(updPending().map((it) => it.id));
  for (const tr of $('upd-body').children) {
    const id = tr._id;
    const p = S.updProg[id];
    const on = S.updSel.has(id);
    tr._cb.checked = on;
    tr._cb.disabled = busy || !pend.has(id);
    tr.classList.toggle('on', on);
    const key = p ? p.state + '|' + p.message : '';
    if (key === tr._key) continue;               // keep the running bar's animation when nothing changed
    tr._key = key;
    const st = tr._st;
    st.className = 'ust' + (p ? ' ' + p.state : '');
    st.title = p && p.message ? p.message : '';
    if (!p) st.replaceChildren();
    else if (p.state === 'queued') st.replaceChildren(h('span', null, 'Waiting'));
    else if (p.state === 'running') st.replaceChildren(h('i', { class: 'ubar', 'aria-hidden': 'true' }), h('span', null, 'Updating'));
    else if (p.state === 'done') st.replaceChildren(h('span', null, 'Updated'));
    else st.replaceChildren(h('span', null, 'Failed' + (p.message ? ': ' + p.message : '')));
  }
  let selN = 0;
  for (const id of S.updSel) if (pend.has(id)) selN++;
  const bs = $('upd-sel');
  bs.disabled = busy || !selN;
  bs.textContent = selN ? 'Update selected (' + num(selN) + ')' : 'Update selected';
  $('upd-all').disabled = busy || !pend.size;
  const ab = $('upd-allbox');
  ab.disabled = busy || !pend.size;
  ab.checked = pend.size > 0 && selN === pend.size;
  ab.indeterminate = selN > 0 && selN < pend.size;
  const bc = $('upd-check');
  bc.disabled = busy;
  bc.textContent = S.updScanning ? 'Checking…' : S.upd ? 'Check again' : 'Check for updates';
}

function renderUpdates() {
  const u = S.upd;
  const items = updItems();
  const nw = $('upd-nowinget');
  nw.hidden = !(u && u.winget === false);
  if (!nw.hidden) {
    nw.replaceChildren(h('strong', null, 'winget is not on this PC. '),
      'Ellis uses winget, the Windows Package Manager, to update apps. Get “App Installer” from the Microsoft Store (it is free and from Microsoft), then press Check again.');
  }
  const status = $('upd-status');
  status.replaceChildren();
  if (S.updScanning) {
    status.append('Asking winget which apps have updates. This can take a minute.');
  } else if (S.updInstalling) {
    const all = [...S.updRun].map((id) => S.updProg[id]).filter(Boolean);
    const fin = all.filter((p) => p.state === 'done' || p.state === 'failed').length;
    status.append(h('strong', null, 'Updating ' + num(Math.min(fin + 1, all.length)) + ' of ' + num(all.length) + '.'), ' Approve any Windows prompt that appears.');
  } else if (!u) {
    status.append("Not checked yet. Ellis asks winget, the Windows Package Manager, which of your apps have newer versions, and accepts the terms of its sources (Microsoft's winget and Microsoft Store) for you. Nothing is installed until you choose.");
  } else if (u.winget === false) {
    status.append('Could not check: winget is missing.');
  } else if (u.error && !items.length) {
    status.append('Could not check: ' + u.error);
  } else if (!items.length) {
    status.append(h('strong', null, 'Everything winget knows about is up to date.'), ' Checked ' + fmtWhen(u.when) + '.');
  } else {
    const n = updPending().length;
    status.append(h('strong', null, n ? plural(n, 'update') + ' available.' : 'All updates installed.'), ' Checked ' + fmtWhen(u.when) + '.');
  }
  $('upd-wrap').hidden = !items.length;
  paintUpd();
}

async function updInstallFlow(ids) {
  if (S.updInstalling || S.updScanning) return;
  const want = new Set(ids);
  const list = updPending().filter((it) => want.has(it.id));
  if (!list.length) return;
  const one = list.length === 1;
  const ul = h('ul');
  for (const it of list.slice(0, 8)) {
    ul.append(h('li', null, h('span', { class: 'an', title: it.id }, it.name), h('span', { class: 'vv' }, (it.current || '?') + ' → ' + it.available)));
  }
  if (list.length > 8) ul.append(h('li', null, h('span', { class: 'mut' }, 'and ' + num(list.length - 8) + ' more')));
  const ok = await confirmSheet({
    title: one ? 'Update ' + list[0].name + '?' : 'Update ' + plural(list.length, 'app') + '?',
    body: [
      h('p', null, "winget downloads each update from its publisher and installs it quietly, one app at a time. Pressing Update accepts, for you, the licence terms of each app listed and the terms of the source it comes from. They are on each publisher's site. If you have not agreed to them, press Cancel."),
      ul,
      h('p', null, h('strong', null, 'Some updates show a Windows administrator prompt.'), ' Approve it to let that update continue. If you decline, that app is skipped.'),
      h('p', { class: 'mut' }, 'Close the apps first if you can. An app that is open may fail to update.'),
    ],
    ok: one ? 'Update' : 'Update ' + num(list.length),
  });
  if (!ok) return;
  const want2 = list.map((it) => it.id);
  S.updRun = new Set(want2);
  for (const id of want2) S.updProg[id] = { state: 'queued', message: '' };
  S.updInstalling = true;
  renderUpdates();
  mark('side');
  const r = await call('updates_install', want2);
  if (!isOk(r)) {
    for (const id of want2) delete S.updProg[id];
    S.updInstalling = false;
    notice('high', 'Could not start the updates: ' + errText(r));
    renderUpdates();
    mark('side');
  }
}

/* ---------------------------------------------------- device security */

async function loadDevice(refresh) {
  if (S.devBusy) return;
  S.devBusy = true;
  renderDevice();
  const r = refresh === true ? await call('device_security', true) : await call('device_security');
  S.devBusy = false;
  S.dev = isOk(r) && Array.isArray(r.items) ? { items: r.items.filter((x) => x && typeof x === 'object'), warning: r.warning ? String(r.warning) : '' } : { error: errText(r) };
  renderDevice();
}

function devPage(it) {
  if (typeof it.page === 'string' && /^ms-settings:/i.test(it.page)) return it.page;
  const k = String(it.key || '') + ' ' + String(it.label || '');
  for (const [re, p] of DEV_PAGES) if (re.test(k)) return p;
  return 'ms-settings:windowsdefender';
}

async function openSettings(page) {
  const r = await call('open_settings', page);
  if (!isOk(r)) notice('medium', 'Could not open Windows Settings: ' + errText(r));
}

function renderDevice() {
  const ul = $('dev-list');
  const b = $('dev-check');
  ul.setAttribute('aria-busy', S.devBusy ? 'true' : 'false');
  b.disabled = S.devBusy;
  b.textContent = S.devBusy ? 'Checking…' : 'Check again';
  const d = S.dev;
  if (!d) { ul.replaceChildren(h('li', { class: 'none' }, S.devBusy ? 'Reading Windows security settings…' : 'Not checked yet.')); return; }
  if (d.error) { ul.replaceChildren(h('li', { class: 'none' }, 'Could not read device security: ' + d.error)); return; }
  const warn = d.warning ? [h('li', { class: 'none' }, d.warning)] : [];
  if (!d.items.length) { ul.replaceChildren(...warn, h('li', { class: 'none' }, 'Nothing to show.')); return; }
  ul.replaceChildren(...warn, ...d.items.map((it) => {
    const label = String(it.label || it.key || '');
    return h('li', null,
      chipEl(String(it.state || 'unknown').toLowerCase()),
      h('div', { class: 'what' }, h('strong', null, label), it.detail ? h('small', null, String(it.detail)) : null),
      h('button', { type: 'button', class: 'link', 'aria-label': 'Open settings for ' + label, onclick: () => openSettings(devPage(it)) }, 'Open settings'));
  }));
}

/* ---------------------------------------------------- recommended add-ons */
// The list and the store addresses live in tools.py; this page only names a pick and a store,
// and Ellis opens that official page in the default browser.
const STORE_NAMES = { chrome: 'Chrome Web Store', edge: 'Edge Add-ons', firefox: 'Firefox Add-ons' };
const STORE_BROWSERS = { chrome: ['Chrome', 'Brave', 'Vivaldi'], edge: ['Edge'], firefox: ['Firefox'] };

async function loadPicks() {
  if (S.picksBusy) return;
  S.picksBusy = true;
  renderPicks();
  const r = await call('security_picks');
  S.picksBusy = false;
  S.picks = isOk(r) && Array.isArray(r.extensions) ? r : { error: errText(r) };
  renderPicks();
}

async function openPick(key, store) {
  const r = await call('open_pick', key, store || null);
  if (!isOk(r)) notice('medium', 'Could not open the page: ' + errText(r));
}

function listWords(a) {
  return a.length <= 1 ? a.join('') : a.slice(0, -1).join(', ') + ' and ' + a[a.length - 1];
}

function renderPicks() {
  const ue = $('picks-ext'), ua = $('picks-apps'), b = $('picks-check');
  for (const u of [ue, ua]) u.setAttribute('aria-busy', S.picksBusy ? 'true' : 'false');
  b.disabled = !!S.picksBusy;
  b.textContent = S.picksBusy ? 'Checking…' : 'Check again';
  const p = S.picks;
  if (!p) { const m = S.picksBusy ? 'Looking at your browsers and apps…' : 'Not checked yet.'; ue.replaceChildren(h('li', { class: 'none' }, m)); ua.replaceChildren(); return; }
  if (p.error) { ue.replaceChildren(h('li', { class: 'none' }, 'Could not check: ' + p.error)); ua.replaceChildren(); return; }
  const have = new Set(p.browsers || []);
  ue.replaceChildren(...p.extensions.map((e) => {
    const inn = Array.isArray(e.installed_in) ? e.installed_in : [];
    const missing = (p.browsers || []).filter((br) => !inn.includes(br));
    const where = inn.length
      ? 'Added in ' + listWords(inn) + (missing.length ? '. Not in ' + listWords(missing) + ' yet.' : '.')
      : (p.browsers && p.browsers.length ? 'Not added to ' + listWords(p.browsers) + ' yet.' : '');
    return h('li', null,
      inn.length ? chipEl('ok', 'Added') : chipEl('unknown', 'Not added'),
      h('div', { class: 'what' }, h('strong', null, e.name), h('small', null, e.what), where ? h('span', { class: 'where' }, where) : null),
      h('div', { class: 'acts' }, (e.stores || []).map((st) => h('button', {
        type: 'button', class: 'link',
        title: 'For ' + listWords(STORE_BROWSERS[st].filter((x) => have.has(x)).concat(have.size ? [] : STORE_BROWSERS[st])),
        'aria-label': 'Open ' + e.name + ' in the ' + STORE_NAMES[st],
        onclick: () => openPick(e.key, st),
      }, STORE_NAMES[st]))));
  }));
  ua.replaceChildren(...(p.apps || []).map((a) => h('li', null,
    a.installed === true ? chipEl('ok', 'Installed') : a.installed === false ? chipEl('unknown', 'Not installed') : chipEl('unknown', 'Unknown'),
    h('div', { class: 'what' }, h('strong', null, a.name), h('small', null, a.what)),
    h('div', { class: 'acts' }, h('button', { type: 'button', class: 'link', 'aria-label': 'Open the ' + a.name + ' download page', onclick: () => openPick(a.key) },
      a.installed ? 'Website' : 'Download page')))));
}

/* ---------------------------------------------------- Wi-Fi */

async function loadWifi() {
  if (S.wifiBusy) return;
  S.wifiBusy = true;
  renderWifi();
  const r = await call('wifi_check');
  S.wifiBusy = false;
  S.wifi = isOk(r) ? r : { ok: false, error: errText(r) };
  renderWifi();
}

function renderWifi() {
  const out = $('wifi-out');
  const b = $('wifi-check');
  const w = S.wifi;
  b.disabled = S.wifiBusy;
  b.textContent = S.wifiBusy ? 'Checking…' : w ? 'Check again' : 'Check Wi-Fi';
  if (!w) { out.replaceChildren(h('span', { class: 'sub' }, S.wifiBusy ? 'Checking…' : 'Not checked yet.')); return; }
  if (w.ok === false) { out.replaceChildren(h('span', { class: 'sub' }, 'Could not check Wi-Fi: ' + w.error)); return; }
  if (!w.connected) {
    const unread = w.state === 'unknown' || w.state === 'needs_location';      // Ellis could not tell, so it doesn't say "not on Wi-Fi"
    out.replaceChildren(chipEl('unknown', unread ? 'Unknown' : 'Not on Wi-Fi'), h('span', { class: 'sub' }, w.detail ? String(w.detail) : 'This PC is not connected to a Wi-Fi network. It may be on a cable.'));
    return;
  }
  const s = ['ok', 'warn', 'bad'].includes(w.level) ? w.level : 'unknown';
  out.replaceChildren(
    chipEl(s, { ok: 'Encrypted', warn: 'Weak', bad: 'Unsafe' }[s] || 'Unknown'),
    h('span', { class: 'val', title: w.ssid || '' }, w.ssid ? String(w.ssid) : 'Hidden network'),
    h('span', { class: 'sub' }, [w.auth, w.cipher].filter(Boolean).join(' · ')),
    w.detail ? h('span', { class: 'sub' }, String(w.detail)) : null);
}

/* ---------------------------------------------------- temporary files */

async function loadTemp() {
  if (S.tempBusy || S.cleaning) return;
  S.tempBusy = true;
  renderTemp();
  const r = await call('temp_size');
  S.tempBusy = false;
  S.temp = isOk(r) && typeof r.bytes === 'number' ? r : { ok: false, error: errText(r) };
  renderTemp();
}

function renderTemp() {
  const out = $('tmp-out');
  const b = $('tmp-clean');
  const t = S.temp;
  b.disabled = S.tempBusy || S.cleaning || !t || t.ok === false || !t.bytes;
  b.textContent = S.cleaning ? 'Cleaning…' : 'Clean';
  if (S.cleaning) { out.replaceChildren(h('span', { class: 'val' }, t ? human(t.bytes) : ''), h('span', { class: 'sub' }, 'Deleting temporary files…')); return; }
  if (!t) { out.replaceChildren(h('span', { class: 'sub' }, S.tempBusy ? 'Measuring your Temp folder…' : 'Not measured yet.')); return; }
  if (t.ok === false) { out.replaceChildren(h('span', { class: 'sub' }, 'Could not measure the Temp folder: ' + t.error)); return; }
  out.replaceChildren(
    h('span', { class: 'val' }, t.bytes ? human(t.bytes) : 'Empty'),
    h('span', { class: 'sub' }, plural(t.files || 0, 'file') + ' in your Temp folder'));
}

async function tempCleanFlow() {
  const t = S.temp;
  if (!t || !t.bytes || S.cleaning) return;
  const size = human(t.bytes);
  const ok = await confirmSheet({
    title: 'Delete up to ' + size + ' of temporary files?',
    body: [
      h('p', { class: 'warn' }, 'This can’t be undone.'),
      h('p', null, 'There ' + (t.files === 1 ? 'is ' : 'are ') + plural(t.files || 0, 'file') + ' (' + size + ') in your Temp folder. Ellis deletes those that are at least a day old and not in use. Documents, pictures and other personal files stay for 30 days, and nothing outside %TEMP% is touched.'),
      h('p', { class: 'mut' }, 'Finish any installer that is still running first.'),
    ],
    ok: 'Delete up to ' + size,
    danger: true,
    focusCancel: true,
  });
  if (!ok) return;
  S.cleaning = true;
  renderTemp();
  const r = await call('temp_clean');
  S.cleaning = false;
  if (isOk(r)) {
    const sk = Array.isArray(r.skipped) ? r.skipped.length : (+r.skipped || 0);
    notice('low', 'Freed ' + human(+r.freed || 0) + '.' + (sk ? ' ' + plural(sk, 'item') + (sk === 1 ? ' was' : ' were') + ' left: recent, personal or in use.' : ''));
  } else {
    notice('high', 'Could not clean temporary files: ' + errText(r));
  }
  loadTemp();
}

/* ---------------------------------------------------- restore point */

async function restorePointFlow() {
  if (S.rpBusy) return;
  const ok = await confirmSheet({
    title: 'Create a restore point?',
    body: [
      h('p', null, 'Windows asks for administrator permission, then saves a restore point called “Ellis restore point”. This can take a minute or two.'),
      h('p', null, 'Windows makes at most one restore point every 24 hours. If one was made recently, Windows may skip this one.'),
      h('p', { class: 'mut' }, 'If System Protection is off for drive C:, Windows cannot make restore points. Turn it on under System Properties > System Protection.'),
    ],
    ok: 'Continue',
  });
  if (!ok) return;
  S.rpBusy = true;
  renderRp();
  const r = await call('restore_point');
  if (isOk(r) && !S.demo) { S.rpNote = r.note || ''; return; }    // the real result arrives as the restore_point event
  onRestorePoint(isOk(r) ? { ok: true, state: 'created', message: r.message || r.note || '' } : { ok: false, state: r && r.error === 'cancelled' ? 'cancelled' : 'failed', message: errText(r) });
}

function onRestorePoint(ev) {
  S.rpBusy = false;
  const st = ev.state || (ev.ok ? 'created' : 'failed');
  if (st === 'created' || st === 'limited') S.rp = { ok: true, limited: st === 'limited', when: Date.now(), text: ev.message || '' };
  else S.rp = { ok: false, error: st === 'cancelled' ? 'Cancelled at the Windows prompt.' : (ev.message || 'Windows did not make one.') };
  renderRp();
  if (st === 'failed') notice('high', 'Could not create a restore point: ' + (ev.message || 'unknown error'));
}

function renderRp() {
  const out = $('rp-out');
  const b = $('rp-make');
  b.disabled = S.rpBusy;
  b.textContent = S.rpBusy ? 'Waiting for Windows…' : 'Create restore point';
  const p = S.rp;
  if (S.rpBusy) out.replaceChildren(h('span', { class: 'sub' }, 'Approve the Windows prompt to continue.'));
  else if (!p) out.replaceChildren(h('span', { class: 'sub' }, 'Worth doing before new drivers or a big update.'));
  else if (p.ok) out.replaceChildren(chipEl('ok', p.limited ? 'Recent one kept' : 'Created'), h('span', { class: 'sub' }, p.text ? String(p.text) : 'Asked Windows ' + fmtWhen(p.when) + ' to save “Ellis restore point”.'));
  else out.replaceChildren(chipEl('bad', 'Not made'), h('span', { class: 'sub' }, p.error));
}

async function offlineScanFlow() {
  const ok = await confirmSheet({
    title: 'Restart into the Defender Offline scan?',
    body: [
      h('p', null, 'Windows asks for administrator permission, then restarts this PC within about a minute. Save your work and close your apps first.'),
      h('p', null, 'The scan runs before Windows starts and takes about 15 minutes. Afterwards, results are in Windows Security > Virus & threat protection > Protection history.'),
      h('p', { class: 'mut' }, 'Needs Microsoft Defender. If another antivirus is your main one, Windows may refuse.'),
    ],
    ok: 'Restart and scan',
    danger: true,
    focusCancel: true,
  });
  if (!ok) return;
  S.wdoBusy = true;
  renderWdo();
  const r = await call('offline_scan');
  if (isOk(r) && !S.demo) return;                    // the real result arrives as the offline_scan event
  onOfflineScan(isOk(r) ? { ok: true, state: 'started', message: r.message || '' } : { ok: false, state: 'failed', message: errText(r) });
}

function onOfflineScan(ev) {
  S.wdoBusy = false;
  S.wdo = ev;
  renderWdo();
  if (ev.state === 'failed') notice('high', 'Could not start the offline scan: ' + (ev.message || 'unknown error'));
}

function renderWdo() {
  const out = $('wdo-out');
  const b = $('wdo-start');
  if (!out || !b) return;
  b.disabled = !!S.wdoBusy;
  b.textContent = S.wdoBusy ? 'Waiting for Windows…' : 'Restart and scan…';
  const w = S.wdo;
  if (S.wdoBusy) out.replaceChildren(h('span', { class: 'sub' }, 'Approve the Windows prompt to continue.'));
  else if (!w) out.replaceChildren(h('span', { class: 'sub' }, 'Use it if something keeps coming back, or a scan found malware that could not be removed.'));
  else if (w.state === 'started') out.replaceChildren(chipEl('ok', 'Starting'), h('span', { class: 'sub' }, w.message || 'Windows will restart shortly.'));
  else out.replaceChildren(chipEl('bad', 'Not started'), h('span', { class: 'sub' }, w.state === 'cancelled' ? 'Cancelled at the Windows prompt.' : (w.message || '')));
}

/* ======================================================================= events from the backend */

/* ======================================================================= threat scan screen (scanview.js) */
const SV = { on: false, mounted: false };
function svMount() {
  if (!window.ScanView || SV.mounted) return;
  ScanView.mount($('scan-sv'), {
    api: { pause_scan: () => call('pause_scan'), resume_scan: () => call('resume_scan'), stop_scan: () => call('stop_scan') },
    onViewResults: () => svShow(false),
    onClose: () => svShow(false),
  });
  ScanView.setTheme(S.theme);
  ScanView.hide();
  SV.mounted = true;
}
function svShow(on) {
  if (!SV.mounted) return;
  SV.on = on;
  $('scan-sv').hidden = !on;
  $('scan-stop').hidden = on || !S.scanning;
  $('scan-prog').hidden = on;
  document.querySelector('#view-scan .split').hidden = on;
  if (on) ScanView.show(); else ScanView.hide();
}
function svRoute(ev) {
  if (!SV.mounted || !/^scan_(start|stage|progress|paused|done)$/.test(ev.type)) return;
  if (ev.type === 'scan_start') svShow(ev.kind === 'threat');
  else if (ev.type === 'scan_stage' && !SV.on) svShow(true);
  if (SV.on) ScanView.onEvent(ev);
}

function handleEvent(ev) {
  if (!ev || typeof ev !== 'object') return;
  svRoute(ev);
  switch (ev.type) {
    case 'scan_start':
      S.scanning = true;
      S.scanLabel = ev.label || 'Scan';
      S.scanProg = { done: 0, total: ev.total || 0, path: '' };
      S.scanDone = null;
      S.results.clear();
      S.reportCache.clear();
      if (G.scan) G.scan.clear();
      scanDetail([], null);
      setScanStatus(S.scanLabel + ' started' + (ev.total ? ': ' + plural(ev.total, 'file') + ' to check.' : '.'));
      buddySay('scanstart', S.scanLabel + ' started');
      buddyTick();
      mark('scan', 'scanprog', 'overview');
      break;
    case 'scan_progress':
      if (!S.scanning) { S.scanning = true; mark('overview'); buddyTick(); }
      S.scanProg = { done: ev.done || 0, total: ev.total || 0, path: ev.path || '' };
      if (ev.total) buddySay('scan', 'Scanning ' + num(ev.done || 0) + ' of ' + num(ev.total));
      else buddySay('listing', 'Listing files');
      mark('scanprog');
      break;
    case 'scan_result': {
      const r = ev.item;
      if (r && r.id != null) {
        if (!r.name) r.name = baseOf(r.path);
        if (r.folder == null) r.folder = parentOf(r.path);
        r.level = String(r.level || 'low').toLowerCase();
        const fresh = !S.results.has(r.id);
        S.results.set(r.id, r);
        if (fresh && rank(r.level) >= 4 && !r.quarantined) buddyAlarm();
        if (r.quarantined) quarantineMoved();
        mark('scan');
      }
      break;
    }
    case 'scan_done': {
      S.scanning = false;
      S.scanDone = ev;
      S.scanLabel = ev.label || S.scanLabel;     // more items from File Explorer may have joined it
      const unread = ev.errors || 0, closed = ev.folders_unread || 0;
      setScanStatus(scanDoneText(S.scanLabel, ev));
      mark('scan', 'scanprog', 'overview');
      const risky = (ev.counts && ((ev.counts.critical || 0) + (ev.counts.high || 0) + (ev.counts.medium || 0))) || 0;
      if (ev.stopped) buddySay('result', 'Scan stopped');
      else if (ev.failed) buddySay('result', 'Scan did not finish');
      else if (risky) { buddySay('result', 'Found ' + plural(risky, 'risky file')); buddyReview(2 * AKARI.review); }
      else if (unread) { buddySay('result', plural(unread, 'file') + ' not scanned'); buddyReview(AKARI.review); }
      else if (closed) { buddySay('result', plural(closed, 'folder') + ' not opened'); buddyReview(AKARI.review); }
      else { buddySay('result', 'No problems found'); buddyHop(); }
      buddyTick();
      refreshState();
      break;
    }
    case 'check_progress':
      if (!S.checking) beginCheck(false);
      S.checkProg = { step: ev.step || 0, steps: ev.steps || 0, name: ev.name || '' };
      buddySay('check:' + (ev.name || ''), 'Checking ' + (ev.name || 'this PC').toLowerCase());
      $('check-status').textContent = (ev.steps > 1 ? 'Step ' + num(ev.step || 0) + ' of ' + num(ev.steps || 0) + ': ' : 'Checking ') + (ev.name || '') + '…';
      mark('checkprog');
      break;
    case 'score':
      if (S.state) {
        S.state.score = ev.score;
        S.state.last_check = { when: new Date().toISOString(), score: ev.score };
      }
      mark('overview');
      break;
    case 'findings':
      if (!S.checking) beginCheck(false);
      S.findings.clear();
      for (const f of ev.items || []) {
        if (!f || f.id == null) continue;
        f.level = String(f.level || 'info').toLowerCase();
        f.kindOf = 'finding';
        f._seq = ++S.seq;
        if (!f.area) f.area = ev.label || '';
        f.name = f.path ? baseOf(f.path) : f.title;
        S.findings.set(f.id, f);
      }
      endCheck();
      {
        const serious = [...S.findings.values()].filter((f) => rank(f.level) >= 3).length;
        if ([...S.findings.values()].some((f) => rank(f.level) >= 4)) buddyAlarm();
        buddySay('result', serious ? plural(serious, 'thing') + ' to look at' : 'No problems found');
        if (serious) buddyReview(2 * AKARI.review);
        buddyTick();
      }
      break;
    case 'rt_event': {
      const e = ev.item;
      if (!e) break;
      e.level = String(e.level || 'info').toLowerCase();
      e._seq = ++S.seq;
      S.events.push(e);
      if (S.events.length > 20500) thinEvents(20000);
      if (S.view !== 'realtime' && rank(e.level) >= 4) S.unseenAlerts++;
      if (rank(e.level) >= 4) { buddyAlarm(); buddyReview(AKARI.burst + AKARI.review); buddySay('rt:' + e._seq, e.quarantined ? 'Quarantined something' : 'Spotted something'); }
      if (e.quarantined) quarantineMoved();
      mark('rtlog', 'overview', 'navn');
      break;
    }
    case 'protection':
      if (S.state && ev.protection) {
        S.state.protection = ev.protection;
        if (typeof ev.realtime_on === 'boolean') S.state.realtime_on = ev.realtime_on;
        if (ev.defender_mode) { S.state.defender_mode = ev.defender_mode; S.state.av_name = ev.av_name || ''; }
        mark('realtime', 'side', 'overview');
      }
      break;
    case 'rt_state':
      if (S.state) S.state.realtime_on = !!ev.on;
      B.sayKey = '';
      mark('realtime', 'side', 'overview');
      break;
    case 'notice':
      notice(ev.level, ev.text);
      break;
    case 'checked':                       // what protection looked at: only the window of the app shows it
      break;
    case 'updates':
      onUpdates(ev);
      break;
    case 'update_progress':
      onUpdateProgress(ev);
      break;
    case 'updates_done':
      onUpdatesDone(ev);
      break;
    case 'restore_point':
      onRestorePoint(ev);
      break;
    case 'offline_scan':
      onOfflineScan(ev);
      break;
    case 'update_state':
      if (S.state && ev.update) { S.state.update = ev.update; renderUpdate(); }
      break;
    case 'ellis_update_progress':
      S.updatePct = ev.total ? Math.floor(100 * ev.done / ev.total) : null;
      renderUpdate();
      break;
    case 'intel_state':
      if (S.state && ev.intel) { S.state.intel = ev.intel; renderIntel(); }
      break;
    case 'daily':
      onDaily(ev);
      break;
    case 'weekly':
      onWeekly(ev);
      break;
    case 'goto':
      if (VIEWS.includes(ev.view)) go(ev.view);
      break;
    default:
      break;
  }
}

let polling = false;
async function pollLoop() {
  if (polling) return;
  polling = true;
  try {
    while (document.visibilityState === 'visible' && S.api) {
      const evs = await call('poll');
      if (Array.isArray(evs)) heard();
      if (Array.isArray(evs)) for (const e of evs) { try { handleEvent(e); } catch (err) { console.error(err); } }
      // the findings event ends a check; this is only a safety net if it never arrives.
      // Also refresh state now and then: antivirus facts arrive in the background.
      if (Date.now() - S.lastStateAt > (S.checking ? 20000 : 30000)) {
        const st = await refreshState();
        if (st && st.checking === false && S.checking) endCheck();
      }
      // quick while a scan or check is running, gentler when nothing is happening
      await new Promise((r) => setTimeout(r, (S.scanning || S.checking) ? 300 : 1000));
    }
  } finally {
    polling = false;
  }
}


/* ======================================================================= logo + buddy */
/* The logo is a white tick on a rounded-square tile (logo.py has the same shapes for the icons).
   The sidebar companion is Akari (see buddyTick below). */

const SVGNS = 'http://www.w3.org/2000/svg';
const MARK_TILE = 'M12 0.96C22.49 0.96 23.04 1.51 23.04 12C23.04 22.49 22.49 23.04 12 23.04C1.51 23.04 0.96 22.49 0.96 12C0.96 1.51 1.51 0.96 12 0.96Z';
const MARK_TICK = 'M8.1 12.1 10.85 14.85 15.9 9.15';

function makeSprite(host, scale) {
  const svg = document.createElementNS(SVGNS, 'svg');
  svg.setAttribute('class', 'mark');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', 13 * scale);
  svg.setAttribute('height', 13 * scale);
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const body = document.createElementNS(SVGNS, 'path');
  body.setAttribute('class', 'mk-body');
  body.setAttribute('d', MARK_TILE);
  const tick = document.createElementNS(SVGNS, 'path');
  tick.setAttribute('class', 'mk-tick');
  tick.setAttribute('d', MARK_TICK);
  svg.append(body, tick);
  host.replaceChildren(svg);
  return svg;
}

const reducedMotion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };

/* Akari, the sidebar buddy: one <img> pointed at the animation for what Ellis is doing.
   ui/akari/<name>.webp are looping animations (240x240, 20 frames a second):
     focus   calm typing                       the resting state
     scan    the laptop lights up              a scan or system check is running
     burst   fast typing, the shield flares    something risky was just found (one 3.2 s loop)
     review  thinking "..."                    a finished job left something to look at, or she was clicked
   still.png is the first frame of focus and is all she shows with reduced motion.
   Setting a new src starts that animation from its first frame. */
const AKARI = { still: 'akari/still.png', burst: 3200, review: 4800 };
const akariSrc = (name) => (name === 'still' ? AKARI.still : 'akari/' + name + '.webp');

const B = {
  img: null, clip: '', timer: 0, hop: false,
  alarmUntil: 0, reviewUntil: 0, hopUntil: 0,
  say: '', sayKey: '', lastProgSay: 0,
};

function buddyInit() {
  makeSprite($('brand-buddy'), 3);
  makeSprite($('w-buddy'), 4);
  makeSprite($('agree-buddy'), 4);
  B.img = $('buddy');
  if (!B.img) return;
  for (const n of ['focus', 'scan', 'burst', 'review']) { const pre = new Image(); pre.src = akariSrc(n); }   // cached, so a swap never flashes empty
  B.img.addEventListener('click', () => buddyReview(AKARI.review));            // click Akari: she has a think
  if (reducedMotion.addEventListener) reducedMotion.addEventListener('change', buddyTick);
  buddyTick();
}

function buddyShow(name) {
  if (name === B.clip) return;
  B.clip = name;
  B.img.src = akariSrc(name);
}

/* events call these */
function buddyAlarm() { B.alarmUntil = Date.now() + AKARI.burst; buddyTick(); }
function buddyReview(ms) { B.reviewUntil = Math.max(B.reviewUntil, Date.now() + ms); buddyTick(); }
function buddyHop() { if (!reducedMotion.matches) B.hopUntil = Date.now() + 160; buddyTick(); }

/* the single timer: pick the animation for "now", swap it if it changed, wake up when it should change again.
   Order: an alarm beats a running job, a running job beats "something to look at", and that beats resting. */
function buddyTick() {
  clearTimeout(B.timer);
  B.timer = 0;
  if (!B.img) return;
  const now = Date.now();
  let clip = 'focus', next = null;
  if (reducedMotion.matches) clip = 'still';
  else if (now < B.alarmUntil) { clip = 'burst'; next = B.alarmUntil - now; }
  else if (S.scanning || S.checking) clip = 'scan';
  else if (now < B.reviewUntil) { clip = 'review'; next = B.reviewUntil - now; }
  buddyShow(clip);
  const hop = now < B.hopUntil;
  if (hop) next = next == null ? B.hopUntil - now : Math.min(next, B.hopUntil - now);
  if (hop !== B.hop) { B.img.classList.toggle('hop', hop); B.hop = hop; }
  if (next != null) B.timer = setTimeout(buddyTick, Math.max(16, next));
}

/* one-line label. key = the state; the text only changes when the key does
   (scan progress is the exception: its count refreshes at most every 2 s) */
function buddySay(key, text) {
  if (key === B.sayKey && !(key === 'scan' && Date.now() - B.lastProgSay > 2000)) return;
  if (key === 'scan') B.lastProgSay = Date.now();
  B.sayKey = key;
  if (text !== B.say) { B.say = text; $('buddy-say').textContent = text; }
}

function buddyIdleSay() {
  const st = S.state;
  if (!st) return;
  if (S.scanning || S.checking) return;
  if (B.sayKey === 'result') return;              // keep "No problems found" / "Found ..." until something else happens
  if (S.lost) buddySay('lost', 'Ellis is not answering');
  else if (st.realtime_on) buddySay('watch', 'Watching your downloads');
  else buddySay('off', 'Real-time protection is off');
}

/* ======================================================================= first run: setup guide */

const W = { step: 1, n: 8, hdLoaded: false, skipAt: 0, skipTimer: 0, busy: false };
const FOLDER_NAMES = { downloads: 'Downloads', desktop: 'Desktop', documents: 'Documents', onedrive: 'OneDrive' };

// "Read this before you use Ellis": shown before anything else until this terms version is confirmed on this PC.
function agreeSay(text) {
  const p = $('agree-err');
  p.textContent = text;
  p.hidden = !text;
}

function showAgree(then) {
  $('agree').hidden = false;
  $('app').inert = true;
  document.body.classList.remove('booting');
  const tick = $('agreeTick'), yes = $('agree-yes');
  tick.checked = false;
  yes.disabled = true;
  tick.onchange = () => { yes.disabled = !tick.checked; };
  yes.onclick = async () => {
    if (!tick.checked) return;
    yes.disabled = true;
    const r = await call('agree_rules');
    if (!isOk(r)) {
      agreeSay('Could not save your answer: ' + errText(r) + '. Please try again.');
      yes.disabled = false;
      return;
    }
    if (S.state) S.state.rules_agreed = true;
    $('agree').hidden = true;
    if (then) then();
    else {
      $('app').inert = false;
      $('main').focus();
    }
  };
  $('agree-no').onclick = async () => {
    await call('decline_rules');
    if (S.demo) agreeSay('Preview: Ellis would close now, without changing anything.');
  };
  setTimeout(() => $('agree-h').focus(), 0);
}

function showWelcome() {
  $('welcome').hidden = false;
  $('app').inert = true;
  document.body.classList.remove('booting');
  const st = S.state || {};
  const s = st.settings || {};
  if (!st.has_onedrive) {
    const inp = document.querySelector('input[name="w-folder"][value="onedrive"]');
    inp.checked = false;
    inp.disabled = true;
    $('w-od-sub').textContent = 'No OneDrive folder was found on this PC, so there is nothing to watch.';
  }
  $('w-mb').value = '';
  $('w-vt').value = '';
  $('w-mb').placeholder = s.has_mb_key ? 'Already added. Type a new key to replace it.' : '';
  $('w-vt').placeholder = s.has_vt_key ? 'Already added. Type a new key to replace it.' : '';
  $('w-online').checked = !!s.online;
  const dots = $('w-dots');
  dots.replaceChildren();
  for (let i = 0; i < W.n; i++) dots.append(h('i'));
  wGo(1);
}

const wPicked = (name) => [...document.querySelectorAll('input[name="' + name + '"]:checked')].map((x) => x.value);

function wGo(n) {
  W.step = n;
  for (const pg of document.querySelectorAll('#welcome .w-page')) pg.hidden = Number(pg.dataset.step) !== n;
  $('w-step').textContent = 'Step ' + n + ' of ' + W.n;
  $('w-back').style.visibility = n === 1 ? 'hidden' : '';
  $('w-next').textContent = n === W.n ? 'Finish setup' : 'Next';
  [...$('w-dots').children].forEach((d, i) => { d.className = i + 1 === n ? 'on' : i + 1 < n ? 'done' : ''; });
  if (n === 4) { wDailyNote(); wTz(); }
  if (n === 5) wLoadHarden();
  if (n === W.n) wSummary();
  $('welcome').scrollTop = 0;
  const hd = document.querySelector('#welcome .w-page[data-step="' + n + '"] h1');
  if (hd) hd.focus();
}

function wDailyNote() {
  const has = $('w-mb').value.trim() || ((S.state || {}).settings || {}).has_mb_key;
  const intel = document.querySelector('input[name="w-daily"][value="intel"]').checked;
  $('w-daily-msg').textContent = intel && !has ? 'You have not added an abuse.ch key, so "Update threat lists" will be skipped until you do.' : '';
}

async function wTz() {
  await loadZones();
  const tz = (S.state && S.state.tz) || {};
  $('w-tz-auto').textContent = 'Use the time zone Windows is set to: ' + (tz.windows_display || 'unknown') + '.';
  const sel = $('w-tz-pick');
  fillZones(sel, '', false);
  if (!sel.dataset.picked) sel.value = tz.windows_key || (S.zones && S.zones[0] && S.zones[0].key) || '';
  sel.disabled = !document.querySelector('input[name="w-tz"][value="pick"]').checked;
}

function wTzValue() {
  const pick = document.querySelector('input[name="w-tz"][value="pick"]').checked;
  return pick && $('w-tz-pick').value ? $('w-tz-pick').value : 'auto';
}

async function wLoadHarden() {
  if (W.hdLoaded) return;
  const items = await call('harden_items');
  const fs = $('w-hd-list');
  if (!Array.isArray(items)) {
    fs.replaceChildren(h('p', { class: 'w-note' }, 'Could not load the list: ' + errText(items) + '. You can harden Windows later from its page.'));
    return;
  }
  W.hdLoaded = true;
  fs.replaceChildren(h('legend', { class: 'sr-only' }, 'Protections to turn on'));
  const add = (x, optional) => {
    const id = 'whd-' + x.key;
    fs.append(h('label', { for: id },
      h('input', { type: 'checkbox', id, 'data-wkey': x.key, 'data-rec': x.default ? '1' : '', checked: !!x.default }),
      h('span', null, x.label),
      optional ? h('span', { class: 'opt' }, 'Optional') : h('span')));
  };
  const rec = items.filter((x) => x.default), opt = items.filter((x) => !x.default);
  if (rec.length) { fs.append(h('div', { class: 'group', 'aria-hidden': 'true' }, 'Recommended')); rec.forEach((x) => add(x, false)); }
  if (opt.length) { fs.append(h('div', { class: 'group', 'aria-hidden': 'true' }, 'Optional, with trade-offs')); opt.forEach((x) => add(x, true)); }
}

function wHardenChoices() {
  if (!$('w-hd-on').checked) return null;
  const c = {};
  let n = 0;
  for (const inp of document.querySelectorAll('#w-hd-list input[data-wkey]')) { c[inp.dataset.wkey] = inp.checked; if (inp.checked) n++; }
  return n ? c : null;
}

function wSummary() {
  const yes = (b) => (b ? 'On' : h('span', { class: 'off' }, 'Off'));
  const folders = wPicked('w-folder');
  const daily = wPicked('w-daily');
  const mb = $('w-mb').value.trim(), vt = $('w-vt').value.trim();
  const ss = (S.state || {}).settings || {};
  const hd = wHardenChoices();
  const nHd = hd ? Object.values(hd).filter(Boolean).length : 0;
  const row = (k, v) => h('li', null, h('span', { class: 'k' }, k), h('span', null, v));
  $('w-summary').replaceChildren(
    row('Real-time protection', yes($('w-rt').checked)),
    row('Start with Windows', yes($('w-sww').checked)),
    row('Ransomware tripwire', yes($('w-trip').checked)),
    row('Watched folders', folders.length ? listWords(folders.map((f) => FOLDER_NAMES[f])) + ', plus start-up folders' : 'Start-up folders only'),
    row('abuse.ch key', mb ? 'Added' : ss.has_mb_key ? 'Already added' : h('span', { class: 'off' }, 'Not added')),
    row('VirusTotal key', vt ? 'Added' : ss.has_vt_key ? 'Already added' : h('span', { class: 'off' }, 'Not added')),
    row('Online look-ups', $('w-online').checked ? 'On: sends fingerprints and your keys, never files' : h('span', { class: 'off' }, 'Off')),
    row('Daily check runs', listWords(daily.map((t) => DAILY_NAMES[t] || t))),
    row('Time zone for the daily check', tzName(wTzValue())),
    row('Harden Windows', hd ? plural(nHd, 'change') + ' now. Windows will ask for administrator permission, and a restart finishes it.' : h('span', { class: 'off' }, 'Not now (you can do it later from its page)')),
  );
}

function wClose() {
  $('welcome').hidden = true;
  $('app').inert = false;
}

async function wFinish(skipped) {
  if (W.busy) return;
  W.busy = true;
  $('w-next').disabled = true;
  $('w-skip').disabled = true;
  const errs = [];
  if (!skipped) {
    const sets = [['watch_folders', wPicked('w-folder').join(',')], ['daily_tasks', wPicked('w-daily').join(',')], ['online', $('w-online').checked]];
    const mb = $('w-mb').value.trim(), vt = $('w-vt').value.trim();
    if (mb) sets.push(['mb_key', mb]);
    if (vt) sets.push(['vt_key', vt]);
    for (const [k, v] of sets) {
      const r = await call('set_setting', k, v);
      if (!isOk(r)) errs.push(k + ': ' + errText(r));
    }
  }
  const r = await call('finish_onboarding', { realtime: $('w-rt').checked, start_with_windows: $('w-sww').checked, tripwire: $('w-trip').checked,
    time_zone: skipped ? 'auto' : wTzValue() });
  const saved = isOk(r);
  if (!saved) errs.push(errText(r));
  else if (r.warning) notice('high', r.warning);
  const hd = skipped ? null : wHardenChoices();
  W.busy = false;
  $('w-next').disabled = false;
  $('w-skip').disabled = false;
  for (const id of ['w-mb', 'w-vt']) { $(id).value = ''; $(id).type = 'password'; }      // typed keys do not stay in the page
  for (const b of document.querySelectorAll('#welcome [data-wreveal]')) { b.textContent = 'Show'; b.setAttribute('aria-pressed', 'false'); }
  if (errs.length) notice('high', 'Some choices could not be saved: ' + errs.join('; ') + '. You can set them in Settings.');
  wClose();
  await refreshState();
  if (typeof renderSettings === 'function') renderSettings();
  const hs = hd ? await call('harden_status') : null;
  if (hd && hs && hs.managed) {
    notice('high', 'This PC is managed by an organisation, so Windows hardening was not started. Ask its IT staff first; you can apply it later from Harden Windows.');
    go('harden');
  } else if (hd) {
    notice('info', 'Approve the Windows prompt to harden Windows.');
    const hr = await call('harden_apply', hd);
    if (isOk(hr)) notice('info', 'Hardening is running in the PowerShell window. Restart the PC when it says Done.');
    else if (hr && hr.cancelled) notice('info', errText(hr) + ' You can try again from Harden Windows.');
    else notice('high', 'Could not start hardening: ' + errText(hr) + '. You can try again from Harden Windows.');
    go('harden');
  } else {
    go('overview');
  }
  if (skipped) notice('info', wSkippedText($('w-rt').checked, $('w-sww').checked && !r.warning, $('w-trip').checked, saved));
}

/* What Skip setup did. The basics of step 1 are saved with it, and two of them start ticked. The tripwire is part
   of real-time protection: without that it is only saved, not running. */
function wSkippedText(rt, sww, trip, saved) {
  const on = [rt && 'real-time protection', sww && 'start with Windows', trip && rt && 'the ransomware tripwire'].filter(Boolean);
  return 'Setup skipped. '
    + (!saved ? '' : (on.length ? 'Switched on: ' + listWords(on) + '. ' : '') + (rt ? '' : 'Real-time protection is off' + (trip ? ', so the ransomware tripwire is not running either' : '') + '. '))
    + 'The recommended folders, keys and daily check can be set any time in Settings.';
}

function setupWelcome() {
  for (const r of document.querySelectorAll('input[name="w-tz"]')) r.addEventListener('change', wTz);
  $('w-tz-pick').addEventListener('change', () => { $('w-tz-pick').dataset.picked = '1'; });
  $('w-next').addEventListener('click', () => {
    if (W.step === 4 && !wPicked('w-daily').length) { notice('medium', 'The daily check needs at least one thing to do.'); return; }
    if (W.step < W.n) wGo(W.step + 1);
    else wFinish(false);
  });
  $('w-back').addEventListener('click', () => { if (W.step > 1) wGo(W.step - 1); });
  // skip needs a double-click (or two presses close together), so one stray click can't throw the setup away
  const skip = $('w-skip');
  skip.addEventListener('click', () => {
    const now = Date.now();
    const box = skip.parentElement;
    if (now - W.skipAt < 600) {
      W.skipAt = 0;
      box.classList.remove('armed');
      wFinish(true);
      return;
    }
    W.skipAt = now;
    box.classList.add('armed');
    clearTimeout(W.skipTimer);
    W.skipTimer = setTimeout(() => box.classList.remove('armed'), 2500);
  });
  for (const b of document.querySelectorAll('#welcome [data-wreveal]')) {
    b.addEventListener('click', () => {
      const inp = $(b.dataset.wreveal);
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      b.textContent = show ? 'Hide' : 'Show';
      b.setAttribute('aria-pressed', String(show));
    });
  }
  for (const b of document.querySelectorAll('#welcome [data-keylink]')) {
    b.addEventListener('click', async () => {
      const r = await call('open_pick', b.dataset.keylink);
      if (!isOk(r)) notice('medium', 'Could not open the page: ' + errText(r));
    });
  }
  for (const inp of document.querySelectorAll('input[name="w-daily"]')) inp.addEventListener('change', wDailyNote);
  $('w-mb').addEventListener('input', wDailyNote);
  const on = $('w-hd-on');
  on.addEventListener('change', () => {
    $('w-hd-list').disabled = !on.checked;
    $('w-hd-all').disabled = !on.checked;
    $('w-hd-rec').disabled = !on.checked;
  });
  $('w-hd-all').addEventListener('click', () => { for (const i of document.querySelectorAll('#w-hd-list input[data-wkey]')) i.checked = true; });
  $('w-hd-rec').addEventListener('click', () => { for (const i of document.querySelectorAll('#w-hd-list input[data-wkey]')) i.checked = !!i.dataset.rec; });
}

/* ======================================================================= boot */

async function start(api, demo) {
  if (S.api) return;
  S.api = api;
  S.demo = !!demo;
  const st = await refreshState();
  if (!st) {
    notice('critical', 'Could not talk to the Ellis engine. Try closing and reopening the app.', true);
    S.state = { version: '5.0.0', settings: {}, realtime_on: false, quarantine_count: 0 };
  }
  S.scanning = !!(S.state && S.state.scanning);
  if (S.state && S.state.checking) beginCheck(false);
  playIntro(!!(S.state && S.state.started_hidden));
  document.body.classList.remove('booting');
  const hv = location.hash.slice(1);
  go(VIEWS.includes(hv) ? hv : 'overview', { focus: false });
  const needWelcome = !!(S.state && S.state.first_run);
  if (S.state && S.state.rules_agreed === false) showAgree(needWelcome ? showWelcome : null);
  else if (needWelcome) showWelcome();
  refreshQuarantine();
  mark('side', 'navn', 'overview', 'realtime', 'settings', 'scanprog', 'scan', 'check', 'other');
  pollLoop();
  loadHistory();
  setTimeout(refreshState, 5000);
  buddyIdleSay();
  buddyTick();
}

function init() {
  buddyInit();
  setupScan();
  setupCheck();
  setupRealtime();
  setupQuarantine();
  setupHarden();
  setupSettings();
  setupAppearance();
  setupOther();
  setupDaily();
  setupExtras();
  svMount();
  setupWelcome();

  for (const b of document.querySelectorAll('#nav button')) b.addEventListener('click', () => go(b.dataset.view));
  $('ov-act-scan').addEventListener('click', () => askScan('threat'));
  $('ov-act-check').addEventListener('click', () => { go('check'); runCheck('all'); });
  $('ov-act-rt').addEventListener('click', () => (S.state && S.state.realtime_on ? go('realtime') : setRealtime(true)));
  window.addEventListener('hashchange', () => { const v = location.hash.slice(1); if (VIEWS.includes(v) && v !== S.view) go(v); });
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && S.api) { S.lastOkAt = Date.now(); pollLoop(); } });
  // If Ellis stops answering, stop showing the last status as if it were current.
  let lostTick = Date.now();
  setInterval(() => {
    const gap = Date.now() - lostTick;
    lostTick = Date.now();
    if (gap > 15000) S.lastOkAt = Date.now();          // timers were paused (sleep, hidden window): start counting again
    if (!S.api || S.demo || document.visibilityState !== 'visible' || !S.lastOkAt || S.lost) return;
    if (Date.now() - S.lastOkAt > LOST_AFTER) { S.lost = true; mark('side', 'overview'); }
  }, 5000);
  // A file dropped on the window would otherwise be opened in it. Nothing in Ellis takes drops.
  for (const ev of ['dragenter', 'dragover', 'drop']) {
    document.addEventListener(ev, (e) => { e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = 'none'; }, true);
  }

  const params = new URLSearchParams(location.search);
  // The demo (made-up data, for previewing the page in a browser) never starts inside the real Ellis window, where
  // window.chrome.webview exists: an address ending in ?demo must not be able to show invented results as real.
  if (params.has('demo') && !(window.chrome && window.chrome.webview)) { start(makeDemoApi(params.get('demo')), true); return; }
  // Only the real engine from here on: never fall back to the demo, which would show made-up results as if real.
  const real = () => window.pywebview && window.pywebview.api && typeof window.pywebview.api.get_state === 'function';
  window.addEventListener('pywebviewready', () => start(window.pywebview.api, false));
  if (real()) { start(window.pywebview.api, false); return; }
  setTimeout(() => { if (!S.api) $('boot-msg').hidden = false; }, 800);
  const wait = setInterval(() => {
    if (S.api) clearInterval(wait);
    else if (real()) { clearInterval(wait); start(window.pywebview.api, false); }
  }, 500);
}

/* ======================================================================= demo API (preview in a plain browser) */

function makeDemoApi(mode) {
  const U = 'C:\\Users\\Rowan';
  const DL = U + '\\Downloads';
  const now = Date.now();
  const iso = (t) => { const d = new Date(t); return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };
  const sha = (s) => { let x = 0x811c9dc5, out = ''; for (let k = 0; k < 8; k++) { for (const c of s + '#' + k) { x ^= c.charCodeAt(0); x = Math.imul(x, 16777619) >>> 0; } out += x.toString(16).padStart(8, '0'); } return out; };
  const first = mode === 'firstrun';
  // preview: ?demo=1&theme=legacy picks the theme; otherwise the last one used in this browser
  let theme0 = new URLSearchParams(location.search).get('theme');
  if (!THEMES.includes(theme0)) { try { theme0 = localStorage.getItem('ellis.theme'); } catch (e) { theme0 = null; } }
  const settings = { defender: true, online: false, aegis: true, prevalence: true, rewind: false, rewind_raw: false, rewind_cap: '2', gatekeeper: 'watch', update_check: 'off', vt_key: '', mb_key: '', auto_quarantine: true, rt_files: true, rt_processes: true, rt_network: true, rt_persistence: true, rt_clickfix: true, rt_defender: true, rt_ransom: true, tripwire: false, notify: true, start_with_windows: !first, show_clean: false, realtime: !first, ui_theme: THEMES.includes(theme0) ? theme0 : 'modern', daily_tasks: 'threat,check', rt_usb: true, explorer_menu: true, watch_folders: 'downloads,desktop', auto_intel: true, quiet_mode: true, check_reminders: true, time_zone: first ? '' : 'auto', trusted_launchers: '' };
  const ZONES = [['Dateline Standard Time', '(UTC-12:00) International Date Line West'], ['Hawaiian Standard Time', '(UTC-10:00) Hawaii'],
    ['Pacific Standard Time', '(UTC-08:00) Pacific Time (US & Canada)'], ['Eastern Standard Time', '(UTC-05:00) Eastern Time (US & Canada)'],
    ['GMT Standard Time', '(UTC+00:00) Dublin, Edinburgh, Lisbon, London'], ['W. Europe Standard Time', '(UTC+01:00) Amsterdam, Berlin, Bern, Rome, Stockholm, Vienna'],
    ['India Standard Time', '(UTC+05:30) Chennai, Kolkata, Mumbai, New Delhi'], ['Singapore Standard Time', '(UTC+08:00) Kuala Lumpur, Singapore'],
    ['Tokyo Standard Time', '(UTC+09:00) Osaka, Sapporo, Tokyo'], ['AUS Central Standard Time', '(UTC+09:30) Darwin'],
    ['AUS Eastern Standard Time', '(UTC+10:00) Canberra, Melbourne, Sydney'], ['New Zealand Standard Time', '(UTC+12:00) Auckland, Wellington'],
    ['Line Islands Standard Time', '(UTC+14:00) Kiritimati Island']].map(([key, display]) => ({ key, display }));
  const WIN_TZ = 'AUS Eastern Standard Time';
  const zoneName = (k) => (ZONES.find((z) => z.key === k) || ZONES[10]).display;
  const tzState = () => {
    const s = settings.time_zone, key = s && s !== 'auto' ? s : WIN_TZ;
    return { setting: s, chosen: !!s, auto: !s || s === 'auto', key, display: zoneName(key), windows_key: WIN_TZ, windows_display: zoneName(WIN_TZ) };
  };
  const nextMidnight = () => { const t = new Date(); t.setHours(24, 0, 0, 0); return t.toISOString(); };
  const nextMonday = () => { const t = new Date(); t.setHours(0, 0, 0, 0); t.setDate(t.getDate() + ((8 - t.getDay()) % 7 || 7)); return t.toISOString(); };
  const tierOf = (n) => (n >= 365 ? 'ellis' : n >= 90 ? 'purple' : n >= 30 ? 'red' : n >= 10 ? 'orange' : '');
  const nextTier = (n) => [10, 30, 90, 365].find((x) => x > n) || null;
  const dp = new URLSearchParams(location.search);
  const days0 = first ? 0 : Math.max(0, Number(dp.get('streak') || 4) || 0);
  const st = {
    version: '5.0.0', first_run: first, rules_agreed: !first && dp.get('agree') !== '1', settings, realtime_on: !first,
    layers: [
      { name: 'Aegis', role: 'File scanner', can: 'detects', state: 'on', what: 'Scans new files, USB drives and programs you run, with the rules and the learned check.' },
      { name: 'Sentinel', role: 'Behaviour monitoring', can: 'detects', state: 'on', what: 'Watches programs and scripts as they start, the code PowerShell runs, start-up entries, connections and mass file changes. It warns after something has started; it does not stop it.' },
      { name: 'Gatekeeper', role: 'Pauses risky programs (trial)', can: 'pauses', state: 'watching', what: 'Pauses a program that starts from outside Windows and Program Files while it is scanned. One rated High risk stays paused and Ellis asks you, with the reasons: Allow or Block. A blocked program is on the Blocked programs list and can be unblocked there. Watching only until you choose Pause and ask in Settings.' },
      { name: 'Rewind', role: 'Ransomware recovery', can: 'planned', state: 'planned', what: 'Not built into the app yet. Keep backups or OneDrive version history.' },
      { name: 'Spectre', role: 'New and rare software', can: 'planned', state: 'planned', what: 'Not built yet.' },
    ], scanning: false, checking: false,
    score: first ? null : 74, quarantine_count: 0, is_admin: false, defender_mode: 'active', av_name: 'Microsoft Defender Antivirus',
    app_dir: U + '\\AppData\\Local\\Ellis',
    started_hidden: false, has_onedrive: true,
    intel: first ? { hashes: 0, urls: 0, updated: null, checked: null, error: '' }
      : { hashes: 48213, urls: 21877, updated: iso(now - 20 * 3600e3), checked: iso(now - 20 * 3600e3), error: '' },
    allowed: first ? [] : [{ id: 'a1', kind: 'folder', path: U + '\\Documents\\Projects\\tools', sha256: '', added: iso(now - 9 * 86400e3) },
      { id: 'a2', kind: 'file', path: U + '\\Downloads\\CheatEngine75.exe', sha256: 'c1f0' + '9a'.repeat(30), added: iso(now - 3 * 86400e3) }],
    daily: (() => {
      const mk = (daysAgo, hh, mm, lines, problems, secs) => {
        const t = new Date(); t.setDate(t.getDate() - daysAgo); t.setHours(hh, mm, 0, 0);
        return { date: iso(t.getTime()).slice(0, 10), when: iso(t.getTime()), tasks: ['threat', 'check'], lines, problems, updates: 0, seconds: secs };
      };
      const ok2 = ['Threat scan: nothing risky', 'System check: no serious findings, 2 to review'];
      const history = first ? [] : [mk(1, 9, 12, ok2, 0, 214), mk(2, 18, 40, ok2, 0, 198), mk(4, 8, 55, ['Threat scan: 1 risky file', 'System check: no serious findings, 2 to review'], 1, 251),
        mk(5, 12, 3, ok2, 0, 187), mk(6, 21, 17, ok2, 0, 230), mk(8, 10, 31, ok2, 0, 205), mk(9, 13, 2, ok2, 0, 199), mk(12, 9, 45, ok2, 0, 221)];
      return { running: false, tasks: ['threat', 'check'], today: 0, total: history.length, last: history[0] || null, history };
    })(),
    weekly: (() => {
      const t = new Date(); t.setDate(t.getDate() - 9); t.setHours(19, 5, 0, 0);
      const rec = { date: iso(t.getTime()).slice(0, 10), when: iso(t.getTime()), tasks: ['intel', 'restore', 'temp', 'full', 'check', 'updates'], problems: 0, updates: 2, seconds: 3921, complete: true,
        lines: ['Threat list update: already up to date', 'Restore point: made', 'Temporary files clean-up: freed 412.6 MB', 'Full scan: nothing risky', 'System check: no serious findings, 2 to review', 'App update check: 2 updates available'] };
      const history = first ? [] : [rec];
      return { running: false, tasks: rec.tasks, last: history[0] || null, age_days: first ? null : 9, due: true, history, total: history.length };
    })(),
    streak: { days: days0, done_today: false, best: Math.max(days0, first ? 0 : 9), tier: tierOf(days0), next_tier: nextTier(days0), locked: false, next_open: null,
      clock_ok: dp.get('clock') !== 'back', clock_why: dp.get('clock') === 'back' ? 'The PC clock is behind (3 days) a time Ellis has already seen. Daily checks count again once the clock is right.' : '',
      last_why: '', notes: [] },
    tz: null,
    last_scan: first ? null : { when: iso(now - 26 * 3600e3), files: 3412, counts: { critical: 0, high: 1, medium: 2, low: 3409 } },
    last_check: first ? null : { when: iso(now - 3 * 86400e3 - 5 * 3600e3), score: 74 },
  };
  const queue = [];
  const push = (e) => queue.push(e);
  let idn = 0;
  const nid = (p) => p + '-' + (++idn);

  const mk = (path, level, score, verdict, kind, size, reasons, extra) => {
    const i = path.lastIndexOf('\\');
    return Object.assign({ id: nid('r'), path, name: path.slice(i + 1), folder: path.slice(0, i), size, kind, level, score, verdict,
      sha256: sha(path), signer: '', signed_valid: false, downloaded: path.startsWith(DL), known_malware: false, bomb: false, error: '',
      reasons, quarantined: false }, extra || {});
  };
  const THREATS = [
    [0.08, () => mk(DL + '\\IMG_20261129_184512.jpg.scr', 'critical', 96, 'Very high risk', 'pe', 1482752, [
      [45, 'Program disguised as a picture: the name ends in ".jpg" but it is a screen-saver program (.scr)', true],
      [18, 'packed/encrypted with UPX to hide its code', false], [15, 'downloaded from the internet (a chat-app file link)', false],
      [12, 'its code is compressed or encrypted (high entropy in UPX1, .rsrc)', false], [4, 'has no product or company information', false]])],
    [0.21, () => mk(DL + '\\Photo_Editor_Pro_2026_Cracked.zip', 'high', 60, 'Zip bomb - do not extract', 'zip', 4823040, [
      [50, 'Archive is a zip bomb (ratio 1:21,000): 4.6 MB unpacks to 96.4 GB', true],
      [10, 'name suggests cracked software and it came from the internet', false]], { bomb: true })],
    [0.33, () => mk(U + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\' + 'Programs\\Startup\\svchost.exe', 'critical', 88, 'Very high risk', 'pe', 2301952, [
      [45, 'uses the name of a Windows system program (svchost.exe) but lives outside Windows', true],
      [15, 'is in a Startup folder, so it runs every time you sign in', false], [18, 'packed/encrypted with Themida to hide its code', false],
      [4, 'has no product or company information', false], [6, 'build date is in the future (faked or reproducible build)', false]], { downloaded: false })],
    [0.41, () => mk(DL + '\\Delivery_Notice_88120457.pdf.lnk', 'high', 57, 'High risk', 'lnk', 421888, [
      [35, 'shortcut that runs a command line instead of opening a file', true],
      [12, 'unusually large shortcut (412 KB) - may carry a hidden payload', false], [10, 'name pretends to be a PDF document', false]])],
    [0.52, () => mk(U + '\\AppData\\Roaming\\.minecraft\\mods\\FPS_Boost_HD_1.21.4.jar', 'high', 55, 'High risk', 'zip', 7340032, [
      [25, 'Java/Minecraft archive carries a Windows program/script (natives/update.exe)', true],
      [15, 'mod handles your Minecraft session token and sends web requests', false], [15, 'does not match the mod’s official release (different size and fingerprint)', false]], { downloaded: true })],
    [0.6, () => mk(DL + '\\payslip_november.xlsm', 'medium', 43, 'Suspicious', 'zip', 58368, [
      [18, 'Office document with macros', false],
      [25, 'macro runs by itself when opened and can launch programs or download (AutoOpen, Shell, URLDownloadToFile)', false]])],
    [0.68, () => mk(U + '\\Desktop\\Free_Gift_Card_Generator_v3.exe', 'medium', 34, 'Suspicious', 'pe', 9175040, [
      [18, 'packed/encrypted with UPX to hide its code', false], [12, 'its code is compressed or encrypted (high entropy in UPX1)', false],
      [4, 'has no product or company information', false]], { downloaded: true })],
    [0.74, () => mk(DL + '\\invoice_4471.pdf', 'medium', 32, 'Suspicious', 'pdf', 188416, [
      [20, 'PDF runs JavaScript automatically when opened', false], [8, 'PDF contains JavaScript', false], [4, 'PDF opens a web link automatically', false]])],
    [0.81, () => mk(U + '\\AppData\\Local\\Temp\\7zS4A21\\setup.exe', 'medium', 27, 'Suspicious', 'pe', 3407872, [
      [12, 'sits in a randomly named folder ("7zS4A21"), a common malware hiding place', false], [6, 'program in a Temp folder', false],
      [5, 'was renamed (built as "loader.exe")', false], [4, 'has no product or company information', false]], { downloaded: false })],
    [0.86, () => mk(DL + '\\vm-disk-backup.vhdx', 'low', 0, 'Could not fully scan', 'disk', 21474836480, [], { error: 'the file is open in another program (Hyper-V)', downloaded: false })],
    [0.92, () => mk(DL + '\\AnyDesk.exe', 'low', 8, 'Trusted (signed)', 'pe', 5767168, [
      [20, 'remote-access tool: legitimate software, but scammers sometimes ask people to install tools like this', false], [-12, 'signed by a known publisher', true]], { signer: 'AnyDesk Software GmbH', signed_valid: true })],
  ];
  const CLEAN_DIRS = [DL, U + '\\Desktop', U + '\\Documents', U + '\\Documents\\Taxes 2025', DL + '\\Telegram Desktop', U + '\\AppData\\Roaming\\.minecraft\\mods', U + '\\Pictures\\Screenshots', U + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\' + 'Programs\\Startup'];
  const CLEAN = [['VSCodeUserSetup-x64-1.96.2.exe', 'pe', 'Microsoft Corporation'], ['ChromeSetup.exe', 'pe', 'Google LLC'], ['SteamSetup.exe', 'pe', 'Valve Corp.'],
    ['CV_2026.docx', 'zip', ''], ['Tax return 2025-26.pdf', 'pdf', ''], ['holiday-photos.zip', 'zip', ''], ['sodium-fabric-0.6.5.jar', 'zip', ''], ['lithium-fabric-0.14.3.jar', 'zip', ''],
    ['Screenshot 2026-11-30 211407.png', 'other', ''], ['bank-statement-oct.pdf', 'pdf', ''], ['OBS-Studio-31.0-Windows.zip', 'zip', ''], ['python-3.13.1-amd64.exe', 'pe', 'Python Software Foundation'],
    ['notes.txt', 'other', ''], ['rent-agreement-signed.pdf', 'pdf', ''], ['7z2409-x64.exe', 'pe', 'Igor Pavlov'], ['DiscordSetup.exe', 'pe', 'Discord Inc.'], ['budget.xlsx', 'zip', ''], ['wallpaper_4k.jpg', 'other', '']];

  const results = new Map();
  const findings = new Map();
  const events = [];
  let scanTimer = 0, checkTimer = 0;

  const qmeta = (name, orig, level, score, verdict, reasons, ago, zone) => ({ id: iso(now - ago).replace(/[-:]/g, '').replace('T', '-') + '-' + sha(name).slice(0, 6), original_path: orig + '\\' + name, name,
    size: 1048576 + (name.length * 7919) % 900000, sha256: sha(name), quarantined_at: iso(now - ago), level, score, verdict, reasons, zone });
  const quarantine = first ? [] : [
    qmeta('Invoice_Nov_2026.pdf.exe', DL, 'critical', 92, 'Very high risk', ['Program disguised as a document: the name ends in ".pdf" but it is a Windows program (.exe)', 'packed/encrypted with UPX to hide its code', 'downloaded from the internet', 'has no product or company information'], 2 * 86400e3 + 4 * 3600e3, '[ZoneTransfer]\nZoneId=3\nHostUrl=https://files.example.net/q7x2mk.exe\n'),
    qmeta('browser_proxy_update.ps1', U + '\\AppData\\Roaming\\Microsoft\\Crypto', 'high', 61, 'High risk', ['script downloads and runs code from the internet', 'sets a system web proxy', 'hidden in a folder Windows uses for certificates'], 9 * 86400e3, ''),
  ];
  st.quarantine_count = quarantine.length;

  const rtSeed = first ? [] : [
    [6 * 3600e3, 'info', 'Real-time protection started', 'Watching Downloads, Desktop, start-up folders and Minecraft mods.', ''],
    [5 * 3600e3, 'low', 'Checked new download: VSCodeUserSetup-x64-1.96.2.exe', 'Signed by Microsoft Corporation. No threats found.', DL + '\\VSCodeUserSetup-x64-1.96.2.exe'],
    [4.2 * 3600e3, 'medium', 'New start-up entry', 'Run key "Updater" added, pointing to an unsigned program in a randomly named folder.', U + '\\AppData\\Roaming\\qvx3k1\\updater.exe'],
    [3.1 * 3600e3, 'high', 'Unsigned program went online', 'setup.exe from a Temp folder connected to 203.0.113.47:443', U + '\\AppData\\Local\\Temp\\7zS4A21\\setup.exe'],
    [2.4 * 3600e3, 'critical', 'Quarantined new download: Invoice_Nov_2026.pdf.exe', 'Program disguised as a document. Moved to quarantine automatically.', DL + '\\Invoice_Nov_2026.pdf.exe'],
    [0.6 * 3600e3, 'high', 'Command run from the Run box', DEMO_CMD + '  (typical of fake "verify you are human" pages)', ''],
  ];
  for (const [ago, level, title, detail, path] of rtSeed) {
    const item = { id: nid('e'), time: iso(now - ago), level, title, detail, path, result_id: null };
    events.push(item);
    push({ type: 'rt_event', item });
  }

  const FIND = {
    posture: ['Security settings', [
      ['ok', 'Microsoft Defender real-time protection is on', 'Defender is your active antivirus and its definitions are up to date.', '', ''],
      ['ok', 'Firewall is on for all networks', '', '', ''],
      ['medium', 'built-in Administrator account is enabled', 'The hidden Administrator account never shows a UAC prompt, so anything running as it has full control.', 'If you did not turn it on yourself, run "net user Administrator /active:no" in an administrator Command Prompt.', ''],
      ['info', 'you use an administrator account every day', 'Programs you run can ask for full control with one click.', 'Consider a standard account for daily use and keep this one for installs.', ''],
      ['low', '2 folder(s) shared on the network', 'Shared: Users\\Rowan\\Public Projects, D:\\Media', 'Stop sharing anything you no longer need in Advanced sharing settings.', '']]],
    persistence: ['Start-up items', [
      ['high', 'Run key (current user): Updater', 'Starts an unsigned program from a randomly named folder each time you sign in. It was added today.', 'If you do not recognise it, quarantine the file, then remove the entry in Task Manager > Startup apps.', U + '\\AppData\\Roaming\\qvx3k1\\updater.exe'],
      ['medium', 'Task "GoogleUpdateTaskMachineUA" points to a file that no longer exists', 'Usually a leftover from an uninstalled program.', 'Harmless. Delete it in Task Scheduler if you like.', 'C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe'],
      ['info', '146 auto-start entries checked', '', '', '']]],
    processes: ['Programs running', [
      ['info', '231 processes checked, 9 running from user folders', 'Discord, Spotify, Steam and others normally run from your user folder.', '', '']]],
    network: ['Network', [
      ['medium', 'a web proxy is set: 127.0.0.1:8080', 'All web traffic is sent through a program on this PC first. Debugging tools do this; so does some adware.', 'If you did not set this up, remove it in Settings > Network & internet > Proxy.', ''],
      ['info', '38 internet connections open right now', '', '', '']]],
    extensions: ['Browser extensions', [
      ['high', '"PDF Converter Pro" (Chrome) can read and change all websites', 'Installed by a program rather than from the Chrome Web Store, and forced on by a policy so it cannot be removed normally.', 'Remove the policy in Start-up entries, then remove the extension at chrome://extensions.', U + '\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\kpbnombpnpcffllnianjibmpadjolanh']]],
    browsers: ['Browser settings', [
      ['medium', 'Edge settings are locked by a policy (HKCU)', 'search engine: https://search.findquick.example/q?{searchTerms}\nhome page: https://findquick.example/start', 'Adware does this so you cannot change your home page or search engine back. Fine on a work or school PC. Otherwise delete the registry key HKCU\\Software\\Policies\\Microsoft\\Edge and restart Edge.', '']]],
    drivers: ['Drivers', [
      ['medium', 'driver WinRing0x64.sys: vulnerable hardware-access driver', 'Used by fan-control and RGB tools; malware and crypto miners abuse it to get kernel access.', 'Update or uninstall the fan/RGB tool that installed it.', 'C:\\Program Files (x86)\\FanControl\\WinRing0x64.sys'],
      ['low', 'leftover driver entry "cpuz152" (file is gone)', '', 'Harmless leftover.', '']]],
    clickfix: ['ClickFix traces', [
      ['high', 'Run box history contains a hidden PowerShell download command', DEMO_CMD + '\nThis is the ClickFix trick: a fake "verify you are human" page asks you to run it.', 'If you ran this: do a full scan, change important passwords from another device, and check Start-up entries.', '']]],
  };

  const reportFor = (id) => {
    const r = results.get(id);
    if (r) {
      return r.verdict + '  -  risk ' + r.level.toUpperCase() + ' (' + r.score + '/100)\n' + r.path + '\n\n' +
        (r.reasons.length ? 'Reasons\n' + r.reasons.map((x) => '  ' + (x[0] > 0 ? '+' : '') + x[0] + '  ' + x[1] + (x[2] ? '  [firm]' : '')).join('\n') + '\n\n' : '') +
        'Size          ' + human(r.size) + '\nType          ' + kindLabel(r.kind) + '\nSigned        ' + (r.signer ? r.signer + (r.signed_valid ? ' (valid)' : ' (NOT valid)') : 'no') +
        '\nDownloaded    ' + (r.downloaded ? 'yes (Mark of the Web)' : 'no') + '\nSHA-256       ' + r.sha256 + '\n' +
        (r.error ? '\nError         ' + r.error + '\n' : '') + '\nMicrosoft Defender: ' + (r.level === 'critical' ? 'DETECTED Trojan:Win32/Wacatac.B!ml' : 'nothing found') + '\n';
    }
    const f = findings.get(id);
    if (f) return '[' + f.level.toUpperCase() + '] ' + f.area + ': ' + f.title + '\n\n' + (f.detail ? f.detail + '\n\n' : '') + (f.fix ? 'What to do: ' + f.fix + '\n' : '') + (f.path ? '\nPath: ' + f.path + '\n' : '');
    const e = events.find((x) => x.id === id);
    if (e) return e.time.replace('T', ' ') + '  ' + e.level.toUpperCase() + '  ' + e.title + '\n\n' + (e.detail || '') + (e.path ? '\n\nPath: ' + e.path : '') + '\n';
    return null;
  };

  const later = (fn, ms) => new Promise((res) => setTimeout(() => res(fn()), ms || 40));

  // Other tools: what `winget upgrade --include-unknown` might list on a typical gaming/dev PC
  const UPDATES = [
    { name: 'Discord', id: 'Discord.Discord', current: '1.0.9171', available: '1.0.9175', source: 'winget' },
    { name: 'Google Chrome', id: 'Google.Chrome', current: '130.0.6723.117', available: '131.0.6778.86', source: 'winget' },
    { name: 'Steam', id: 'Valve.Steam', current: '2.10.91.91', available: '3.0.0.0', source: 'winget' },
    { name: 'Spotify', id: 'Spotify.Spotify', current: '1.2.48.405', available: '1.2.50.335', source: 'winget' },
    { name: 'OBS Studio', id: 'OBSProject.OBSStudio', current: '30.2.3', available: '31.0.0', source: 'winget' },
    { name: '7-Zip 24.08 (x64)', id: '7zip.7zip', current: '24.08', available: '24.09', source: 'winget' },
    { name: 'Node.js', id: 'OpenJS.NodeJS.LTS', current: '20.17.0', available: '22.12.0', source: 'winget' },
    { name: 'Microsoft Visual C++ 2015-2022 Redistributable (x64)', id: 'Microsoft.VCRedist.2015+.x64', current: '14.38.33135.0', available: '14.42.34433.0', source: 'winget' },
  ];
  const upd = { scanning: false, installing: false, list: [], installed: new Set() };
  const tmp = { bytes: Math.round(1.83 * 1073741824), files: 14212 };

  // one quiet event every 45 s so the log stays alive in the preview
  const DRIP = ['ChromeSetup.exe', 'holiday-photos.zip', 'sodium-fabric-0.6.5.jar', 'bank-statement-oct.pdf', 'OBS-Studio-31.0-Windows.zip'];
  let drip = 0;
  setInterval(() => {
    if (!st.realtime_on || document.visibilityState !== 'visible') return;
    const n = DRIP[drip++ % DRIP.length];
    const item = { id: nid('e'), time: iso(Date.now()), level: 'low', title: 'Checked new download: ' + n, detail: 'No threats found.', path: DL + '\\' + n, result_id: null };
    events.push(item);
    push({ type: 'rt_event', item });
  }, 45000);

  const stopped = new Set();
  return {
    get_state: () => later(() => {
      const out = JSON.parse(JSON.stringify(Object.assign(st, { tz: tzState() })));
      for (const k of ['mb_key', 'vt_key']) { out.settings['has_' + k] = !!out.settings[k]; out.settings[k] = ''; }
      return out;
    }),
    list_time_zones: () => later(() => ({ ok: true, zones: ZONES, windows_key: WIN_TZ })),
    finish_onboarding: (c) => later(() => {
      st.first_run = false; st.realtime_on = !!c.realtime; settings.time_zone = c.time_zone || 'auto'; settings.start_with_windows = !!c.start_with_windows; settings.tripwire = !!c.tripwire;
      if (c.realtime) { const item = { id: nid('e'), time: iso(Date.now()), level: 'info', title: 'Real-time protection started', detail: 'Watching Downloads, Desktop, start-up folders and Minecraft mods.', path: '', result_id: null }; events.push(item); push({ type: 'rt_event', item }); }
      return { ok: true };
    }),
    poll: () => later(() => queue.splice(0, 400), 5),
    start_scan: (kind) => later(() => {
      if (st.scanning) return { ok: false, error: 'a scan is already running' };
      const total = { threat: 3880, quick: 3880, full: 41206, files: 6, folder: 1294 }[kind];
      if (!total) return { ok: false, error: 'unknown scan kind' };
      const label = { threat: 'Threat scan', quick: 'Quick scan', full: 'Full scan', files: 'Scan of 6 files', folder: 'Scan of Downloads' }[kind];
      const STG = [['defs', 'Checking threat list', .03], ['programs', 'Scanning running programs', .25], ['startup', 'Scanning startup items', .4], ['files', 'Scanning file system', 1.01]];
      let stg = -1, det = 0;
      const stagesAt = (i) => STG.map((s, k) => ({ key: s[0], label: s[1], state: k < i ? 'done' : k === i ? 'run' : 'wait' }));
      st.scanning = true;
      results.clear();
      const t0 = Date.now();
      let done = 0, ti = 0, cleanSent = 0, listing = (kind === 'quick' || kind === 'full') ? 10 : 0;
      if (!listing) push({ type: 'scan_start', label, total, kind });
      st.paused = false;
      const threats = kind === 'files' ? THREATS.slice(0, 6) : THREATS;
      const steps = kind === 'full' ? 110 : kind === 'files' ? 6 : 60;
      const cleanCap = Math.min(total - threats.length, 5000);
      const finish = (stopped) => {
        clearInterval(scanTimer); scanTimer = 0; st.scanning = false;
        const counts = { critical: 0, high: 0, medium: 0, low: 0 };
        for (const r of results.values()) if (!(r.level === 'low' && !r.error && r.kind !== 'pe' && r.score === 0)) counts[r.level]++;
        counts.low = Math.max(0, done - counts.critical - counts.high - counts.medium);
        st.last_scan = { when: iso(Date.now()), files: done, counts: { ...counts } };
        if (kind === 'threat') push({ type: 'scan_stage', stage: null, stages: STG.map((s, k) => ({ key: s[0], label: s[1], state: k < stg || (!stopped && k === stg) ? 'done' : 'skip' })) });
        push({ type: 'scan_done', counts, files: done, seconds: (Date.now() - t0) / 1000, stopped, kind, scanned: done });
      };
      scanTimer = setInterval(() => {
        if (st.paused) return;
        if (listing > 0) {
          listing--;
          push({ type: 'scan_progress', done: 0, total: 0, path: 'Listing files: ' + CLEAN_DIRS[listing % CLEAN_DIRS.length] });
          if (!listing) push({ type: 'scan_start', label, total });
          return;
        }
        done = Math.min(total, done + Math.ceil(total / steps));
        const frac = done / total;
        if (kind === 'threat') { let i = 0; while (frac > STG[i][2]) i++; if (i !== stg) { stg = i; push({ type: 'scan_stage', stage: STG[i][0], stages: stagesAt(i) }); } }
        while (ti < threats.length && threats[ti][0] <= frac + (kind === 'files' ? 1 : 0)) {
          const r = threats[ti++][1]();
          results.set(r.id, r);
          if (r.level !== 'low') det++;
          push({ type: 'scan_result', item: r });
          if (kind === 'files') break;
        }
        if (settings.show_clean) {
          const want = Math.floor(cleanCap * frac);
          while (cleanSent < want) {
            const c = CLEAN[cleanSent % CLEAN.length];
            const dir = CLEAN_DIRS[(cleanSent * 7 + 3) % CLEAN_DIRS.length];
            const sub = cleanSent >= CLEAN.length * CLEAN_DIRS.length ? '\\' + ['old', 'backup', '2025', 'archive', 'misc'][cleanSent % 5] + ' ' + Math.floor(cleanSent / 90) : '';
            const r = mk(dir + sub + '\\' + c[0], 'low', 0, c[2] ? 'Trusted (signed)' : 'No threats found', c[1], 20480 + ((cleanSent * 104729) % 90000000), [], { signer: c[2], signed_valid: !!c[2] });
            results.set(r.id, r);
            push({ type: 'scan_result', item: r });
            cleanSent++;
          }
        }
        const cur = ti > 0 && Math.random() < 0.3 ? threats[ti - 1] : null;
        const c = CLEAN[done % CLEAN.length];
        push({ type: 'scan_progress', done, total, scanned: done, detections: det, path: cur ? '' : CLEAN_DIRS[done % CLEAN_DIRS.length] + '\\' + c[0] });
        if (done >= total) finish(false);
      }, 120);
      st._stop = () => finish(true);
      return { ok: true };
    }),
    stop_scan: () => later(() => { if (scanTimer && st._stop) { if (st.paused) { st.paused = false; push({ type: 'scan_paused', paused: false }); } st._stop(); } return { ok: true }; }),
    quarantine_stop: (ids) => {
      for (const id of ids) { const r = results.get(id) || [...findings.values(), ...events].find((x) => x.id === id); if (r) stopped.add(r.path); }
      return S.api.quarantine(ids);
    },
    allow_item: (id) => later(() => {
      const r = results.get(id) || events.find((x) => x.id === id);
      if (!r || !r.path) return { ok: false, error: 'unknown item' };
      st.allowed.push({ id: 'a' + (idn++), kind: 'file', path: r.path, sha256: r.sha256 || '', added: iso(Date.now()) });
      r.allowed = true;
      return { ok: true, allowed: st.allowed };
    }),
    allow_folder: () => later(() => {
      const x = { id: 'a' + (idn++), kind: 'folder', path: U + '\\Downloads\\Trusted tools', sha256: '', added: iso(Date.now()) };
      st.allowed.push(x);
      return { ok: true, entry: x, allowed: st.allowed };
    }),
    allow_remove: (eid) => later(() => {
      const i = st.allowed.findIndex((x) => x.id === eid);
      if (i < 0) return { ok: false, error: 'not on the list' };
      st.allowed.splice(i, 1);
      return { ok: true, allowed: st.allowed };
    }),
    update_check: () => later(() => ({ ok: true, current: '5.0.0', latest: '5.0.0', newer: true, can_install: true, notes: 'Example release notes (demo).', page: '#' }), 700),
    update_install: () => later(() => ({ ok: true, version: '5.0.0' }), 1500),
    open_release_page: () => later(() => ({ ok: true })),
    intel_update: () => later(() => {
      if (!settings.mb_key) return Object.assign({ ok: false, error: 'Add your free abuse.ch Auth-Key in Settings first (the MalwareBazaar key).' }, st.intel);
      st.intel = { hashes: st.intel.hashes + 1312, urls: st.intel.urls + 406, updated: iso(Date.now()), checked: iso(Date.now()), error: '' };
      return Object.assign({ ok: true, added: { MalwareBazaar: 1312, URLhaus: 406 }, warnings: [] }, st.intel);
    }, 900),
    check_link: (url) => later(() => {
      let u = String(url || '').trim();
      if (!u) return { ok: false, error: 'Paste a web address to check.' };
      if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = 'http://' + u;
      let host = '';
      try { host = new URL(u).hostname.toLowerCase(); } catch (e) { host = ''; }
      if (!host || !host.includes('.')) return { ok: false, error: "That doesn't look like a web address." };
      const reasons = [];
      if ((u.split('/')[2] || '').includes('@')) reasons.push([30, 'hides the real address after an "@" (the part before it is ignored)', true]);
      if (/\.(top|xyz|click|cfd|sbs|zip)$/.test(host)) reasons.push([15, 'leads to a ".' + host.split('.').pop() + '" site - an ending that often appears on threat lists', false]);
      if (/captcha|verify|login|secure-/.test(host)) reasons.push([25, 'the address is worded like a sign-in or "verify you are human" page', false]);
      if (/\.(exe|scr|zip|iso|js|vbs|hta|msi)(\?|$)/i.test(u)) reasons.push([15, 'downloads a file straight away', false]);
      if (/^http:/i.test(u)) reasons.push([3, 'is not encrypted (http instead of https)', false]);
      const score = Math.min(100, reasons.reduce((a, x) => a + x[0], 0));
      return { ok: true, url: u, host, score, level: score >= 75 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'medium' : 'low', known_bad: false, reasons, lists: st.intel };
    }, 250),
    daily_run_now: () => later(() => {
      if (st.scanning || st.checking) return { ok: false, error: 'Wait for the current scan or system check to finish first.' };
      if (st.daily.running) return { ok: false, error: 'The daily check is already running.' };
      if (st.daily.locked) return { ok: false, locked: true, next_open: st.daily.next_open, error: "Today's daily check is done. The next one opens at 12:00 am." };
      let tasks = settings.daily_tasks.split(',').filter(Boolean);
      if (tasks.includes('threat')) tasks = tasks.filter((t) => t !== 'quick');
      const snap = () => JSON.parse(JSON.stringify(st.daily));
      st.daily.running = true;
      const t0 = Date.now();
      tasks.forEach((t, i) => setTimeout(() => push({ type: 'daily', state: 'running', step: i + 1, steps: tasks.length, name: DAILY_NAMES[t], status: snap() }), 300 + i * 1200));
      setTimeout(() => {
        const rec = { date: iso(Date.now()).slice(0, 10), when: iso(Date.now()), tasks, problems: 0, updates: tasks.includes('updates') ? 3 : 0,
          seconds: Math.round((Date.now() - t0) / 1000),
          lines: tasks.map((t) => DAILY_NAMES[t] + ': ' + (t === 'updates' ? '3 updates available' : t === 'check' ? 'no serious findings, 2 to review' : 'nothing risky')) };
        Object.assign(st.daily, { running: false, last: rec, today: st.daily.today + 1, total: st.daily.total + 1, tasks, locked: true, next_open: nextMidnight() });
        st.daily.history.unshift(rec);
        const nd = st.streak.days + 1;
        Object.assign(st.streak, { days: nd, done_today: true, best: Math.max(st.streak.best, nd), tier: tierOf(nd), next_tier: nextTier(nd), locked: true, next_open: st.daily.next_open });
        Object.assign(rec, { complete: true, counted: true, why: '' });
        push({ type: 'daily', state: 'done', last: rec, status: snap(), streak: Object.assign({}, st.streak) });
      }, 300 + tasks.length * 1200);
      return { ok: true, tasks };
    }),
    daily_status: () => later(() => st.daily),
    weekly_run_now: () => later(() => {
      if (st.scanning || st.checking) return { ok: false, error: 'Wait for the current scan or system check to finish first.' };
      if (st.daily.running || st.weekly.running) return { ok: false, error: 'A check is already running.' };
      if (st.weekly.locked) return { ok: false, locked: true, next_open: st.weekly.next_open, error: "This week's weekly check is done. The next one opens on Monday at 12:00 am." };
      const tasks = Object.keys(WEEKLY_NAMES);
      const snap = () => JSON.parse(JSON.stringify(st.weekly));
      st.weekly.running = true;
      const t0 = Date.now();
      tasks.forEach((t, i) => setTimeout(() => push({ type: 'weekly', state: 'running', step: i + 1, steps: tasks.length, name: WEEKLY_NAMES[t], status: snap() }), 300 + i * 1200));
      setTimeout(() => {
        const rec = { date: iso(Date.now()).slice(0, 10), when: iso(Date.now()), tasks, problems: 0, updates: 3, seconds: Math.round((Date.now() - t0) / 1000), complete: true,
          lines: ['Threat list update: already up to date', 'Restore point: made', 'Temporary files clean-up: freed 268.3 MB', 'Full scan: nothing risky', 'System check: no serious findings, 2 to review', 'App update check: 3 updates available'] };
        Object.assign(st.weekly, { running: false, last: rec, total: st.weekly.total + 1, due: false, age_days: 0, locked: true, next_open: nextMonday() });
        st.weekly.history.unshift(rec);
        push({ type: 'weekly', state: 'done', last: rec, status: snap() });
      }, 300 + tasks.length * 1200);
      return { ok: true, tasks };
    }),
    weekly_status: () => later(() => st.weekly),
    pause_scan: () => later(() => { if (!scanTimer) return { ok: false, paused: false, error: 'no scan is running' }; if (!st.paused) { st.paused = true; push({ type: 'scan_paused', paused: true }); } return { ok: true, paused: true }; }),
    resume_scan: () => later(() => { if (!scanTimer) return { ok: false, paused: false, error: 'no scan is running' }; if (st.paused) { st.paused = false; push({ type: 'scan_paused', paused: false }); } return { ok: true, paused: false }; }),
    run_check: (which) => later(() => {
      if (st.checking) return { ok: false, error: 'a check is already running' };
      const areas = which === 'all' ? ['posture', 'persistence', 'processes', 'network', 'extensions', 'drivers', 'clickfix'] : [which];
      if (!areas.every((a) => FIND[a])) return { ok: false, error: 'unknown check' };
      st.checking = true;
      findings.clear();
      let step = 0;
      const all = [];
      const ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5 };
      checkTimer = setInterval(() => {
        if (step < areas.length) {
          const a = areas[step++];
          push({ type: 'check_progress', step, steps: areas.length, name: FIND[a][0] });
          if (a === 'posture') { st.score = 71; st.last_check = { when: iso(Date.now()), score: 71 }; push({ type: 'score', score: 71 }); }
          for (const [level, title, detail, fix, path] of FIND[a][1]) all.push({ area: FIND[a][0], level, title, detail, path, fix });
        } else {
          clearInterval(checkTimer);
          st.checking = false;
          all.sort((x, y) => ORDER[x.level] - ORDER[y.level]);
          for (const f of all) { f.id = nid('f'); findings.set(f.id, f); }
          push({ type: 'findings', label: which === 'all' ? 'System check' : FIND[which][0], items: all });
        }
      }, 650);
      return { ok: true };
    }),
    set_realtime: (on) => later(() => {
      st.realtime_on = !!on;
      settings.realtime = !!on;
      push({ type: 'rt_state', on: !!on });
      const item = { id: nid('e'), time: iso(Date.now()), level: 'info', title: on ? 'Real-time protection started' : 'Real-time protection stopped', detail: '', path: '', result_id: null };
      events.push(item);
      push({ type: 'rt_event', item });
      return { ok: true };
    }, 150),
    set_setting: (k, v) => later(() => {
      if (!(k in settings)) return { ok: false, error: 'unknown setting: ' + k };
      if (typeof settings[k] === 'boolean' && typeof v !== 'boolean') return { ok: false, error: k + ' must be true or false' };
      if (k === 'ui_theme' && !THEMES.includes(v)) return { ok: false, error: 'ui_theme must be "modern" or "legacy"' };
      settings[k] = v;
      return { ok: true, key: k, value: v };
    }),
    report: (id) => later(() => { const t = reportFor(id); return t ? { ok: true, text: t } : { ok: false, error: 'no report for this item' }; }, 120),
    quarantine: (ids) => later(() => ids.map((id) => {
      const r = results.get(id) || [...findings.values(), ...events].find((x) => x.id === id);
      if (!r) return { id, name: String(id), ok: false, info: 'item not found' };
      const name = r.name || baseOf(r.path);
      if (/Startup\\svchost\.exe$/i.test(r.path || '') && !stopped.has(r.path)) return { id, name, ok: false, info: 'the program is running (svchost.exe, PID 7312)', running: [{ pid: 7312, name: 'svchost.exe' }], stop_refused: '' };
      const m = qmeta(name, parentOf(r.path), r.level || 'medium', r.score || 0, r.verdict || '', (r.reasons || []).map((x) => (Array.isArray(x) ? x[1] : x)), 0, r.downloaded ? '[ZoneTransfer]\nZoneId=3\n' : '');
      m.id = m.id + '-' + (idn++);
      quarantine.unshift(m);
      if (results.get(id)) r.quarantined = true;
      st.quarantine_count = quarantine.length;
      return { id, name, ok: true, info: m.id };
    }), 300),
    quarantine_list: () => later(() => JSON.parse(JSON.stringify(quarantine))),
    quarantine_restore: (qid) => later(() => {
      const i = quarantine.findIndex((m) => m.id === qid);
      if (i < 0) return { ok: false, error: 'not in quarantine' };
      const [m] = quarantine.splice(i, 1);
      st.quarantine_count = quarantine.length;
      return { ok: true, dest: m.original_path };
    }),
    quarantine_delete: (qid) => later(() => {
      const i = quarantine.findIndex((m) => m.id === qid);
      if (i < 0) return { ok: false, error: 'not in quarantine' };
      quarantine.splice(i, 1);
      st.quarantine_count = quarantine.length;
      return { ok: true };
    }),
    harden_items: () => later(() => [
      ['defender', 'Defender: block unwanted apps, network protection, strong cloud blocking, sample submission', true],
      ['asr', 'Attack-surface-reduction rules (18 rules; the "rare program" rule only warns)', true],
      ['driverblock', 'Microsoft vulnerable-driver blocklist', true],
      ['smartscreen', 'SmartScreen for downloaded apps and files', true],
      ['firewall', 'Firewall on for all networks', true],
      ['autorun', 'Disable AutoRun on all drives (USB autorun attacks)', true],
      ['smb1', 'Remove old SMBv1 file sharing', true],
      ['ps2', 'Remove PowerShell 2.0 (used to bypass modern script scanning)', true],
      ['pslog', 'Record PowerShell script activity in the event log', true],
      ['uac', 'UAC: always ask on the secure desktop', true],
      ['rdp', 'Turn off Remote Desktop', true],
      ['lsa', 'Local Security Authority protection (makes stealing passwords from memory harder; needs Windows 11 22H2 or newer and a restart)', false],
      ['cfa', 'Ransomware protection / controlled folder access (games may need allowing)', false],
      ['hvci', 'Memory integrity / core isolation (some RGB & anti-cheat drivers refuse it; needs restart)', false],
      ['exploit', 'Exploit protection: keep DEP, SEHOP, CFG and ASLR on for every program (the Windows defaults)', true],
      ['wsh', 'Disable Windows Script Host (.vbs/.js files) - stops the malware that needs it', false],
    ].map(([key, label, d]) => ({ key, label, default: d }))),
    harden_apply: () => later(() => { st._hb = true; return { ok: true }; }),
    harden_undo: () => later(() => ({ ok: true })),
    harden_status: () => later(() => ({ backup_exists: !!st._hb, script_exists: !!st._hb, undo_exists: !!st._hb, folder: st.app_dir + '\hardening' })),
    show_in_folder: (p) => later(() => { push({ type: 'notice', level: 'info', text: 'Preview: the app would open File Explorer at ' + p }); return { ok: true }; }),
    open_folder: (w) => later(() => { push({ type: 'notice', level: 'info', text: 'Preview: the app would open the ' + w + ' folder.' }); return { ok: true }; }),
    agree_rules: () => later(() => { st.rules_agreed = true; return { ok: true }; }),
    decline_rules: () => later(() => ({ ok: true })),
    open_doc: (w) => later(() => { push({ type: 'notice', level: 'info', text: 'Preview: the app would open ' + w + '.' }); return { ok: true }; }),
    report_wrong: () => later(() => (push({ type: 'notice', level: 'info', text: 'Preview: the app would open the Wrong detection form on GitHub.' }), { ok: true })),
    lookup_hash: (h64) => later(() => (/^[0-9a-f]{64}$/i.test(h64) ? (push({ type: 'notice', level: 'info', text: 'Preview: the app would open VirusTotal for this fingerprint in your browser.' }), { ok: true }) : { ok: false, error: 'not a SHA-256' })),
    copy_text: (t) => later(() => { try { navigator.clipboard && navigator.clipboard.writeText(t).catch(() => {}); } catch (e) { /* ignore */ } return { ok: true }; }),
    read_log: (n) => later(() => {
      const L = [];
      const base = now - 3 * 86400e3;
      const lines = [['INFO', 'Ellis 5.0.0 started'], ['INFO', 'real-time protection on'], ['ACTION', 'quarantined ' + DL + '\\Invoice_Nov_2026.pdf.exe'], ['ALERT', 'Win+R command: ' + DEMO_CMD + ''],
        ['INFO', 'quick scan: 3412 files, 1 high, 2 medium'], ['INFO', 'system check: score 74'], ['ALERT', 'new start-up entry: Run\\Updater -> ' + U + '\\AppData\\Roaming\\qvx3k1\\updater.exe'], ['INFO', 'checked new download: VSCodeUserSetup-x64-1.96.2.exe (clean)']];
      for (let i = 0; i < 40; i++) {
        const [lv, tx] = lines[i % lines.length];
        L.push(iso(base + i * 5400e3).replace('T', ' ') + '  ' + lv.padEnd(8) + '  ' + tx);
      }
      return L.slice(-n);
    }),
    /* ---- Other tools ---- */
    updates_scan: () => later(() => {
      if (upd.scanning || upd.installing) return { ok: false, error: 'busy' };
      upd.scanning = true;
      setTimeout(() => {
        upd.scanning = false;
        upd.list = UPDATES.filter((u) => !upd.installed.has(u.id)).map((u) => ({ ...u }));
        push({ type: 'updates', items: upd.list, when: iso(Date.now()), winget: true, error: '' });
      }, 2200);
      return { ok: true };
    }),
    updates_install: (ids) => later(() => {
      if (upd.installing) return { ok: false, error: 'updates are already running' };
      const known = new Set(upd.list.map((u) => u.id));
      const todo = (Array.isArray(ids) ? ids : []).filter((id) => known.has(id));
      if (!todo.length) return { ok: false, error: 'nothing to update' };
      upd.installing = true;
      let k = 0;
      const nextOne = () => {
        if (k >= todo.length) { upd.installing = false; push({ type: 'updates_done', done: todo.filter((id) => upd.installed.has(id)).length, failed: todo.filter((id) => !upd.installed.has(id)).length }); return; }
        const id = todo[k++];
        push({ type: 'update_progress', id, state: 'running', message: '' });
        setTimeout(() => {
          if (id === 'Valve.Steam') push({ type: 'update_progress', id, state: 'failed', message: 'Steam is running. Close it and try again.' });
          else { upd.installed.add(id); push({ type: 'update_progress', id, state: 'done', message: '' }); }
          setTimeout(nextOne, 250);
        }, 1600 + (id.length % 5) * 350);
      };
      setTimeout(nextOne, 300);
      return { ok: true };
    }),
    device_security: () => later(() => ({ ok: true, items: [
      { key: 'tpm', label: 'TPM', state: 'ok', detail: 'TPM 2.0 is present and ready.' },
      { key: 'secure_boot', label: 'Secure Boot', state: 'ok', detail: 'On. Only signed start-up code can load before Windows.' },
      { key: 'bitlocker', label: 'Drive encryption (C:)', state: 'warn', detail: 'Off. Anyone who takes the drive out can read your files. Device encryption can be turned on in Settings.' },
      { key: 'windows_update', label: 'Windows Update', state: 'warn', detail: 'Last updates installed on ' + new Date(now - 4 * 86400e3).getDate() + ' ' + MON[new Date(now - 4 * 86400e3).getMonth()] + '. A restart is waiting to finish installing them.' },
      { key: 'firewall', label: 'Firewall', state: 'ok', detail: 'On for domain, private and public networks.' },
      { key: 'defender_signatures', label: 'Defender signatures', state: 'ok', detail: 'Updated 5 hours ago.' },
    ] }), 450),
    wifi_check: () => later(() => ({ ok: true, connected: true, ssid: 'Home-5G', auth: 'WPA2-Personal', cipher: 'CCMP', state: 'connected', level: 'ok', detail: 'WPA2 with AES. Fine for a home network.' }), 380),
    temp_size: () => later(() => ({ ok: true, bytes: tmp.bytes, files: tmp.files }), 500),
    temp_clean: () => later(() => {
      const freed = tmp.bytes - 41.3 * 1048576;
      tmp.bytes = Math.round(41.3 * 1048576); tmp.files = 37;
      return { ok: true, freed, skipped: 37 };
    }, 1400),
    restore_point: () => later(() => ({ ok: true }), 1800),
    offline_scan: () => later(() => ({ ok: true, message: 'Preview: Windows would now restart into the Microsoft Defender Offline scan.' }), 1200),
    history_recent: () => later(() => [
      { time: iso(now - 3 * 864e5), level: 'high', title: 'New file: Free-Robux-Generator.exe - looks like malware (61/100)', detail: 'Unsigned program downloaded from a file-sharing site.', path: DL + '\\Free-Robux-Generator.exe', source: 'real-time', result_id: null, past: true },
      { time: iso(now - 3 * 864e5 + 6e4), level: 'info', title: 'Quarantined ' + DL + '\\Free-Robux-Generator.exe', detail: '', path: '', source: 'action', result_id: null, past: true },
      { time: iso(now - 864e5), level: 'medium', title: 'Threat scan: invoice_0423.pdf.lnk - suspicious shortcut (38/100)', detail: 'The shortcut runs PowerShell.', path: U + '\\Desktop\\invoice_0423.pdf.lnk', source: 'scan', result_id: null, past: true },
    ]),
    history_export: (fmt) => later(() => ({ ok: true, rows: 3, path: U + '\\Documents\\Ellis history.' + fmt })),
    settings_export: () => later(() => ({ ok: true, path: U + '\\Documents\\Ellis settings.json' })),
    rewind_status: () => later(() => ({ ok: true, on: !!settings.rewind, exists: !!settings.rewind, files: 1284, versions: 1502, used: 412 * 1048576, cap: 2 * 1073741824, frozen: false, full: 0, last: Date.now() / 1000 - 900, incident: null, folders: [], busy: false, realtime_on: true })),
    rewind_plan: () => later(() => ({ ok: true, start: Date.now() / 1000 - 3600, restore: 3, no_version: 0, changed_since: 0, bytes: 5 * 1048576, sample: [U + '\\Documents\\Budget.xlsx', U + '\\Documents\\Letter.docx', U + '\\Pictures\\Holiday.jpg'] })),
    rewind_restore: () => later(() => ({ ok: true, restored: 3, failed: [], failed_count: 0 })),
    rewind_resume: () => later(() => ({ ok: true })),
    rewind_files: (q) => later(() => { const fs = [['Documents\\Budget.xlsx', 2], ['Documents\\Letter.docx', 1], ['Pictures\\Holiday.jpg', 1]].filter((x) => x[0].toLowerCase().includes(String(q || '').toLowerCase())).map((x, i) => ({ path: U + '\\' + x[0], versions: Array.from({ length: x[1] }, (_, k) => ({ taken: Date.now() / 1000 - 3600 * (i + 1) - 86400 * k, size: 48213 + 1000 * k })) })); return { ok: true, files: fs, total: fs.length }; }),
    rewind_restore_one: () => later(() => ({ ok: true })),
    rewind_clear: () => later(() => { settings.rewind = false; return { ok: true }; }),
    gate_status: () => later(() => ({ ok: true, mode: settings.gatekeeper, realtime_on: true, programs_watch: true, error: '', allowed: [], caution: 'Ellis could be completely wrong about this program.',
      held: settings.gatekeeper === 'block' ? [{ pid: 4242, name: 'invoice_viewer.exe', path: 'C:\\Users\\example\\Downloads\\invoice_viewer.exe', since: Date.now() / 1000 - 40, level: 'high', verdict: 'High risk (78/100)' }] : [],
      locked: settings.gatekeeper === 'block' ? [{ name: 'free_game_setup.exe', path: 'C:\\Users\\example\\Downloads\\free_game_setup.exe', level: 'high', verdict: 'High risk' }] : [] })),
    gate_release: () => later(() => ({ ok: true })),
    gate_end: () => later(() => ({ ok: true })),
    gate_unlock: () => later(() => ({ ok: true })),
    gate_disallow: () => later(() => ({ ok: true })),
    settings_import_pick: () => later(() => ({ ok: true, changes: [['rt_network', true, false], ['watch_folders', 'downloads,desktop', 'downloads,desktop,documents']], skipped: ['old_option'], weaker: ['rt_network'] })),
    settings_import_apply: () => later(() => { settings.rt_network = false; settings.watch_folders = 'downloads,desktop,documents'; return { ok: true, applied: ['rt_network', 'watch_folders'], failed: [] }; }),
    security_picks: () => later(() => ({ ok: true, browsers: ['Chrome', 'Edge'],
      extensions: [
        { key: 'ubol', name: 'uBlock Origin Lite', what: 'Blocks ads, trackers and many malicious sites. Light, and needs no access to your browsing data.', installed_in: ['Chrome'], stores: ['chrome', 'edge'] },
        { key: 'mbg', name: 'Malwarebytes Browser Guard', what: 'Helps block scam pages, fake "your PC is infected" pop-ups, phishing and card skimmers on shopping sites.', installed_in: [], stores: ['chrome', 'edge'] },
        { key: 'bw', name: 'Bitwarden', what: 'Free password manager. A strong, different password for every site, filled in only on the real site, so look-alike phishing pages get nothing.', installed_in: ['Chrome', 'Edge'], stores: ['chrome', 'edge'] },
      ],
      apps: [
        { key: 'mbapp', name: 'Malwarebytes (free)', what: 'A second-opinion scanner to run when something feels wrong. The free version scans when you ask, so it works alongside Microsoft Defender.', installed: false },
        { key: 'bwapp', name: 'Bitwarden for Windows', what: 'Your Bitwarden vault as a desktop app, with Windows Hello unlock. Sign in with the same account as the browser extension.', installed: true },
      ] }), 300),
    open_pick: (key, store) => later(() => {
      push({ type: 'notice', level: 'info', text: 'Preview: the app would open the official page for ' + key + (store ? ' (' + store + ')' : '') + ' in your browser.' });
      return { ok: true };
    }),
    open_settings: (page) => later(() => {
      if (!/^ms-settings:[a-z-]+$/i.test(String(page))) return { ok: false, error: 'not an allowed settings page' };
      push({ type: 'notice', level: 'info', text: 'Preview: the app would open Windows Settings (' + page + ').' });
      return { ok: true };
    }),
    about: () => later(() => ({
      version: '5.0.0', python: '3.13.1', engine_rules: 412, known_bad_entries: 1873,
      licenses_text: 'Ellis 5.0.0\n\nThird-party software included:\n\n  pywebview      BSD 3-Clause License\n  pystray        GNU LGPL v3\n  Pillow         MIT-CMU (HPND) License\n  PyInstaller    GPL v2 with bootloader exception\n  Python         PSF License Agreement\n\n(Preview text. The installed app shows the full licence texts here.)',
    })),
  };
}

init();


/* ======================================================================= staged settings: nothing changes until Apply */
function pend() { return S.pending || (S.pending = new Map()); }

function savedVal(k) {
  const s = (S.state && S.state.settings) || {};
  if (k in s) return s[k];
  if (k in RT_DEFAULT) return RT_DEFAULT[k];
  return RT_OPTS.some(([x]) => x === k) ? true : '';
}

function curVal(k) { return pend().has(k) ? pend().get(k) : savedVal(k); }

/* The API keys never come back from Ellis: the page only learns whether each one is set (has_mb_key, has_vt_key).
   Typing stages a new key; Remove stages '' (forget it). */
const SECRET_KEYS = ['mb_key', 'vt_key'];
function hasKey(k) { const s = (S.state && S.state.settings) || {}; return !!s['has_' + k]; }

function stage(k, v) {
  if (SECRET_KEYS.includes(k)) {
    if (v) pend().set(k, v);
    else pend().delete(k);
    renderKeyRow(k);
    renderApplyBars();
    return;
  }
  const sv = savedVal(k);
  if (typeof v === 'boolean' ? v === !!sv : v === (sv == null ? '' : sv)) pend().delete(k);
  else pend().set(k, v);
  renderApplyBars();
}

function settingName(k) {
  const opt = RT_OPTS.find(([x]) => x === k);
  if (opt) return opt[1];
  if (k === 'daily_tasks') return 'What the daily check runs';
  if (k === 'watch_folders') return 'Folders real-time protection watches';
  if (k === 'time_zone') return 'Time zone for the daily check';
  const inp = document.querySelector('#view-settings [data-setting="' + k + '"]');
  const lab = inp && inp.id ? document.querySelector('label[for="' + inp.id + '"]') : null;
  return (lab && lab.textContent.trim()) || k;
}

function describeChange(k, v) {
  const name = settingName(k);
  if (typeof v === 'boolean') return [v ? 'Turn on' : 'Turn off', name];
  if (SECRET_KEYS.includes(k)) return [v ? (hasKey(k) ? 'Change' : 'Add') : 'Remove', name];
  if (k === 'ui_theme') return ['Change', 'appearance to ' + (v === 'legacy' ? 'Legacy' : 'Modern')];
  if (k === 'daily_tasks') return ['Change', name + ': ' + String(v).split(',').filter(Boolean).map((t) => DAILY_NAMES[t] || t).join(', ')];
  if (k === 'time_zone') return ['Change', name + ' to ' + tzName(v)];
  if (k === 'watch_folders') return ['Change', name + ': ' + (String(v).split(',').filter(Boolean).map((t) => FOLDER_NAMES[t] || t).join(', ') || 'start-up folders only')];
  return ['Change', name];
}

function renderApplyBars() {
  const n = pend().size;
  for (const bar of document.querySelectorAll('.applybar')) {
    bar.hidden = !n;
    bar.querySelector('.ab-n').textContent = n === 1 ? '1 change not applied yet' : n + ' changes not applied yet';
  }
  const badge = $('nav-n-settings');
  if (badge) { badge.textContent = n ? '•' : ''; badge.title = n ? 'Changes not applied yet' : ''; }
}

async function applyPending() {
  const items = [...pend().entries()];
  if (!items.length) return;
  const ok = await confirmSheet({
    title: items.length === 1 ? 'Apply this change?' : 'Apply these ' + items.length + ' changes?',
    body: [
      h('p', null, 'Check that this is what you meant to do:'),
      h('ul', { class: 'change-list' }, items.map(([k, v]) => {
        const [verb, what] = describeChange(k, v);
        return h('li', null, h('strong', { class: verb === 'Turn on' ? 'on' : verb === 'Turn off' || verb === 'Remove' ? 'off' : '' }, verb), ' ', what);
      })),
    ],
    ok: 'Yes, apply',
    focusCancel: true,
  });
  if (!ok) return;
  let failed = 0;
  for (const [k, v] of items) {
    if (await saveSetting(k, v, null)) pend().delete(k);
    else failed++;
  }
  if (!pend().has('ui_theme')) applyTheme(savedVal('ui_theme'));
  if (!failed) notice('low', items.length === 1 ? 'Change applied.' : 'All ' + items.length + ' changes applied.');
  await refreshState();
  renderSettings();
  if (S.state) renderRealtime();
}

function discardPending() {
  pend().clear();
  applyTheme(S.theme);
  renderSettings();
  if (S.state) renderRealtime();
}

/* ======================================================================= allow list, threat lists, link check */
function setupExtras() {
  for (const b of document.querySelectorAll('[data-apply]')) b.addEventListener('click', applyPending);
  for (const b of document.querySelectorAll('[data-discard]')) b.addEventListener('click', discardPending);
  $('allow-folder').addEventListener('click', async () => {
    const r = await call('allow_folder');
    if (!isOk(r)) { if (!(r && r.error === 'cancelled')) notice('medium', 'Could not allow the folder: ' + errText(r)); return; }
    if (S.state) S.state.allowed = r.allowed;
    renderAllowed();
    notice('low', 'Allowed the folder ' + r.entry.path + '.');
  });
  $('intel-update').addEventListener('click', async () => {
    S.intelBusy = true;
    renderIntel();
    const r = await call('intel_update');
    S.intelBusy = false;
    if (S.state && r && typeof r === 'object' && 'hashes' in r) S.state.intel = { hashes: r.hashes, urls: r.urls, updated: r.updated, checked: r.checked, error: r.error || '' };
    renderIntel();
    if (!isOk(r)) notice('medium', 'Could not update the threat lists: ' + errText(r));
    else notice('low', 'Threat lists updated: ' + num(r.hashes || 0) + ' malware fingerprints and ' + num(r.urls || 0) + ' malware links on file.');
  });
  $('update-check').addEventListener('click', async () => {
    S.updateChecking = true; S.updateError = '';
    renderUpdate();
    const r = await call('update_check');
    S.updateChecking = false;
    if (!isOk(r)) S.updateError = 'Could not check: ' + errText(r);
    else if (S.state) S.state.update = Object.assign({}, S.state.update, { info: r, checked: new Date().toISOString(), error: '' });
    renderUpdate();
  });
  $('update-install').addEventListener('click', async () => {
    const info = S.state && S.state.update && S.state.update.info;
    if (!info || !info.newer) return;
    const ok = await confirmSheet({
      title: 'Update to Ellis ' + info.latest + '?',
      body: [h('p', null, 'Ellis downloads the installer from GitHub and checks it against the SHA-256 published with the release. Then Setup opens: it shows the rules, closes Ellis, and installs the update. Your settings, quarantine and history are kept.')],
      ok: 'Download and update',
    });
    if (!ok) return;
    S.updateBusy = true; S.updatePct = null; S.updateError = '';
    renderUpdate();
    const r = await call('update_install');
    S.updateBusy = false; S.updatePct = null;
    if (!isOk(r)) S.updateError = errText(r);
    else notice('low', 'Setup for Ellis ' + r.version + ' is opening. Follow its steps to finish the update.');
    renderUpdate();
  });
  $('link-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const v = $('link-in').value.trim();
    if (!v) { $('link-in').focus(); return; }
    $('link-go').disabled = true;
    const r = await call('check_link', v);
    $('link-go').disabled = false;
    renderLink(r);
  });
}

async function allowFlow(item) {
  const ok = await confirmSheet({
    title: 'Allow ' + item.name + '?',
    body: [
      h('p', null, 'Ellis will stop flagging this exact file in scans and real-time protection. If the file changes, it is checked again. You can undo this in Settings.'),
      item.known_malware
        ? h('p', { class: 'warn-text' }, 'A list or scanner reports this file as malware. Only allow it if you are sure it is a false alarm.')
        : h('p', { class: 'mut' }, 'Only do this if you trust where the file came from.'),
      nameList([{ name: item.name, path: item.path, level: item.level }]),
    ],
    ok: 'Allow',
    focusCancel: true,
  });
  if (!ok) return;
  const r = await call('allow_item', item.id);
  if (!isOk(r)) { if (!(r && r.error === 'cancelled')) notice('high', 'Could not allow the file: ' + errText(r)); return; }
  item.allowed_level = item.level;
  item.allowed = true;
  item.level = 'clean';
  item.verdict = 'Allowed by you';
  if (S.state) S.state.allowed = r.allowed;
  notice('low', item.name + ' is now allowed.');
  mark('scan', 'rtlog', 'settings');
  if (G.scan) G.scan.changed();
}

function renderAllowed() {
  const list = (S.state && S.state.allowed) || [];
  const ul = $('allow-list');
  if (!ul) return;
  if (!list.length) { ul.replaceChildren(h('li', { class: 'al-empty' }, 'Nothing allowed yet.')); return; }
  ul.replaceChildren(...list.map((x) => h('li', null,
    h('span', { class: 'al-kind' }, x.kind === 'folder' ? 'Folder' : 'File'),
    h('span', { class: 'al-path', title: x.path + (x.sha256 ? '\nSHA-256 ' + x.sha256 : '') }, x.path),
    h('button', { type: 'button', class: 'link', onclick: () => allowRemove(x) }, 'Remove'))));
}

async function allowRemove(x) {
  const r = await call('allow_remove', x.id);
  if (!isOk(r)) { notice('medium', 'Could not remove it: ' + errText(r)); return; }
  if (S.state) S.state.allowed = r.allowed;
  renderAllowed();
  notice('info', baseOf(x.path) + ' is no longer allowed. It is checked again from the next scan.');
}

function renderKeyRow(k) {
  const inp = document.querySelector('#view-settings input[data-setting="' + k + '"]');
  if (!inp) return;
  const removing = pend().has(k) && !pend().get(k);
  const staged = (pend().has(k) && pend().get(k)) || '';
  if (document.activeElement !== inp || !staged) inp.value = staged;       // once applied, the key leaves the box even if it has focus
  if (!staged && inp.type !== 'password') {
    inp.type = 'password';
    const rv = document.querySelector('[data-reveal="' + inp.id + '"]');
    if (rv) { rv.textContent = 'Show'; rv.setAttribute('aria-pressed', 'false'); }
  }
  inp.placeholder = removing ? 'Will be removed when you apply' : hasKey(k) ? 'Saved and hidden. Type a new key to replace it.' : '';
  const rm = document.querySelector('[data-forget="' + k + '"]');
  if (rm) rm.hidden = !hasKey(k) || removing;
}

function renderIntel() {
  const btn = $('intel-update');
  if (!btn) return;
  const s = (S.state && S.state.settings) || {};
  const it = (S.state && S.state.intel) || {};
  const has = !!s.has_mb_key;
  btn.disabled = !has || !!S.intelBusy;
  btn.textContent = S.intelBusy ? 'Updating…' : 'Update now';
  const out = [];
  if (!has) out.push('Add your abuse.ch key above (and apply it) to turn this on.');
  else if (it.updated) out.push(num(it.hashes || 0) + ' malware fingerprints, ' + num(it.urls || 0) + ' malware links' + (it.domains || it.c2 ? ', ' + num(it.domains || 0) + ' malware sites and ' + num(it.c2 || 0) + ' control servers' : '') + ' on file. Updated ' + fmtDayTime(it.updated) + '.');
  else out.push('Not downloaded yet. Press Update now, or tick it in the daily check.');
  if (it.error) out.push(h('br'), h('span', { class: 'warn-text' }, 'Last try: ' + it.error));
  const feeds = Object.entries(it.feeds || {});
  if (has && feeds.length) {
    out.push(h('br'));
    feeds.forEach(([name, f], i) => out.push(i ? ' \u00b7 ' : '', h('span', { class: f.error ? 'warn-text' : 'mut' },
      name + ': ' + (f.error ? 'failed (' + f.error + ')' : f.ok ? (f.part ? 'only a part came ' : 'OK ') + fmtDayTime(f.ok) : 'not yet'))));
  }
  $('intel-status').replaceChildren(...out);
}

function renderUpdate() {
  const btn = $('update-check');
  if (!btn) return;
  const u = (S.state && S.state.update) || {};
  const info = u.info || null;
  const busy = !!(S.updateBusy || u.busy);
  btn.disabled = busy;
  btn.textContent = S.updateChecking ? 'Checking…' : 'Check for updates';
  const inst = $('update-install');
  inst.hidden = !(info && info.newer && info.can_install);
  inst.disabled = busy;
  inst.textContent = S.updateBusy ? (S.updatePct != null ? 'Downloading… ' + S.updatePct + '%' : 'Downloading…') : 'Update now';
  const ver = (S.state && S.state.version) || '';
  const out = ['This is Ellis ' + ver + '.'];
  if (info && info.ok && info.newer) {
    out.push(' Ellis ' + info.latest + ' is available.');
    if (!info.can_install) out.push(' ', h('a', { href: '#', 'data-ext': info.page }, 'Open the release page'), '.');
  } else if (info && info.ok) out.push(u.error ? ' It was up to date at the last check that worked.' : ' It is up to date.');
  if (u.checked) out.push(h('br'), h('span', { class: 'mut' }, 'Last checked ' + fmtDayTime(u.checked) + '.'));
  const failed = S.updateError || (u.error && !S.updateChecking ? 'The last try failed: ' + u.error : '');
  if (failed) out.push(h('br'), h('span', { class: 'warn-text' }, failed));
  $('update-status').replaceChildren(...out);
  const notes = $('update-notes');
  notes.hidden = !(info && info.newer && info.notes);
  $('update-notes-text').textContent = (info && info.notes) || '';
  for (const a of $('update-status').querySelectorAll('[data-ext]')) a.onclick = (e) => { e.preventDefault(); call('open_release_page'); };
}

function renderLink(r) {
  const out = $('link-out');
  if (!isOk(r)) { out.replaceChildren(h('p', { class: 'warn-text' }, errText(r))); return; }
  const bad = r.level === 'high' || r.level === 'critical';
  const mid = r.level === 'medium';
  const head = bad ? ['bad', 'Do not open this link'] : mid ? ['warn', 'Be careful with this link'] : ['ok', 'No warning signs found'];
  const kids = [h('p', { class: 'link-verdict' }, h('span', { class: 'chip ' + head[0] }, h('i', { 'aria-hidden': 'true' }), head[1]), h('code', null, r.host || ''))];
  const reasons = (r.reasons || []).filter((x) => (+x[0] || 0) > 0);
  if (reasons.length) kids.push(reasonList(reasons));
  if (!bad && !mid) kids.push(h('p', { class: 'mut' }, 'That does not prove it is safe: new scam sites appear every day. Be wary of any message that rushes you.'));
  const L = r.lists || {};
  if (!L.urls) kids.push(h('p', { class: 'mut' }, 'Tip: add your free abuse.ch key in Settings to also check links against the URLhaus list of malware sites.'));
  out.replaceChildren(...kids);
}

/* ======================================================================= launch intro */
// Akari types for a moment, then the name, then the app. Skipped when Ellis starts hidden in the tray,
// with reduced motion, or with ?nointro=1. Any click or key skips it. It never holds the app up for more than 6 s.
function playIntro(startedHidden) {
  const el = $('intro');
  if (!el) return;
  if (startedHidden || document.documentElement.classList.contains('no-intro')) { el.remove(); return; }
  let finished = false;
  const end = () => {
    if (finished) return;
    finished = true;
    el.classList.add('done');
    setTimeout(() => el.remove(), 480);
  };
  el.addEventListener('click', end);
  window.addEventListener('keydown', end, { once: true });
  setTimeout(end, 6000);
  const img = $('intro-akari');
  const showName = () => { if (!finished) { el.classList.add('name'); setTimeout(end, 1150); } };
  img.onload = () => {
    img.onload = null;
    if (finished) return;
    el.classList.add('play');
    setTimeout(showName, 1900);
  };
  img.onerror = showName;
  img.src = akariSrc('burst');
}
