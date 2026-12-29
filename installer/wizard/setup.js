/* SPDX-License-Identifier: GPL-3.0-or-later
   Copyright (C) 2026 Riza Karlsen */
/* Ellis Setup wizard. Talks to installer/setup.py through window.pywebview.api.
   Opened directly in a browser (no pywebview) it runs against a demo API so the pages can be
   reviewed: setup.html?page=location&theme=dark&existing=1&running=1&error=1 */
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const PAGES = ['welcome', 'about', 'terms', 'location', 'options', 'install', 'finish'];
  const q = new URLSearchParams(location.search);
  let api = null, info = null, check = null, page = 'welcome', checkSeq = 0, polling = null, finished = false;

  if (q.get('theme')) document.documentElement.dataset.theme = q.get('theme');

  // ---------------------------------------------------------------- demo API (browser preview only)
  function demoApi() {
    const t0 = { v: 0 };
    let prog = null;
    const existing = q.get('existing') ? { dir: 'C:\\Users\\you\\AppData\\Local\\Programs\\Ellis', version: '0.9.0' } : null;
    const run = { n: q.get('running') ? 1 : 0 };
    const tasks = () => [
      { key: 'copy', label: 'Copy program files', state: prog.f < 1 ? 'run' : 'ok' },
      { key: 'reg', label: 'Add to Apps in Settings', state: prog.f < 1 ? 'wait' : 'ok' },
      { key: 'lnk', label: 'Create shortcuts', state: prog.f < 1 ? 'wait' : 'ok' },
      { key: 'run', label: 'Start with Windows', state: prog.f < 1 ? 'wait' : 'skip' }];
    return {
      terms: async () => 'ELLIS - TERMS OF USE AND DISCLAIMER\n\n(demo preview: Setup shows the full TERMS.md here)\n\n'
        + '1. FREE SOFTWARE, PROVIDED "AS IS"\n\nEllis is free software ...\n'.repeat(12),
      info: async () => ({ version: '1.8.12', dir: 'C:\\Users\\you\\AppData\\Local\\Programs\\Ellis',
        need: '62 MB', data_dir: 'C:\\Users\\you\\AppData\\Local\\Ellis', existing,
        start_menu: true, desktop: false, autostart: false, log: 'C:\\Users\\you\\AppData\\Local\\Temp\\Ellis-setup.log' }),
      check: async (p) => {
        if (!p.trim()) return { ok: false, error: 'Choose a folder.', path: p };
        if (/^[a-z]:\\?$/i.test(p.trim())) return { ok: false, error: 'Setup will not install into the root of a drive. Add a folder name, such as \\Ellis.', path: p };
        const mode = existing && p.toLowerCase() === existing.dir.toLowerCase() ? 'upgrade' : 'install';
        return { ok: true, path: p, mode, existing_version: mode === 'install' ? null : existing.version,
          running: mode === 'install' ? 0 : run.n, need: '62 MB', free: '211.4 GB', drive: p.slice(0, 2).toUpperCase() };
      },
      browse: async (p) => p,
      close_running: async () => { run.n = 0; return { ok: true }; },
      install: async () => { prog = { f: 0 }; t0.v = Date.now(); return { ok: true }; },
      progress: async () => {
        if (q.get('error')) return { state: 'error', error: 'Could not write to the folder: access is denied.', tasks: tasks(), log: 'C:\\Users\\you\\AppData\\Local\\Temp\\Ellis-setup.log' };
        prog.f = Math.min(1, (Date.now() - t0.v) / 2600);
        const total = 64_880_000, files = 1204;
        return { state: prog.f >= 1 ? 'done' : 'running', done: Math.round(total * prog.f), total,
          files: Math.round(files * prog.f), files_total: files,
          file: '_internal\\webview\\lib\\Microsoft.Web.WebView2.Core.dll', tasks: tasks() };
      },
      finish: async () => { document.body.style.opacity = .4; },
      quit: async () => { document.body.style.opacity = .4; },
    };
  }

  // ---------------------------------------------------------------- helpers
  function setText(key, val) {
    document.querySelectorAll(`[data-v="${key}"]`).forEach((e) => {
      e.textContent = '';
      // paths may wrap after a backslash, never in the middle of a folder name
      String(val).split(/(?<=\\)/).forEach((part, i) => { if (i) e.append(document.createElement('wbr')); e.append(part); });
    });
  }
  function mb(n) { return n >= 1e9 ? (n / 1073741824).toFixed(1) + ' GB' : Math.max(1, Math.round(n / 1048576)) + ' MB'; }
  function fmt(n) { return Number(n || 0).toLocaleString('en-US'); }
  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function mode() { return (check && check.mode) || 'install'; }
  const VERB = { install: 'Install', upgrade: 'Upgrade', repair: 'Repair', downgrade: 'Replace' };

  function msg(box, kind, html) {
    box.textContent = '';
    if (!kind) return;
    const d = el('div', 'msg ' + kind);
    if (typeof html === 'string') d.textContent = html; else html.forEach((n) => d.append(n));
    box.append(d);
  }

  // ---------------------------------------------------------------- page switching
  function show(name) {
    page = name;
    document.querySelectorAll('.page').forEach((p) => p.classList.toggle('on', p.id === 'p-' + name));
    const idx = PAGES.indexOf(name);
    document.querySelectorAll('#steps li').forEach((li, i) => {
      li.classList.toggle('now', i === idx || (name === 'error' && li.dataset.step === 'install'));
      li.classList.toggle('done', idx >= 0 ? i < idx : i < PAGES.indexOf('install'));
      li.toggleAttribute('aria-current', i === idx);
    });
    closeAsk();
    const back = $('back'), next = $('next'), cancel = $('cancel');
    back.hidden = name === 'finish' || name === 'error';
    back.disabled = name === 'welcome' || name === 'install';
    next.hidden = name === 'error';
    next.disabled = name === 'install' || (name === 'terms' && !accepted());
    cancel.hidden = name === 'finish';
    cancel.disabled = name === 'install';
    cancel.textContent = name === 'error' ? 'Close' : 'Cancel';
    next.innerHTML = '<u class="k">N</u>ext';
    if (name === 'options') next.textContent = VERB[mode()];
    if (name === 'install') next.textContent = VERB[mode()];
    if (name === 'finish') next.textContent = 'Finish';
    status('');
    if (name === 'location') { status(''); validate(true); }
    if (name === 'welcome') hopOnce('buddy-welcome');
    if (name === 'finish') hopOnce('buddy-finish');
    const h = document.querySelector('#p-' + name + ' h1');
    if (name === 'location') $('dir').focus(); else if (h) h.focus({ preventScroll: true });
  }

  function status(t) { $('status').textContent = t || ''; }
  let termsShown = false;           // acceptance means nothing if the terms were not there to read
  function accepted() { return termsShown && $('o-accept').checked; }

  const hopped = {};
  function hopOnce(id) {            // one hop the first time a page with a buddy appears
    if (hopped[id]) return;
    hopped[id] = true;
    setTimeout(() => window.Buddy && Buddy.hop($(id)), 220);
  }

  // ---------------------------------------------------------------- location
  let vTimer = null;
  async function validate(now) {
    clearTimeout(vTimer);
    const run = async () => {
      const seq = ++checkSeq;
      const r = await api.check($('dir').value);
      if (seq !== checkSeq) return r;
      check = r;
      renderCheck();
      return r;
    };
    if (now) return run();
    vTimer = setTimeout(run, 250);
    return null;
  }

  function renderCheck() {
    const r = check, box = $('dir-msg'), facts = $('dir-facts');
    facts.textContent = '';
    if (r.ok) {
      facts.append('Needs ', el('b', '', r.need), '. ', el('b', '', r.free), ' free on drive ' + r.drive.replace(':', '') + '.');
    }
    if (!r.ok) { msg(box, 'err', [el('b', '', r.error)]); }
    else if (r.mode !== 'install' || r.other) {
      const here = r.newer || r.existing_version || r.other_version;
      const ver = here && here !== '?' ? here + ' ' : '';
      const nodes = [el('span', '', r.mode === 'repair'
        ? `Ellis ${r.existing_version} is already here. Setup will repair it: the program files are replaced, your settings and quarantine are kept.`
        : r.mode === 'downgrade' ? `A newer Ellis is installed: ${ver.trim()}. This Setup would replace it with the older ${info.version}, without the detections and fixes added since. Your settings and quarantine are kept.`
        : !r.existing_version ? `Ellis ${ver}is installed in another folder. Setup will move it here. Your settings and quarantine are kept.`
        : `Ellis ${ver}is already here. Setup will upgrade it to ${info.version}. Your settings and quarantine are kept.`)];
      if (r.other) nodes.push(el('span', '', ` The program files in ${r.other} will be removed.`));
      if (r.running) {
        const b = el('button', 'link', 'Close Ellis');
        b.type = 'button';
        b.onclick = closeRunning;
        const act = el('div', 'act'); act.append('Ellis is running and has to close first. ', b);
        nodes.push(act);
      }
      msg(box, r.running || r.mode === 'downgrade' ? 'warn' : 'note', nodes);
    } else { msg(box, null); }
    if (page === 'location') $('next').disabled = !r.ok;
  }

  async function closeRunning() {
    status('Closing Ellis…');
    const r = await api.close_running($('dir').value);
    status(r.ok ? '' : r.error);
    await validate(true);
    return r.ok;
  }

  // ---------------------------------------------------------------- install
  let olderOk = null;               // the folder where the user chose an older version than the one there
  let starting = false;
  async function startInstall() {
    if (starting || page === 'install') return;       // the second click of a double click
    if (!accepted()) { show('terms'); return; }       // never install without the user's acceptance
    let r0;
    starting = true;
    try { r0 = await validate(true); } finally { starting = false; }
    if (!r0 || !r0.ok) { show('location'); return; }
    if (mode() === 'downgrade' && olderOk !== r0.path) {
      ask(`Replace Ellis ${r0.newer} with the older ${info.version}?`, 'Use the older one', () => { olderOk = r0.path; startInstall(); }, 'Go back');
      return;
    }
    if (r0.running) {
      ask('Ellis is running. Close it and continue?', 'Close and ' + VERB[mode()].toLowerCase(), async () => {
        if (await closeRunning()) startInstall();
      });
      return;
    }
    show('install');
    $('h-install').textContent = { install: 'Installing', upgrade: 'Upgrading', repair: 'Repairing', downgrade: 'Replacing' }[mode()];
    setText('dir', check.path);
    const r = await api.install({ dir: check.path, start_menu: $('o-start').checked, desktop: $('o-desktop').checked,
      autostart: $('o-auto').checked, accepted: accepted() });
    if (!r.ok) { fail(r.error, info.log); return; }
    polling = setInterval(poll, 120);
  }

  function renderTasks(tasks) {
    const ul = $('tasks'); ul.textContent = '';
    const word = { wait: '', run: 'working', ok: 'done', skip: 'skipped', bad: 'failed' };
    (tasks || []).forEach((t) => { const li = el('li', t.state, t.label); li.append(el('em', '', word[t.state] || '')); ul.append(li); });
  }

  async function poll() {
    const p = await api.progress();
    const pct = p.total ? Math.round((p.done / p.total) * 100) : 0;
    $('meter-fill').style.width = pct + '%';
    $('meter').setAttribute('aria-valuenow', pct);
    $('cnt-files').textContent = `${fmt(p.files)} of ${fmt(p.files_total)} files`;
    $('cnt-bytes').textContent = p.total ? `${mb(p.done)} of ${mb(p.total)}` : '';
    $('cur-file').textContent = p.file || '';
    renderTasks(p.tasks);
    if (p.state === 'done') {
      clearInterval(polling);
      $('cur-file').textContent = '';
      $('h-finish').textContent = { install: 'Ellis is installed', upgrade: 'Ellis is upgraded', repair: 'Ellis is repaired', downgrade: `Ellis ${info.version} is installed` }[mode()];
      $('fin-notes').textContent = '';
      (p.notes || []).forEach((n) => $('fin-notes').append(el('div', 'msg warn', n)));
      setTimeout(() => show('finish'), 350);
    } else if (p.state === 'error') {
      clearInterval(polling);
      fail(p.error, p.log);
    }
  }

  async function fail(text, log) {
    try { if (api.after_failure) $('err-state').textContent = await api.after_failure(); } catch (e) { /* the text in the page stays */ }
    $('err-text').textContent = text || 'Something went wrong.';
    $('err-log').textContent = log || (info && info.log) || '';
    show('error');
  }

  // ---------------------------------------------------------------- bar: ask / navigation
  let askYes = null;
  function ask(text, yesLabel, onYes, noLabel = 'Keep going') {
    $('ask-text').textContent = text;
    $('ask-yes').textContent = yesLabel;
    $('ask-no').textContent = noLabel;
    askYes = onYes;
    $('bar').classList.add('asking');
    ['back', 'next', 'cancel'].forEach((id) => { $(id).hidden = true; });
    $('ask-no').focus();
  }
  function closeAsk() {
    if (!$('bar').classList.contains('asking')) return;
    $('bar').classList.remove('asking');
    askYes = null;
    $('back').hidden = page === 'finish' || page === 'error';
    $('next').hidden = page === 'error';
    $('cancel').hidden = page === 'finish';
  }

  function cancel() {
    if (page === 'install' || finished) return;
    if (page === 'error' || page === 'finish') { api.quit(); return; }
    ask('Cancel setup? Nothing has been installed yet.', 'Cancel setup', () => api.quit());
  }

  async function next() {
    if ($('next').disabled || $('next').hidden) return;
    const i = PAGES.indexOf(page);
    if (page === 'location') {
      const r = await validate(true);
      if (!r || !r.ok) { $('dir').focus(); return; }
      $('dir').value = r.path;
    }
    if (page === 'terms' && !accepted()) { $('o-accept').focus(); return; }
    if (page === 'options') { startInstall(); return; }
    if (page === 'finish') { finished = true; api.finish($('o-launch').checked); return; }
    show(PAGES[i + 1]);
  }

  function back() {
    if ($('back').disabled || $('back').hidden) return;
    const i = PAGES.indexOf(page);
    if (i > 0) show(PAGES[i - 1]);
  }

  // ---------------------------------------------------------------- wiring
  async function boot(a) {
    api = a;
    if (window.Buddy) { Buddy.mount(); Buddy.start(); }
    info = await api.info();
    try { $('terms-text').textContent = (api.terms && await api.terms()) || ''; } catch (e) { /* shown below */ }
    termsShown = !!$('terms-text').textContent.trim();
    if (!termsShown) {
      $('terms-text').textContent = 'The terms of use could not be loaded, so Ellis can\'t be installed from this copy of Setup. Download Setup again from the Releases page of Ellis on GitHub.';
      $('o-accept').checked = false;
      $('o-accept').disabled = true;
    }
    setText('version', info.version);
    setText('need', info.need);
    setText('dir', info.dir);
    $('dir').value = info.dir;
    $('o-start').checked = info.start_menu;
    $('o-desktop').checked = info.desktop;
    $('o-auto').checked = info.autostart;
    $('next').onclick = next;
    $('back').onclick = back;
    $('cancel').onclick = cancel;
    $('ask-no').onclick = () => { closeAsk(); $('next').focus(); };
    $('ask-yes').onclick = () => { const f = askYes; closeAsk(); if (f) f(); };
    $('o-launch').addEventListener('change', () => { if (api.open_after) api.open_after($('o-launch').checked); });
    $('browse').onclick = async () => { const p = await api.browse($('dir').value); if (p) { $('dir').value = p; validate(true); } };
    $('dir').addEventListener('input', () => validate(false));
    $('o-accept').addEventListener('change', () => { if (page === 'terms') $('next').disabled = !accepted(); });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { e.preventDefault(); if ($('bar').classList.contains('asking')) closeAsk(); else cancel(); return; }
      if (e.key === 'Enter' && !(e.target instanceof HTMLButtonElement) && !(e.target instanceof HTMLInputElement && e.target.type === 'checkbox')) {
        if ($('bar').classList.contains('asking')) return;
        e.preventDefault(); next();
      }
      if (e.altKey && (e.key === 'r' || e.key === 'R') && page === 'location') { e.preventDefault(); $('browse').click(); }
    });
    document.addEventListener('contextmenu', (e) => { if (!(e.target instanceof HTMLInputElement)) e.preventDefault(); });
    if (info.existing) { await validate(true); }
    const start = q.get('page');
    if (start && (PAGES.includes(start) || start === 'error')) {
      if (start === 'install') { show('options'); startInstall(); }
      else if (start === 'error') fail('Could not write to the folder: access is denied.', info.log);
      else { if (start === 'finish' || start === 'options') await validate(true); show(start); }
    } else show('welcome');
  }

  window.__ellisSetup = { show, poll };
  if (window.pywebview && window.pywebview.api && window.pywebview.api.info) boot(window.pywebview.api);
  else {
    let booted = false;
    window.addEventListener('pywebviewready', () => { if (!booted) { booted = true; boot(window.pywebview.api); } });
    if (!window.__IN_PYWEBVIEW) setTimeout(() => { if (!booted && !window.pywebview) { booted = true; boot(demoApi()); } }, 300);
  }
})();
