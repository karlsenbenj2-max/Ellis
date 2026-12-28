/* SPDX-License-Identifier: GPL-3.0-or-later
   Copyright (C) 2026 Riza Karlsen */
/* Ellis uninstaller window. Talks to installer/uninstall.py through window.pywebview.api.
   Opened directly in a browser it uses a demo API: uninstall.html?page=done&theme=dark&hardening=1&running=1 */
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const PAGES = ['confirm', 'remove', 'done'];
  const q = new URLSearchParams(location.search);
  let api = null, info = null, page = 'confirm', timer = null;
  if (q.get('theme')) document.documentElement.dataset.theme = q.get('theme');

  function demoApi() {
    let t0 = 0;
    const tasks = (f) => ['Close Ellis', 'Remove start-with-Windows entry', 'Remove tripwire files', 'Remove shortcuts',
      'Remove program files', 'Remove from Apps in Settings'].map((label, i) => ({ key: 'k' + i, label, state: f * 6 > i + 1 ? 'ok' : (f * 6 > i ? 'run' : 'wait') }));
    return {
      info: async () => ({ version: '1.8.11', dir: 'C:\\Users\\you\\AppData\\Local\\Programs\\Ellis',
        data_dir: 'C:\\Users\\you\\AppData\\Local\\Ellis', data_exists: true, quarantine_count: 3,
        hardening: q.get('hardening') ? { backup: true, script: true, folder: 'C:\\Users\\you\\AppData\\Local\\Ellis\\hardening' } : null,
        running: q.get('running') ? 1 : 0, log: 'C:\\Users\\you\\AppData\\Local\\Temp\\Ellis-uninstall.log' }),
      run: async () => { t0 = Date.now(); return { ok: true }; },
      progress: async () => {
        const f = Math.min(1, (Date.now() - t0) / 1800);
        return { state: f >= 1 ? 'done' : 'running', tasks: tasks(f), summary: [
          ['Program', 'Removed from C:\\Users\\you\\AppData\\Local\\Programs\\Ellis'],
          ['Your data', 'Kept in C:\\Users\\you\\AppData\\Local\\Ellis'],
          ['Quarantine', "Kept, 3 files. They are scrambled so they can't run by accident."],
          ...(q.get('hardening') ? [['Hardening', 'Still in place. Your earlier settings are saved in Windows: to put them back later, install Ellis again and choose Undo on the Harden Windows page.']] : [])] };
      },
      quit: async () => { document.body.style.opacity = .4; },
    };
  }

  function setText(key, val) {
    document.querySelectorAll(`[data-v="${key}"]`).forEach((e) => {
      e.textContent = '';
      // paths may wrap after a backslash, never in the middle of a folder name
      String(val).split(/(?<=\\)/).forEach((part, i) => { if (i) e.append(document.createElement('wbr')); e.append(part); });
    });
  }
  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function note(box, kind, parts) { box.textContent = ''; if (!kind) return; const d = el('div', 'msg ' + kind); parts.forEach((p) => d.append(p)); box.append(d); }

  function show(name) {
    page = name;
    document.querySelectorAll('.page').forEach((p) => p.classList.toggle('on', p.id === 'p-' + name));
    const idx = PAGES.indexOf(name === 'error' ? 'remove' : name);
    document.querySelectorAll('#steps li').forEach((li, i) => {
      li.classList.toggle('now', i === idx);
      li.classList.toggle('done', i < idx);
    });
    const go = $('go'), cancel = $('cancel');
    go.hidden = name !== 'confirm';
    cancel.disabled = name === 'remove';
    cancel.textContent = name === 'confirm' ? 'Cancel' : 'Close';
    if (name === 'remove') cancel.hidden = false;
    const h = document.querySelector('#p-' + name + ' h1');
    if (h) h.focus({ preventScroll: true });
  }

  function renderTasks(tasks) {
    const ul = $('tasks'); ul.textContent = '';
    const word = { wait: '', run: 'working', ok: 'done', skip: 'skipped', bad: 'failed', kept: 'kept' };
    (tasks || []).forEach((t) => { const li = el('li', t.state === 'kept' ? 'skip' : t.state, t.label); li.append(el('em', '', word[t.state] || '')); ul.append(li); });
  }

  async function go() {
    if (page !== 'confirm') return;
    show('remove');
    const r = await api.run({ delete_data: $('o-data').checked, delete_quarantine: $('o-quar').checked, undo_hardening: $('o-hard').checked });
    if (!r.ok) { fail(r.error); return; }
    timer = setInterval(poll, 150);
  }

  async function poll() {
    const p = await api.progress();
    renderTasks(p.tasks);
    if (p.state === 'running') return;
    clearInterval(timer);
    if (p.state === 'error') { fail(p.error, p.log); return; }
    const dl = $('done-list'); dl.textContent = '';
    (p.summary || []).forEach(([k, v]) => { const row = el('div'); row.append(el('dt', '', k), el('dd', '', v)); dl.append(row); });
    if (p.lead) $('done-lead').textContent = p.lead;
    setTimeout(() => show('done'), 300);
  }

  function fail(text, log) {
    $('err-text').textContent = text || 'Something went wrong.';
    $('err-log').textContent = log || (info && info.log) || '';
    show('error');
  }

  async function boot(a) {
    api = a;
    if (window.Buddy) { Buddy.mount(); Buddy.start(); }
    info = await api.info();
    setText('version', info.version);
    setText('dir', info.dir);
    setText('data_dir', info.data_dir);
    setText('quar_count', info.quarantine_count ? `(${info.quarantine_count})` : '');
    if (!info.data_exists) { $('row-data').classList.add('hide'); }
    if (!info.quarantine_count) { $('row-quar').classList.add('hide'); }
    if (info.hardening) {
      const parts = [el('b', '', 'Windows hardening stays in place. '),
        'Ellis changed some Windows settings when you asked it to. Removing Ellis does not change them back. '
        + 'Your earlier settings stay saved in Windows, so you can also undo it later by installing Ellis again.'];
      if (info.hardening.script) $('hard-opts').classList.remove('hide');
      note($('hard-msg'), 'warn', parts);
    }
    if (info.running) note($('run-msg'), 'note', ['Ellis is running. Uninstall will close it first.']);
    $('go').onclick = go;
    $('cancel').onclick = () => { if (page !== 'remove') api.quit(); };
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && page !== 'remove') { e.preventDefault(); api.quit(); }
      if (e.key === 'Enter' && !(e.target instanceof HTMLButtonElement) && !(e.target instanceof HTMLInputElement)) {
        e.preventDefault(); if (page === 'confirm') go(); else if (page !== 'remove') api.quit();
      }
    });
    document.addEventListener('contextmenu', (e) => e.preventDefault());
    const start = q.get('page');
    if (start === 'done' || start === 'remove') { show('confirm'); go(); }
    else if (start === 'error') fail('Ellis.exe is still in use and could not be removed.', info.log);
    else show('confirm');
    if (page === 'confirm') $('cancel').focus();
  }

  if (window.pywebview && window.pywebview.api && window.pywebview.api.info) boot(window.pywebview.api);
  else {
    let booted = false;
    window.addEventListener('pywebviewready', () => { if (!booted) { booted = true; boot(window.pywebview.api); } });
    if (!window.__IN_PYWEBVIEW) setTimeout(() => { if (!booted && !window.pywebview) { booted = true; boot(demoApi()); } }, 300);
  }
})();
