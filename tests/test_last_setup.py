# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The older web Setup: a new Ellis.exe that disappears before it is in place does not cost the old one, a double click
starts one install, and closing the last page starts the Ellis that Setup had closed. Scratch folders and stand-ins only
(see test_deep_setup_more.py); the same things in the native Setup are in native/tests/unit/SetupTests.cs."""
import json
import os
import shutil
import subprocess
import sys
import types
import unittest
from unittest import mock

from tests import _env
from tests import test_deep_setup_more as T

C, SETUP = T.C, T.SETUP

PAGE = r"""
class El {
  constructor() { this.on = {}; this.dataset = {}; this.style = {}; this.kids = []; this.textContent = ''; this.value = ''; this.cls = new Set();
    const c = this.cls;
    this.classList = { add: (x) => c.add(x), remove: (x) => c.delete(x), contains: (x) => c.has(x),
      toggle: (x, on) => { if (on) c.add(x); else c.delete(x); } }; }
  append(...k) { this.kids.push(...k); }
  setAttribute() {} toggleAttribute() {} focus() {}
  querySelector() { return new El(); }
  addEventListener(n, f) { (this.on[n] = this.on[n] || []).push(f); }
  fire(n, e) { for (const f of this.on[n] || []) f(e || {}); }
}
globalThis.HTMLButtonElement = globalThis.HTMLInputElement = class {};
const ids = {};
const $ = (id) => ids[id] || (ids[id] = new El());
const doc = globalThis.document = Object.assign(new El(), { getElementById: $, querySelectorAll: () => [], createElement: () => new El(),
  documentElement: new El() });
globalThis.location = { search: '' };
globalThis.window = globalThis;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const calls = [];
let state = 'running', busy = false;
window.pywebview = { api: {
  info: async () => ({ version: '1', dir: 'C:\\x\\Ellis', need: '1 MB', start_menu: true, log: 'log' }),
  terms: async () => 'terms',
  check: async (p) => { await wait(20); return { ok: true, path: p, mode: 'upgrade', existing_version: '0.9', running: 0, need: '', free: '', drive: 'C:' }; },
  install: async () => { calls.push('install'); if (busy) return { ok: false, error: 'Setup is already running.' }; busy = true; return { ok: true }; },
  progress: async () => ({ state, tasks: [], notes: [] }),
  after_failure: async () => '',
  open_after: async (on) => { calls.push('open ' + on); },
  finish: async (on) => { calls.push('finish ' + on); },
  quit: async () => { calls.push('quit'); },
} };
$('o-launch').checked = true;
"""
RUN = r"""
(async () => {
  await wait(50);
  $('o-accept').checked = true;
  window.__ellisSetup.show('location');
  await wait(50);
  window.__ellisSetup.show('options');
  $('next').onclick(); $('next').onclick();
  await wait(200);
  const out = { twice: calls.slice(), error: $('err-text').textContent };
  state = 'done';
  await wait(700);
  $('o-launch').checked = false; $('o-launch').fire('change');
  calls.push('esc');
  doc.fire('keydown', { key: 'Escape', preventDefault() {} });
  await wait(20);
  out.end = calls.slice(out.twice.length); out.asked = $('ask-text').textContent;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


@unittest.skipUnless(shutil.which('node'), 'needs node')
class Wizard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(T.INST, 'wizard', 'setup.js'), encoding='utf-8') as f:
            js = f.read()
        path = os.path.join(_env.work_dir('wizard-js'), 'run.js')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(PAGE + js + RUN)
        r = subprocess.run([shutil.which('node'), path], capture_output=True, text=True, encoding='utf-8', timeout=60)
        if r.returncode:
            raise AssertionError(r.stderr[-3000:])
        cls.out = json.loads(r.stdout)

    def test_a_double_click_starts_one_install(self):
        self.assertEqual(self.out['twice'], ['install'])
        self.assertEqual(self.out['error'], '')

    def test_esc_on_the_last_page_closes_setup(self):
        self.assertEqual(self.out['asked'], '')
        self.assertEqual(self.out['end'], ['open false', 'esc', 'quit'])


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class LostProgram(T.Scratch):
    def setUp(self):
        super().setUp()
        self.f = T.install(C.default_install_dir())
        with open(os.path.join(self.f, 'Ellis.exe'), encoding='utf-8') as f:
            self.old = f.read()

    def check_old_stays(self, i):
        self.assertFalse(i.run(self.f))
        self.assertIn('disappeared', i.p['error'])
        self.assertFalse(i.placed)
        with open(os.path.join(self.f, 'Ellis.exe'), encoding='utf-8') as f:
            self.assertEqual(f.read(), self.old)
        self.assertEqual(sorted(os.listdir(self.f)), ['Ellis.exe', C.MANIFEST])

    def test_gone_from_the_staging_folder(self):
        i = self.installer()
        real = i._extract

        def extract(dest):
            rels = real(dest)
            os.remove(os.path.join(dest, 'Ellis.exe'))
            return rels
        with mock.patch.object(i, '_extract', extract):
            self.check_old_stays(i)

    def test_gone_as_soon_as_it_is_in_place(self):
        real = os.replace

        def replace(src, dst):
            real(src, dst)
            if C.STAGING in src and os.path.basename(src) == 'Ellis.exe':
                os.remove(dst)
        with mock.patch.object(SETUP.os, 'replace', replace):
            self.check_old_stays(self.installer())


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class LastPage(T.Scratch):
    """run_wizard with a stand-in for the window: `user` is what happens while it is open."""

    def wizard(self, user, was_running=True):
        f = T.install(C.default_install_dir())
        self.running[:] = [C.norm(f)] if was_running else []
        self.launched.clear()
        i, seen = self.installer(), {}

        class Event:
            def __iadd__(self, fn):
                return self

        def create_window(*a, js_api=None, **k):
            seen['api'] = js_api
            return types.SimpleNamespace(events=types.SimpleNamespace(closing=Event(), shown=Event()), destroy=lambda: None)

        def start(**k):
            api = seen['api']
            api.close_running(f)
            with mock.patch.object(SETUP, 'read_terms', lambda: ''), mock.patch.object(SETUP, 'record_rules', lambda how: None):
                self.assertTrue(api.install({'accepted': True, 'dir': f})['ok'])
                api._thread.join(30)
            self.assertEqual(i.p['state'], 'done')
            user(api)
        web = types.ModuleType('webview')
        web.create_window, web.start = create_window, start
        with mock.patch.dict(sys.modules, webview=web), mock.patch.object(C, 'webview2_installed', lambda: True), \
                mock.patch.object(C, 'system_dark', lambda: False), mock.patch.object(C, 'load_page', lambda name: ''):
            SETUP.run_wizard(i)
        return self.launched, [os.path.join(f, 'Ellis.exe')]

    def test_closed_without_finish_starts_the_ellis_it_closed(self):
        got, exe = self.wizard(lambda api: None)
        self.assertEqual(got, exe)

    def test_not_when_the_tick_was_taken_away(self):
        got, _ = self.wizard(lambda api: api.open_after(False))
        self.assertEqual(got, [])

    def test_not_when_none_was_running(self):
        got, _ = self.wizard(lambda api: None, was_running=False)
        self.assertEqual(got, [])

    def test_finish_starts_it_once_or_not_at_all(self):
        got, exe = self.wizard(lambda api: api.finish(True))
        self.assertEqual(got, exe)
        got, _ = self.wizard(lambda api: api.finish(False))
        self.assertEqual(got, [])


if __name__ == '__main__':
    unittest.main()
