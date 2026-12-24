# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The web window (ui/app.js): past real-time events are rows of their own, a confirm sheet that replaces another keeps
its own answer, and the sidebar never says protection is on once Ellis has stopped answering. The real functions are
taken out of app.js and run in node with a small stand-in for the page."""
import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def piece(start):
    """One top-level function, class or variable of app.js, from the line that starts with `start`."""
    js = read('ui', 'app.js')
    i = js.index('\n' + start) + 1
    line = js[i:js.index('\n', i)]
    if line.endswith(';') or line.endswith('}'):
        return line + '\n'
    return js[i:js.index('\n}', i) + 2] + ';\n'


PAGE = r"""
class El {
  constructor(tag) { this.tag = tag; this.kids = []; this.on = {}; this.dataset = {}; this.attrs = {}; this.style = {};
    this.className = ''; this._t = ''; this.scrollTop = 0; this.clientHeight = 600;
    const c = this.cls = new Set();
    this.classList = { add: (x) => c.add(x), remove: (x) => c.delete(x), contains: (x) => c.has(x),
      toggle: (x, on) => { if (on) c.add(x); else c.delete(x); } }; }
  get children() { return this.kids; }
  get textContent() { return this._t + this.kids.map((k) => (k instanceof El ? k.textContent : String(k))).join(''); }
  set textContent(v) { this._t = String(v); this.kids = []; }
  append(...k) { this.kids.push(...k); }
  replaceChildren(...k) { this._t = ''; this.kids = k; }
  setAttribute(k, v) { this.attrs[k] = v; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(n, f, o) { (this.on[n] = this.on[n] || []).push({ f, once: !!(o && o.once) }); }
  removeEventListener(n, f) { this.on[n] = (this.on[n] || []).filter((x) => x.f !== f); }
  fire(n, e) { for (const x of (this.on[n] || []).slice()) { if (x.once) this.removeEventListener(n, x.f); x.f(e || {}); } }
  querySelector(s) { return this.parts ? this.parts[s] : null; }
  focus() {}
  all(tag, out = []) { for (const k of this.kids) if (k instanceof El) { if (k.tag === tag) out.push(k); k.all(tag, out); } return out; }
}
const ids = {};
const $ = (id) => ids[id] || (ids[id] = new El(id));
function h(tag, props, ...kids) {
  const el = new El(tag);
  for (const k in props || {}) {
    const v = props[k];
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v); else el.setAttribute(k, v);
  }
  el.append(...kids.flat(3).filter((c) => c != null && c !== false));
  return el;
}
const window = {}, document = { getElementById: () => null };
const requestAnimationFrame = () => 1;
const later = (f) => setTimeout(f, 0);
const out = {};
"""

EVENTS = r"""
const S = { events: [], state: {} }, G = {}, RT_OPTS = [], notices = [], asked = [];
const mark = () => {}, notice = (l, t) => notices.push(t), stage = () => {}, setRealtime = () => {}, exportHistory = () => {};
const exportSettings = () => {}, importSettings = () => {}, focusDetail = () => {}, showInFolder = () => {};
const fmtTime = String, fmtWhen = String, riskEl = (l) => h('i'), copyBtn = (t) => h('button', null, t);
const reportBlock = () => null, allowFlow = () => {}, num = String, plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');
const rank = (l) => ({ critical: 5, high: 4, medium: 3 }[l] || 0);
const baseOf = (p) => p.split('\\').pop(), isFilePath = (p) => /^[a-z]:\\/i.test(p || '');
const quarantineFlow = (items) => { if (items.length) asked.push(items.map((e) => e.path)); };
const call = async () => [1, 2, 3].map((n) => ({ time: 't' + n, level: 'high', title: 'past ' + n, detail: '',
  path: 'C:\\x\\p' + n + '.txt', source: 'real-time', result_id: null, past: true }));
const click = (title, ctrl) => {
  const i = G.rt.view.findIndex((e) => e.title === title);
  G.rt.onMouse({ button: 0, ctrlKey: !!ctrl, target: { closest: () => ({ dataset: { i } }) } });
};
const names = () => G.rt.selected().map((e) => e.title);
const buttons = () => $('rt-detail').all('button').map((b) => b.textContent);
(async () => {
  setupRealtime();
  await loadHistory();
  S.events.push({ id: 'e1', _seq: 1, level: 'high', title: 'live 1', path: 'C:\\x\\l1.txt' });
  G.rt.setRows(S.events);
  click('past 2');
  out.one = names(); out.text = $('rt-detail').textContent; out.pastButtons = buttons();
  G.rt.setRows(S.events.slice());
  out.kept = names(); out.cur = (G.rt.current() || {}).title;
  G.rt.o.onDelete(G.rt.selected());
  out.pastAsked = asked.slice(); out.pastNotices = notices.length;
  click('live 1', true);
  out.two = names();
  G.rt.o.onDelete(G.rt.selected());
  out.mixedAsked = asked.slice(); out.mixedNotices = notices.length;
  G.rt.o.onDelete(G.rt.selected().filter((e) => !e.past));
  out.liveNotices = notices.length;
  click('live 1');
  out.live = names(); out.liveButtons = buttons();
  console.log(JSON.stringify(out));
})();
"""

SHEETS = r"""
// As in the HTML standard: close() ends the dialog at once and sends its close event as a later task.
const dlg = $('sheet');
dlg.open = false; dlg.returnValue = '';
dlg.close = (v) => { if (!dlg.open) return; dlg.open = false; if (v !== undefined) dlg.returnValue = v; later(() => dlg.fire('close')); };
dlg.showModal = () => { if (dlg.open) throw new Error('already open'); dlg.open = true; };
const ask = (title, into) => confirmSheet({ title }).then((v) => { out[into] = v; });
const wait = () => new Promise((r) => setTimeout(r, 15));
(async () => {
  ask('a', 'a'); ask('b', 'b');
  await wait();
  out.whileOpen = { a: out.a, b: out.b === undefined ? 'waiting' : out.b, open: dlg.open };
  dlg.close('ok'); await wait();
  ask('c', 'c'); dlg.close('cancel'); await wait();
  ask('d', 'd'); dlg.close('ok'); await wait();
  // answered with OK, and another sheet opens before the browser has sent the close event
  ask('e', 'e'); dlg.close('ok'); ask('f', 'f'); await wait();
  out.fOpen = dlg.open && out.f === undefined;
  dlg.close(); await wait();
  // three in a row, the last one answered at once
  ask('g', 'g'); ask('i', 'i'); ask('j', 'j'); dlg.close('ok'); await wait();
  out.left = (dlg.on.close || []).length;
  console.log(JSON.stringify(out));
})();
"""

SIDE = r"""
const S = { state: { realtime_on: true, version: '1', protection: { state: 'protected', problems: [] } }, lost: false };
const B = { say: '', sayKey: '', lastProgSay: 0 }, mark = () => {};
$('side-watch').parts = { '.sq': new El('i'), span: new El('span') };
const look = () => { renderSide(); const p = $('side-watch').parts;
  return { cls: p['.sq'].className.split(' '), text: p.span.textContent, tip: $('side-watch').title, akari: B.say }; };
out.on = look();
S.lost = true; out.lost = look();
S.state.quiet = true; out.lostQuiet = look();
S.state.quiet = false; heard(); out.back = look();
S.state.realtime_on = false; out.off = look();
S.lost = true; out.offLost = look();
console.log(JSON.stringify(out));
"""


def run(names, script):
    code = PAGE + ''.join(piece(n) for n in names) + script
    r = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, encoding='utf-8', timeout=60)
    if r.returncode or not r.stdout.strip():
        raise AssertionError('node: ' + r.stderr[-2000:])
    return json.loads(r.stdout)


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class PastEvents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        names = ['const collator', 'let gridN', 'class Grid', 'function setupRealtime()',
                 'async function loadHistory()', 'function rtDetail(sel)', 'const PAST_EVENT', 'function quarantineEvents(sel)',
                 'const hasFile']
        cls.r = run(names, EVENTS)

    def test_one_click_selects_one_past_event(self):
        self.assertEqual(self.r['one'], ['past 2'])
        self.assertIn('p2.txt', self.r['text'])
        self.assertNotIn('selected', self.r['text'])

    def test_the_selection_survives_a_redraw(self):
        self.assertEqual((self.r['kept'], self.r['cur']), (['past 2'], 'past 2'))

    def test_a_past_and_a_live_event_can_be_selected_together(self):
        self.assertEqual(sorted(self.r['two']), ['live 1', 'past 2'])

    def test_quarantine_is_only_offered_for_events_ellis_still_knows(self):
        self.assertNotIn('Quarantine the file', self.r['pastButtons'])
        self.assertIn('Show in folder', self.r['pastButtons'])
        self.assertEqual(self.r['live'], ['live 1'])
        self.assertIn('Quarantine the file', self.r['liveButtons'])

    def test_delete_leaves_past_events_out_and_says_so(self):
        self.assertEqual(self.r['pastAsked'], [])
        self.assertEqual(self.r['pastNotices'], 1)
        self.assertEqual(self.r['mixedAsked'], [['C:\\x\\l1.txt']])
        self.assertEqual((self.r['mixedNotices'], self.r['liveNotices']), (2, 2))   # said again for a mixed choice, not for a live one


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class ConfirmSheets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        names = ['function confirmSheet(']
        if re.search(r'^let sheetAnswer\b', read('ui', 'app.js'), re.M):
            names.insert(0, 'let sheetAnswer')
        cls.r = run(names, SHEETS)

    def test_the_second_sheet_waits_for_its_own_answer(self):
        self.assertEqual(self.r['whileOpen'], {'a': False, 'b': 'waiting', 'open': True})
        self.assertIs(self.r['b'], True)

    def test_ordinary_answers(self):
        self.assertEqual((self.r['c'], self.r['d']), (False, True))

    def test_an_answer_already_given_is_not_lost(self):
        self.assertEqual((self.r['e'], self.r['fOpen'], self.r['f']), (True, True, False))

    def test_several_replaced_in_a_row(self):
        self.assertEqual((self.r['g'], self.r['i'], self.r['j']), (False, False, True))
        self.assertEqual(self.r['left'], 0)


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class SidebarWhenLost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run(['function heard()', 'function protectionOf(st)', 'function renderSide()', 'function buddySay(',
                     'function buddyIdleSay()'], SIDE)

    def test_lost_is_never_shown_as_on_or_off(self):
        for k in ('lost', 'lostQuiet', 'offLost'):
            with self.subTest(k):
                self.assertEqual(self.r[k]['text'], 'Ellis is not answering')
                self.assertEqual(self.r[k]['akari'], 'Ellis is not answering')
                self.assertNotIn('on', self.r[k]['cls'])
                self.assertNotIn('off', self.r[k]['cls'])
                self.assertIn('out of date', self.r[k]['tip'])

    def test_it_recovers_and_the_usual_lines_stay(self):
        for k in ('on', 'back'):
            self.assertEqual((self.r[k]['text'], self.r[k]['akari']), ('Real-time protection on', 'Watching your downloads'))
            self.assertIn('on', self.r[k]['cls'])
        self.assertEqual((self.r['off']['text'], self.r['off']['akari']), ('Real-time protection off', 'Real-time protection is off'))
        self.assertIn('off', self.r['off']['cls'])


class NativePastEvents(unittest.TestCase):
    def test_delete_leaves_past_events_out(self):
        cs = read('native', 'EllisNative', 'Views', 'RealtimeView.cs')
        self.assertTrue('_grid.OnDelete = DeleteEvents;' in cs, 'past events must be left out')
        body = cs[cs.index('void DeleteEvents('):]
        body = body[:body.index('\n    }')]
        self.assertIn('CanQuarantine(sel)', body)
        rule = cs[cs.index(' CanQuarantine(IEnumerable'):]
        self.assertRegex(rule[:rule.index('\n    }')], r'!J\.Bool\(e, "past"\)')


if __name__ == '__main__':
    unittest.main()
