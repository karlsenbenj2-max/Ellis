# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the user is told about a command line (syscheck.check_process): what it does and not only that it is suspicious, once a day
for the same one, without its passwords, and the part where the harm is. How a secret, that part and the wording are found is tested
with coderules.py: here these functions are replaced. Nothing is run; the command lines are only rated as text."""
import base64
import os
import unittest
from unittest import mock

from tests import _env                              # noqa: F401  (first: the scratch data folder)
import coderules as C
import elevate as V
import engine as E
import syscheck as S

PS = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
TOOL = {'pid': 4000, 'name': 'tool.exe', 'path': r'C:\Users\me\AppData\Local\tool\tool.exe', 'signer': 'Example Tools, Inc.'}
TASK = 'Register-Scheduled' + 'Task -TaskName x -Action $a'
ACT = 'starts itself again, as this test says'
QUIET = '# nothing but a remark that is long enough\n' * 30                    # encoded: Ellis finds no harm in it, but cannot judge


def enc(text, opts='-NoProfile'):
    return f'{PS} {opts} -EncodedCommand ' + base64.b64encode(text.encode('utf-16-le')).decode()


def rate(r, cmd):
    """Made-up reasons in place of the rules: act-25 in the line is worth 25 points."""
    for word in cmd.split():
        if word.startswith('act-'):
            r['reasons'].append((int(word[4:]), ACT + ' ' + word, False))


def check(cmd, who=TOOL, name='powershell.exe', parent=None, **facts):
    p = {'pid': 4242, 'ppid': 4000, 'name': name, 'cmd': cmd, 'path': PS, 'vars': {}, **facts}
    with mock.patch.object(S, 'launcher', return_value=(who, 'tool.exe -> powershell.exe')), mock.patch.object(V, 'own_child', return_value=False):
        return S.check_process(p, {4242: p, **({4000: {'name': parent}} if parent else {})})


class Telling(unittest.TestCase):
    def made_up(self):
        """Only the made-up reasons count from here on."""
        for a, b, f in ((E, 'analyze_command', rate), (C, 'add_signs', lambda r, *t: None), (C, 'once', lambda r: None)):
            m = mock.patch.object(a, b, side_effect=f)
            m.start()
            self.addCleanup(m.stop)

    def test_a_medium_command_says_what_it_does(self):
        self.made_up()
        with mock.patch.object(C, 'phrase', side_effect=lambda x: f'<{x}>'):
            f, = check('powershell -c act-12 act-25 act-1')
        self.assertEqual((f['level'], f['title'], f['harm']), ('medium', f'powershell.exe was started with a command that <{ACT} act-25>', True))
        form = sorted(C.FORM)[0]
        with mock.patch.object(E, 'analyze_command', side_effect=lambda r, cmd: r['reasons'].extend([(15, form, False), (12, ACT, False)])):
            f, = check('powershell -c x')
        self.assertEqual(f['title'], f'powershell.exe was started with a command that {C.phrase(ACT)}', 'that it is hidden says nothing')

    def test_a_medium_command_is_one_a_day(self):
        self.made_up()
        with mock.patch.object(S.time, 'strftime', return_value='2026-05-01'):
            one, same = (check('powershell -c act-25')[0]['kind'] for _ in range(2))
            other = {check('powershell -c act-26')[0]['kind'], check('powershell -c act-25', who=dict(TOOL, path=r'C:\b\b.exe'))[0]['kind']}
            runs = 'powershell -c act-25 ; i' + 'ex $env:X'             # the code is in a variable: each one is another command
            held = {check(runs, vars={'x': x * 20})[0]['kind'] for x in 'ab'}
        with mock.patch.object(S.time, 'strftime', return_value='2026-05-02'):
            next_day = check('powershell -c act-25')[0]['kind']
        self.assertTrue(one)
        self.assertEqual(one, same)
        self.assertEqual(len({one, next_day} | other | held), 6)
        self.assertNotIn('aaaa', ''.join(held))

    def test_a_high_command_is_told_every_time(self):
        self.made_up()
        f, = check('powershell -c act-60')
        self.assertEqual((f['level'], f['kind'], f['harm']), ('high', '', True))
        self.assertIn('is running a suspicious command', f['title'])

    def test_harm_is_told_apart_from_what_nobody_can_judge(self):
        f, = check(enc(QUIET))
        self.assertEqual((f['level'], f['harm'], bool(f['kind'])), ('medium', False, True))
        self.assertIn('with an encoded command', f['title'])
        f, = check(f'{PS} -w hidden -c "{TASK}"')
        self.assertEqual((f['level'], f['harm'], bool(f['kind'])), ('medium', True, True))

    def test_a_launcher_the_user_trusts_is_told_as_before(self):
        self.made_up()
        with mock.patch.object(S, 'trusted_launcher', return_value=True):
            f, = check('powershell -c act-25')
        self.assertEqual((f['level'], f['kind']), ('info', ''))
        self.assertIn('a launcher you trust', f['title'])

    def test_one_act_counts_once(self):
        """coderules.once takes out what is there twice before the points are added up."""
        self.made_up()
        C.once.side_effect = lambda r: r['reasons'].__delitem__(slice(1, None))
        self.assertEqual(check('powershell -c act-25 act-25')[0]['level'], 'medium')
        C.once.side_effect = None
        self.assertEqual(check('powershell -c act-25 act-25')[0]['level'], 'high')


class Shown(unittest.TestCase):
    """hide_secrets takes out a made-up password here, and excerpt says what it was asked for."""
    def setUp(self):
        for name, f in (('hide_secrets', lambda x: x.replace('pw-1234', '(hidden)')), ('excerpt', lambda x, most=1500: f'<{most}:{x[-most:]}>')):
            m = mock.patch.object(C, name, side_effect=f)
            m.start()
            self.addCleanup(m.stop)

    def test_the_command(self):
        cmd = f'{PS} -w hidden -c "Connect-It -Key pw-1234; {TASK}"'
        f, = check(cmd)
        self.assertIn(f'Command: <800:{cmd.replace("pw-1234", "(hidden)")}>', f['detail'])
        self.assertNotIn('pw-1234', f['detail'] + f['title'])
        self.assertIn('pw-1234', f['what'], 'two commands that differ only in the secret are two')
        kinds = {check(cmd.replace('1234', x))[0]['kind'] for x in ('1', '2')}
        self.assertEqual(len(kinds), 2)

    def test_the_rating_sees_the_original(self):
        seen = []
        with mock.patch.object(E, 'analyze_command', side_effect=lambda r, cmd: (seen.append(cmd), rate(r, cmd))):
            check('powershell -c act-25 pw-1234')
        self.assertIn('pw-1234', seen[0])

    def test_what_an_encoded_command_says(self):
        text = QUIET + 'Connect-It -Key pw-1234'
        f, = check(enc(text))
        self.assertIn(f'What it says ({len(text)} letters): <1500:', f['detail'])
        self.assertIn('Connect-It -Key (hidden)>', f['detail'])
        self.assertIn('Command: <300:', f['detail'])
        self.assertNotIn('pw-1234', f['detail'])

    def test_what_a_document_started(self):
        cmd = 'powershell -c Get-Date -Key pw-1234 ' + 'x' * 600
        f = next(f for f in check(cmd, parent='WINWORD.EXE') if 'WINWORD' in f['title'])
        self.assertIn('<500:' + 'x' * 500 + '>', f['detail'])
        self.assertEqual(f['what'], cmd)
        self.assertNotIn('pw-1234', f['detail'])


if __name__ == '__main__':
    unittest.main()
