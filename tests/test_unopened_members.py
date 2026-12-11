# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""An archive whose files are packed in a way Ellis cannot unpack. Found on a game's texture pack (a zip of 48
pictures packed with a newer method): each picture added its own "could not open" points, and the pack was rated
Very high risk for nothing but that. What was not checked is said once; it is a risk only when it hides programs."""
import io
import os
import unittest
import zipfile

from tests import _env
import engine as E


def zip_unknown_method(names):
    """A zip whose entries claim compression method 93, which Python's zipfile cannot unpack. Harmless bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as z:
        for n in names:
            z.writestr(n, b'just some bytes ' * 20)
    b = bytearray(buf.getvalue())
    for sig, off in ((b'PK\x03\x04', 8), (b'PK\x01\x02', 10)):
        i = b.find(sig)
        while i >= 0:
            b[i + off:i + off + 2] = (93).to_bytes(2, 'little')
            i = b.find(sig, i + 4)
    return bytes(b)


class UnopenedMembers(unittest.TestCase):
    def scan(self, name, names):
        d = _env.work_dir('unopened')
        p = os.path.join(d, name)
        with open(p, 'wb') as f:
            f.write(zip_unknown_method(names))
        return E.finalize(E.analyze_file(p))

    def test_a_pack_of_pictures_that_cannot_be_unpacked_is_not_rated_risky(self):
        r = self.scan('Assets.zip', [f'Textures/icon{i}.png' for i in range(48)] + ['textures.info'])
        self.assertEqual(r['level'], 'low', r['reasons'])
        self.assertTrue(r.get('incomplete'))
        self.assertEqual(r['verdict'], 'Could not fully scan')
        notes = [t for p, t, h in r['reasons'] if 'could not open' in t]
        self.assertEqual(len(notes), 1, notes)
        self.assertIn('and 48 more', notes[0])

    def test_programs_that_cannot_be_unpacked_are_a_reason_for_care(self):
        r = self.scan('invoice.zip', ['invoice.exe', 'readme.txt'])
        self.assertIn(r['level'], ('medium', 'high'), r['reasons'])
        self.assertTrue(r.get('incomplete'))
        self.assertTrue(any('cannot unpack' in t and '1 program' in t for p, t, h in r['reasons']), r['reasons'])

    def test_one_unopenable_file_reads_as_before(self):
        r = self.scan('one.zip', ['notes.txt'])
        self.assertEqual(r['level'], 'low')
        self.assertTrue(any(t.startswith('could not open "notes.txt" inside') and 'more' not in t
                            for p, t, h in r['reasons']), r['reasons'])


if __name__ == '__main__':
    unittest.main()
