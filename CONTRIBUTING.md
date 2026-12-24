# Contributing to Ellis

Thanks for helping. Bug reports, wrong-detection reports, fixes and new detection rules are all welcome.

- Found a security problem? Don't open an issue. Follow [SECURITY.md](SECURITY.md).
- Ellis rated a file wrongly? Use the **Wrong detection** issue form. [DETECTIONS.md](DETECTIONS.md) explains how ratings work.
- Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Your contribution and its licence

Ellis is licensed under the GNU General Public License, version 3 or later (GPL-3.0-or-later). When you contribute:
- **Same licence in and out.** Your contribution is licensed under GPL-3.0-or-later with the [additional permission](licenses/Ellis-additional-permission.txt) for the Microsoft files Ellis is built with, the same as the rest of Ellis. You keep the copyright in your work. There is no separate contributor licence agreement, and nobody can later move your work to a closed licence.
- **Sign off every commit** to certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/). In short, you certify that you wrote the change, or otherwise have the right to submit it under the project's licence. Add the line with `git commit -s`:

  ```
  Signed-off-by: Your Name or Handle <an address you can be reached at>
  ```

  A GitHub `noreply` address is fine, and keeps your real email address out of the project's history, which is public and permanent. To use it: turn on **Keep my email addresses private** in GitHub's email settings, then set the address it shows you with `git config user.email "ID+name@users.noreply.github.com"`. Pull requests whose commits aren't signed off can't be merged: a check on every pull request looks for the sign-off.
- **The same warranty disclaimer applies.** Your contribution is provided "as is", without warranty, under the same terms as the rest of Ellis (GPL sections 15 and 16, and [TERMS.md](TERMS.md)).

## What not to submit

- **Anything that hides Ellis or watches people.** No hidden mode, no way to read a computer's log from somewhere else, and no recording of keys, screens or network contents. Ellis protects the person at the computer; it is not a tool to watch them, and laws on surveillance devices forbid that in many places.
- **Code or rules you don't have the right to share.** Don't paste code, YARA rules, signatures or threat lists from other projects or vendors unless their licence is compatible with the GPL-3.0-or-later. If it is compatible, say where they came from in the pull request, and add their licence to `LICENSES.txt`. Rule sets with "non-commercial" or "no redistribution" terms are not compatible.
- **Live malware.** Never add real malware, droppers, exploit code or "test" samples that can harm a computer, not even zipped or password-protected. Test files must be harmless text or stubs that only look like the real thing to the scanner. Rules, markers and test files are in this project for detection and testing only. Refer to real samples by hash.
- **Secrets and personal data.** No API keys, Auth-Keys, tokens, passwords, or file paths and user names from your own computer.
- **Accusations.** Detection reasons describe what a file does ("downloads and runs code from the internet"). They never call a named company, product or person malicious. See [DETECTIONS.md](DETECTIONS.md).
- **New network connections or telemetry** without discussing them in an issue first. Ellis sends nothing about files unless the user turns it on, and then only hashes and the user's own keys. Anything that changes that needs [PRIVACY.md](PRIVACY.md) updated in the same pull request.

## AI-assisted contributions

You may use AI tools. The sign-off still means you have reviewed the change, you understand it, and you have the right to submit it. Don't submit generated code that reproduces someone else's copyrighted code.

## Making a change

1. Keep changes small and focused, one topic per pull request.
2. Run the self-test: `python -c "import selftest; selftest.run()"`. It writes harmless files that look like malware, so your antivirus may react to them. It is not part of the installed app.
   Scanners, Ellis included, also rate some source files as dangerous (`engine.py`, `yara_rules/ellis.yar` and many files in `tests/`), because they hold the detection rules and harmless samples. Don't let them quarantine those files.
3. Describe what changed and why, and how you tested it.
4. User-visible changes go in [CHANGELOG.md](CHANGELOG.md).

New source files start with these two lines (as a comment in that file's language):

```
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Riza Karlsen
```
