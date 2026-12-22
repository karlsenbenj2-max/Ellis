# Ellis

[![Latest release](https://img.shields.io/github/v/release/karlsenbenj2-max/Ellis)](../../releases/latest) [![Downloads](https://img.shields.io/github/downloads/karlsenbenj2-max/Ellis/total)](../../releases) [![Licence: GPL-3.0-or-later](https://img.shields.io/badge/licence-GPL--3.0--or--later-blue)](LICENSE) ![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6) [![Linux and macOS: ellis-scan](https://img.shields.io/badge/Linux%20%7C%20macOS-ellis--scan-555)](#linux-and-macos-ellis-scan)

**A second opinion for your Windows PC.**

Ellis is a free, open-source security scanner for Windows 10 and 11. It looks through your files and your Windows settings, and when something looks wrong it tells you, in plain words, what it found and why. No account, no ads, no telemetry.

It works alongside Microsoft Defender, not instead of it. **Microsoft Defender remains your antivirus**; Ellis is the friend who double-checks and explains. Akari, at her laptop in the corner, keeps watch and reacts to what Ellis is doing.

![Scan results in Ellis: each flagged file has a risk level, a score and the reasons behind it](docs/screenshots/results.png)

<sub>Screenshots use the built-in demo with made-up files. Nothing on a real PC is shown.</sub>

### Why Ellis?

- **It shows its working.** Every rating lists the reasons behind it, with the points each one adds, so you can make up your own mind.
- **It looks where trouble hides.** Not just files: start-up entries, scheduled tasks, services, drivers, browser extensions, and traces of the copy-and-paste "ClickFix" trick.
- **It stays out of your way.** Scans run at low priority and pause while you type.
- **Your files stay on your PC.** Online look-ups are off until you turn them on, and then send only fingerprints.
- **It's yours to check.** All the code and every detection rule are public, under the GPL.

## Download

### [⬇ Download Ellis for Windows](../../releases/latest/download/Ellis-Setup.exe)

For Windows 10 and 11, 64-bit. Download it, double-click it, and follow the steps.

On Linux or macOS? There's a command-line file checker, [ellis-scan](#linux-and-macos-ellis-scan).

The green **Code** button on this page downloads the source code, not the app. To get the app, use the link above or the [Releases](../../releases/latest) page.

> **By downloading, installing or using Ellis you agree to these rules and the full [terms of use and disclaimer](TERMS.md):**
>
> 1. Ellis is free and comes with no warranty. It is given "as is".
> 2. You use Ellis at your own risk. To the extent the law allows, the authors are not responsible for any damage to your device, loss of data or other loss that comes from using it.
> 3. You are responsible for the choices you make in Ellis, such as what you quarantine, delete, stop or change, and for keeping backups of anything that matters to you.
> 4. You use Ellis only on computers you own or are allowed to manage.
> 5. Ratings are automated opinions and can be wrong. Ellis does not replace your antivirus: keep it switched on.
> 6. If you turn on online checks, you follow the terms of those services.
> 7. You use Ellis lawfully: not to harm other people or their computers, and not where export or sanctions laws forbid it.
> 8. Nothing in these rules takes away rights you have under consumer law that cannot be excluded, or under the GPL licence.
> 9. The full Terms of Use (TERMS) apply. By agreeing, you confirm you have read them.
>
> Ratings are explained in [DETECTIONS](DETECTIONS.md). Setup, the app and ellis-scan all ask "Do you agree to these rules?" before they start.

This repository contains no live malware or working exploits. Detection rules and test files are harmless text written to recognise threats. Some antivirus products may flag rule files because they contain strings that describe malware. Ellis is for defensive use on computers you own or manage.

## What it does

- **Scans files and folders** (Downloads, Desktop, start-up folders, or anything you pick) and rates each one, with the reasons.
- **Full scan goes by content**: on every drive it checks the file types malware uses, and also any program or shortcut saved under another ending, such as `photo.jpg`.
- **Checks Windows**: weak security settings, start-up entries, services, scheduled tasks, drivers, browser extensions and browser policies, plus traces of "ClickFix" copy-and-paste attacks.
- **Real-time alerts (optional)**: watches the folders you choose and warns when something new and risky appears, including on USB sticks and SD cards.
- **Aegis learned check**: a small model built into Ellis compares each program's structure with millions of known clean and malicious programs. It runs offline, adds a reason with its points, and never acts on its own. Details and measured error rates are in [DETECTIONS.md](DETECTIONS.md#aegis-learned-check).
- **Quarantine**: moves a suspicious file somewhere it can't run. You can restore it later. Without asking first, Ellis only quarantines files that are Critical *and* match known malware (a threat list, Microsoft Defender, an online look-up or a documented malware family), in a folder your account can write to. The exact rule is in [DETECTIONS.md](DETECTIONS.md#what-ellis-does-with-a-rating).
- **Daily and weekly checks**: one button runs your chosen scans and checks, and Home keeps a streak.
- **Threat lists**: uses the free abuse.ch MalwareBazaar, URLhaus and ThreatFox lists, with your own free Auth-Key, and names the malware family when the list does.
- **Ransomware watch**: warns when many of your documents or photos are encrypted, renamed with a new ending, or joined by ransom notes, all at once or little by little over a day, also when only a part of each file is damaged. It warns only; keep backups or OneDrive version history to get files back.
- **Gatekeeper (on by default; Settings can set it to Watch only or Off)**: pauses a program that starts from your own folders while it is scanned. One rated High risk stays paused and Ellis asks you, showing its reasons and saying plainly that it could be completely wrong: **Allow** (asked twice) lets it carry on, **Block** closes it and stops the file from being started. Blocked programs are listed on their own page, next to Quarantine, with the reasons and an Unblock button. It needs no administrator rights and never touches Windows, installed programs or signed programs. It notices a program a moment after it starts, so it is a pause shortly after launch, not a block before it.
- **Rewind (trial, off until you turn it on)**: keeps earlier versions of the files in Documents, Desktop and Pictures in Ellis's own folder on your PC, stops saving when the ransomware watch raises an alarm, and puts the earlier versions back when you ask. It is new and is not a backup: the copies are on the same disk as the files.
- **Harden Windows (optional)**: applies recommended Windows security settings only when you click Apply. It asks for administrator permission and saves your previous settings first, so Undo puts them back. A setting that is already stricter than what Ellis would set is left alone. Two things Undo leaves as they are: SMBv1 and PowerShell 2.0 stay removed, and the firewall, User Account Control and Defender's block at first sight, behaviour monitoring, download scanning and script scanning are never switched off, even if they were off before (you can do that yourself in Windows).
- **Tools**: check a link without opening it, start a Microsoft Defender Offline scan, and see recommended add-ons from their official stores.
- **Updates**: Settings > Updates checks the official GitHub releases, and **Update now** installs a newer version after checking its SHA-256 against the release's `SHA256.txt`. That shows the download is the file in the official release; Ellis is not code-signed, so it cannot show who published the release. Automatic daily checks are off until you turn them on.
- **Guards its own choices**: before Ellis restores or allows a file rated High or Critical (or one whose rating is not known), or switches a protection off, Windows asks once more in a box outside the app. Ellis also notices when its allow list, settings or list of clean files were changed by something other than Ellis, and stops trusting the changed list. This catches hand edits and simple scripts; a program built to attack Ellis under your account can still get past it.
- **Light on your PC**: scans run at low priority, pause while you type, and skip files that haven't changed since they were found clean.

## Screenshots

| Home | System check |
|---|---|
| ![Home: protection status, security score and what needs attention](docs/screenshots/overview.png) | ![System check: start-up items, browser extensions, drivers and settings, each with a risk level](docs/screenshots/check.png) |
| **Real-time protection** | **Harden Windows** |
| ![Real-time protection: what it watches, and the event log](docs/screenshots/realtime.png) | ![Harden Windows: recommended Windows security settings, applied only when you click Apply](docs/screenshots/harden.png) |

## Installing

1. Download **[Ellis-Setup.exe](../../releases/latest/download/Ellis-Setup.exe)** from the latest release. Each release also has the same installer with its version in the name, and a `SHA256.txt`. All three are built and tested by GitHub Actions from the code at that release's tag.
2. **Check the download (recommended).** Open PowerShell in the download folder and run:
   ```powershell
   Get-FileHash .\Ellis-Setup.exe
   ```
   The hash must exactly match the one in `SHA256.txt` and on the release page. If it doesn't, delete the file and don't run it.

   With the [GitHub CLI](https://cli.github.com/) you can also check that GitHub Actions built it from this repository:
   `gh attestation verify .\Ellis-Setup.exe --repo karlsenbenj2-max/Ellis`
3. Double-click the installer. Ellis isn't code-signed yet, so Windows SmartScreen will probably say "Windows protected your PC". If you choose to continue, click **More info**, then **Run anyway**. Continuing is your decision; see the [terms of use](TERMS.md). Some antivirus products distrust any unsigned program packaged with PyInstaller, and may warn about it.
4. Setup asks "Do you agree to these rules?", shows the full terms of use, and installs only after you agree. It installs Ellis for your Windows account only, in `%LOCALAPPDATA%\Programs\Ellis`, and doesn't need administrator rights. Ellis opens when it's done.

For scripted installs: `Ellis-Setup.exe --silent --accept-terms`. The `--accept-terms` flag states that whoever runs it has read and accepted the terms of use; without it, a silent install does nothing.

To uninstall, go to **Settings > Apps > Installed apps > Ellis > Uninstall** (on Windows 10: **Settings > Apps > Apps & features > Ellis > Uninstall**). You choose whether to keep your settings and quarantine, and whether to undo any Windows hardening.

## Linux and macOS: ellis-scan

The full app is for Windows. On Linux and macOS there is **ellis-scan**, a command-line file checker that uses the same checks. It rates files for Windows threats, such as downloads, a USB stick or a shared folder, before they reach a Windows PC. It works offline: nothing leaves your computer, and it never changes, moves or deletes a file.

1. From the [latest release](../../releases/latest), download `ellis-scan-<version>-linux-x86_64.tar.gz` (Linux on x86_64) or `ellis-scan-<version>-macos-arm64.tar.gz` (Macs with Apple silicon). Check its SHA-256 against `SHA256.txt` with `sha256sum` (Linux) or `shasum -a 256` (macOS).
2. Unpack it: `tar -xzf ellis-scan-*.tar.gz`
3. Go into the folder it made, then run it: `cd ellis-scan-*/` and then `./ellis-scan ~/Downloads`. The first time, it shows the rules and asks whether you agree. For scripts, add `--accept-terms` to agree without a prompt.

**macOS:** ellis-scan isn't signed by Apple, so macOS will probably refuse to open it the first time. If you choose to continue, open **System Settings > Privacy & Security**, choose **Allow Anyway** for ellis-scan, and run it again. Or, in Terminal, `xattr -d com.apple.quarantine ./ellis-scan`. As with Windows SmartScreen, continuing is your decision.

**Linux:** to look inside 7z, RAR and CAB archives, ellis-scan needs `bsdtar` (on Debian and Ubuntu: `sudo apt install libarchive-tools`). Without it those archives are still flagged, but their contents aren't checked. macOS includes it.

`--check-update` tells you if a newer version is out (it changes nothing). `--json` prints one line per file, and `--all` lists Low files too. Exit codes: 0 means nothing was rated Medium or above, 1 means something was, 2 means an error, 3 means the rules weren't agreed, and 4 means nothing was rated Medium or above but some files or folders could not be fully checked (they are listed). From source, with Python 3.13 or later: `python3 ellis_scan.py <files or folders>`. The source version works without YARA; install `yara-python` to add the YARA rules.

## Privacy

Ellis has no account, no telemetry and no advertising, and it never uploads your files. Online look-ups and threat-list updates are **off** until you turn them on. When they're on, only file fingerprints (hashes) are sent. See [PRIVACY.md](PRIVACY.md) for exactly what goes where.

## Online services

All optional. Ellis isn't affiliated with any of these services, and each has its own terms. By adding your own key you agree to that service's terms.

| Service | Used for | Terms |
|---|---|---|
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | recognising known-good files | free, best effort |
| [Team Cymru Malware Hash Registry](https://www.team-cymru.com/mhr) | known-malware check (MD5, over DNS) | free for non-commercial use |
| [VirusTotal](https://www.virustotal.com/) | antivirus-engine verdicts (your own API key) | [public API: non-commercial use only](https://docs.virustotal.com/docs/terms-of-service) |
| [GitHub](https://github.com/) releases | checking for and downloading Ellis updates (only when you ask, or turn on automatic checks) | [GitHub terms](https://docs.github.com/site-policy/github-terms/github-terms-of-service) |
| [abuse.ch](https://abuse.ch/) MalwareBazaar, URLhaus and ThreatFox | threat lists and known-malware check (your own Auth-Key) | [abuse.ch terms](https://abuse.ch/terms-of-use/) |

Because the free tiers above are for non-commercial use, Ellis is free software with no paid edition. If you build a commercial product from Ellis, the free service tiers it uses won't cover you.

Known-good file data comes from [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/), shared under a Creative Commons Attribution licence.

## Building from source

Since 1.7.0 Ellis is a native Windows program: the window is C# (WPF on .NET 8) and the scanning engine is Python, packed inside it. You need Windows 10 or 11, Python 3.13 and the .NET 8 SDK. Install the exact build tools, then build:

```powershell
py -3.13 -m pip install --require-hashes -r requirements-build.txt
```
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File native\release.ps1
```

The installer appears in `native\dist`. `requirements-build.txt` pins every Python build tool and dependency by version and SHA-256. Releases are built the same way by [`.github/workflows/release.yml`](.github/workflows/release.yml) whenever a release is published. `build.ps1` still builds the earlier version with the web-page interface, for testing.

The build uses `py -3.13`. To use a different Python, set `ELLIS_PYTHON` to its full path. The installer, the app folder and the SHA-256 end up in `dist\`.

- To run Ellis without building it: `python app.py`.
- To check that the scanner still catches its harmless samples: `python app.py --selftest`. Your antivirus may react to those samples. The self-test is not part of the installed app.
- To build ellis-scan on Linux or macOS, use Python 3.13: `python3 -m pip install --require-hashes -r requirements-scan.txt`, then `./build-scan.sh`. The download ends up in `dist/`.

## Reporting a security problem

Please don't open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## Wrong rating?

In Ellis, choose **Allow** on a file you trust. To get a rule fixed for everyone, use the **Wrong detection** issue form. Software publishers are welcome to report too. [DETECTIONS.md](DETECTIONS.md) explains how ratings are made and how disputes are handled.

## Project policies

| | |
|---|---|
| [TERMS.md](TERMS.md) | terms of use and disclaimer |
| [PRIVACY.md](PRIVACY.md) | what Ellis keeps and sends |
| [DETECTIONS.md](DETECTIONS.md) | how files are rated, and how to dispute a rating |
| [SECURITY.md](SECURITY.md) | reporting vulnerabilities |
| [CONTRIBUTING.md](CONTRIBUTING.md) | how to contribute (commits must be signed off) |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | how to behave in project spaces |
| [SUPPORT.md](SUPPORT.md) | what help to expect (best effort, no guarantees) |
| [GOVERNANCE.md](GOVERNANCE.md) | who runs Ellis, how releases are made, funding |
| [TRADEMARKS.md](TRADEMARKS.md) | using the Ellis name and logo |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each version |

**Not a commercial product.** Ellis is free and open source, supplied outside the course of any commercial activity. It has no price, no paid edition, no paid support, no advertising and no telemetry. See [GOVERNANCE.md](GOVERNANCE.md).

## Licence

Copyright (C) 2026 Riza Karlsen.

Ellis is free software under the [GNU General Public License v3.0 or later](LICENSE). In short:
- You may use, study, share and change it.
- Copies you hand out, changed or not, must stay under the same licence, with their source code.

It comes with **no warranty**: see sections 15 and 16 of the licence. The entire risk of using it is yours.

Ellis includes third-party software under its own licences: Python, pywebview, pystray, Pillow, pythonnet, YARA and others. They're listed in [LICENSES.txt](LICENSES.txt), with full texts in [licenses/](licenses/).

- **Name, logo and mascot:** the Ellis name, the Ellis logo (a white tick on a rust tile) and the mascots, Akari and Pixel the gatekeeper before her, belong to this project. The licence covers the code, not the right to use them as the name or brand of a modified version. See [TRADEMARKS.md](TRADEMARKS.md).
- **Trademarks:** Microsoft, Microsoft Defender and Windows are trademarks of the Microsoft group of companies. Ellis is not affiliated with or endorsed by Microsoft. Other names belong to their owners and are used only to identify their products.
- **AI assistance:** Portions of Ellis were written with the help of an AI tool and reviewed and edited by the author, who licenses all copyright they hold under GPL-3.0-or-later. Copyright is claimed only as far as the law allows.
- **Mascot artwork:** Akari's drawings and animations (`ui/akari/`) were made by the author with ChatGPT image generation. Where the law gives AI-assisted artwork no copyright, none is claimed, but she is still Ellis's mascot (see TRADEMARKS.md).
- **Installing:** never turn off SmartScreen, Smart App Control or Microsoft Defender to install Ellis. If Windows blocks it, check the SHA-256 against the release page, or build it from source.

Ellis is named after James Ellis, the British engineer who worked out public-key encryption in secret in 1970. The project has no connection to him or his family.
