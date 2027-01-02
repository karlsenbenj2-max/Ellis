# Ellis

[![Latest release](https://img.shields.io/github/v/release/karlsenbenj2-max/Ellis)](../../releases/latest) [![Downloads](https://img.shields.io/github/downloads/karlsenbenj2-max/Ellis/total)](../../releases) [![Licence: GPL-3.0-or-later](https://img.shields.io/badge/licence-GPL--3.0--or--later-blue)](LICENSE) ![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6) [![Linux and macOS: ellis-scan](https://img.shields.io/badge/Linux%20%7C%20macOS-ellis--scan-555)](#linux-and-macos-ellis-scan)

**A second opinion for your Windows PC.**

Ellis is a free, open-source security scanner for Windows 10 and 11. It looks through your files and your Windows settings, and when something looks wrong it tells you, in plain words, what it found and why. No account, no ads, no telemetry.

It works alongside Microsoft Defender, not instead of it. **Microsoft Defender remains your antivirus**; Ellis is the friend who double-checks and explains.

![Scan results in Ellis: each flagged file has a risk level, a score and the reasons behind it](docs/screenshots/results.png)

<sub>Screenshots use the built-in demo with made-up files. Nothing on a real PC is shown.</sub>

### Why Ellis?

- **It shows its working.** Every rating lists the reasons behind it, with the points each one adds, so you can make up your own mind.
- **It looks where trouble hides.** Not just files: start-up entries, scheduled tasks, services, drivers, browser extensions, and traces of the copy-and-paste "ClickFix" trick.
- **It stays out of your way.** Scans run at low priority, and read fewer files at a time during a full-screen game or on battery.
- **Your files stay on your PC.** Ellis never uploads them. Online look-ups are off until you turn them on, and then send file fingerprints and, for services that need one, your own key.
- **It's yours to check.** All the code and every detection rule are public, under the GPL.

## Download

### [⬇ Download Ellis for Windows](../../releases/latest/download/Ellis-Setup.exe)

For Windows 10 and 11, 64-bit. Download it, double-click it, and follow the steps.

On Linux or macOS? There's a command-line file checker, [ellis-scan](#linux-and-macos-ellis-scan).

The green **Code** button on this page downloads the source code, not the app. Security scanners, Ellis included, may rate that download as dangerous, because it holds the detection rules and the harmless test samples. To get the app, use the link above or the [Releases](../../releases/latest) page.

> **Read this before you download Ellis.** It is the short form of the [terms of use](TERMS.md):
>
> 1. Your legal rights come first. Nothing here takes away a right that the law does not let anyone take away, such as your rights under the Australian Consumer Law, or your rights under the GPL licence. Every point below is subject to this one.
> 2. Ellis does not catch everything, and it can be wrong. Its ratings are automated opinions. It does not replace your antivirus: keep that switched on, and keep backups of anything that matters to you.
> 3. On Windows, Ellis does two things without asking you each time. It moves a file into quarantine when it is rated Critical and reported as malware; you can restore it. And its Gatekeeper pauses programs that start from outside Windows and Program Files for up to 3 seconds while it checks them. One that looks risky stays paused until you choose Allow or Block. Block closes it, so unsaved work in it is lost. Gatekeeper cannot pause every program or check each one in time. You can switch both off.
> 4. Everything else is your choice. Quarantining, deleting, stopping or blocking the wrong thing, or changing Windows settings, can stop a program or part of Windows from working. Most of it can be undone. Deleting cannot.
> 5. Ellis is free, made by a volunteer, and given as it is, with no promise that it works or suits you. Subject to point 1, the authors do not accept responsibility for loss or damage from using it, such as lost files, missed malware or a computer that stops working, even if a mistake in Ellis caused it. If you do not want to take that risk, do not use Ellis.
> 6. Use Ellis only on a computer you own or are allowed to manage. It keeps a record on that computer of programs that start, commands that look suspicious and the extensions in your browsers. If other people use the computer, tell them. Never use it to watch anyone.
> 7. Online checks are off until you turn them on. The services behind them have their own terms, and some are not for use at work.
> 8. Use Ellis lawfully, and never to harm other people or their computers.
> 9. The full Terms of Use say all of this in more detail.
>
> Setup, the app and ellis-scan show this list and ask you to confirm it before Ellis does anything. [DETECTIONS](DETECTIONS.md) explains the ratings.

This repository contains no live malware or working exploits. Detection rules and test files are harmless text written to recognise threats. Some antivirus products may flag rule files because they contain strings that describe malware. Ellis is for defensive use on computers you own or manage.

## What it does

- **Scans files and folders** (Downloads, Desktop, start-up folders and other places where programs put files, such as Temp and AppData, or anything you pick) and rates each one, with the reasons.
- **Full scan goes by content**: on every internal and USB drive (not on discs, mounted ISO images or network drives) it checks the file types malware uses, and also any program or shortcut saved under another ending, such as `photo.jpg`.
- **Watches your browser extensions** (while real-time protection is on): tells you when a new or changed one behaves like malware or may do more than before, or when the browser's maker lists one as malware. A harmless new one only stands in the event log. Ellis reads the scripts of each one and, in Chrome, Edge and similar browsers, checks that those of an extension from a store are still the ones the store gave out. **Tools > Your browser extensions** lists them all. Removing one stays up to you, in the browser.
- **Checks Windows**: weak security settings, start-up entries, services, scheduled tasks, drivers, browser extensions and browser policies, plus traces of "ClickFix" copy-and-paste attacks.
- **Real-time alerts (optional)**: watches the folders you choose and warns when something new and risky appears, including on USB sticks and SD cards. Downloads is watched one folder deep, and Desktop, Documents and OneDrive at their top level. Start-up folders, and Minecraft's mods folder if there is one, are always watched.
- **Aegis learned check**: a small model built into Ellis rates each program's structure, using what it learned from data on millions of clean and malicious programs. It runs offline, adds a reason with its points, and never moves a file into quarantine on its own. Details and measured error rates are in [DETECTIONS.md](DETECTIONS.md#aegis-learned-check).
- **Quarantine**: moves a suspicious file somewhere it can't run. You can restore it later. Without asking first, Ellis only quarantines files that are Critical *and* reported as malware (by a threat list, Microsoft Defender, an online look-up or the markers of a documented malware family), in a folder your account can write to. The exact rule is in [DETECTIONS.md](DETECTIONS.md#what-ellis-does-with-a-rating).
- **Weekly check**: one button runs a full scan, a restore point, a clean-up, the system check and a look for app updates. Ellis reminds you once a week, never every day.
- **Threat lists**: uses the free abuse.ch MalwareBazaar, URLhaus and ThreatFox lists, with your own free Auth-Key, and names the malware family when the list does.
- **Ransomware watch**: warns when many of your documents or photos are encrypted, renamed with a new ending, or joined by ransom notes, all at once or little by little over a day, also when only a part of each file is damaged. It warns only; keep backups or OneDrive version history to get files back.
- **Gatekeeper (on by default; Settings can set it to Watch only or Off)**: while real-time protection is on, pauses each program that starts from a folder outside Windows and Program Files, which includes many apps installed only for you, for up to 3 seconds while it is checked. **If the check takes longer than 3 seconds, the program goes on** while Ellis finishes the check, and is paused again only if it then turns out to be High or Critical, or could not be checked. A program that was found harmless is not paused again until it changes, Ellis starts anew or its lists change. One rated High or Critical, or that could not be checked, stays paused and Ellis asks you, showing its reasons and saying plainly that it could be completely wrong: **Allow** (asked twice) lets it carry on, **Block** closes it and any other running copy of it, so unsaved work in it is lost, and stops the file from being started. That also holds if the program was let go while the question was still open. Blocked programs are listed on their own page, next to Quarantine, with the reasons and an Unblock button. It needs no administrator rights and leaves alone what runs from the Windows and Program Files folders. A signed program goes on as soon as its signature is found valid, and Ellis does not ask about a Microsoft Store game whose program file Windows lets nobody read. It notices a program a moment after it starts, so it is a pause shortly after launch, not a block before it. It can't pause a program that was started as administrator, because Ellis runs without administrator rights, or more than 8 programs at once. Ellis still checks such a program and warns you if it is risky, but it keeps running. Programs started from a network share are not looked at.
- **Rewind (trial, off until you turn it on)**: while real-time protection is on, keeps earlier versions of the usual kinds of documents, pictures and other personal files in Documents, Desktop and Pictures in Ellis's own folder on your PC, stops saving when the ransomware watch raises an alarm, and puts the earlier versions back when you ask. Camera RAW photos are saved only if you turn that on too, because they take a lot of space. It is new and is not a backup: the copies are on the same disk as the files.
- **Harden Windows (optional)**: applies recommended Windows security settings only when you click Apply. It asks for administrator permission and saves your previous settings first, so Undo puts them back. A setting that is already stricter than what Ellis would set is left alone. Two things Undo leaves as they are: SMBv1 and PowerShell 2.0 stay removed, and the firewall, User Account Control and Defender's block at first sight, behaviour monitoring, download scanning and script scanning are never switched off, even if they were off before (you can do that yourself in Windows).
- **Tools**: check a link without opening it, start a Microsoft Defender Offline scan, and see recommended add-ons from their official stores.
- **Updates**: Settings > Updates checks the official GitHub releases, and **Update now** installs a newer version after checking its SHA-256 against the release's `SHA256.txt`. That shows the download is the file in the official release; Ellis is not code-signed, so it cannot show who published the release. Automatic daily checks are off until you turn them on.
- **Guards its own choices**: before Ellis restores or allows a file rated High or Critical (or one whose rating is not known), or switches a protection off, Windows asks once more in a box outside the app. Ellis also notices when its allow list, settings or list of clean files were changed by something other than Ellis. A changed allow list or list of clean files is not used. Changed settings are still used, and Ellis tells you to check them. This catches hand edits and simple scripts; a program built to attack Ellis under your account can still get past it.
- **Ask about Ellis**: the round **?** button (or F1) opens a panel for questions in your own words, with about 180 prepared answers and some about this PC, such as what the last scan found. It is not a chatbot: nothing is sent or stored, and it works without the internet.
- **See it at work**: Home shows what Ellis checks while it does it, and how much it checked today, hour by hour.
- **For beginners and experts**: a new Ellis starts with a simple view. It leaves out points, fingerprints, some settings that are as Ellis came, and two pages of the menu (Harden Windows, and Blocked programs while nothing is paused or blocked). It never hides a risk. **Show all pages** at the foot of the menu brings everything. The text comes in three sizes.
- **Fast, and light on your PC**: a large scan reads up to twelve files at a time at low priority, and never uses more than about half of the processor. Files that haven't changed since they were found clean are not read again for about a month; their fingerprints are still compared with the newest threat lists in every scan.

## Screenshots

| Home | System check |
|---|---|
| ![Home: what needs attention, how much was checked today, hour by hour, and the live log](docs/screenshots/overview.png) | ![System check: start-up items, browser extensions, drivers and settings, each with a risk level](docs/screenshots/check.png) |
| **Real-time protection** | **Harden Windows** |
| ![Real-time protection: what it watches, and the event log](docs/screenshots/realtime.png) | ![Harden Windows: recommended Windows security settings, applied only when you click Apply](docs/screenshots/harden.png) |

**Ask about Ellis**

![The panel for questions about Ellis, opened with the round button](docs/screenshots/questions.png)

## Installing

1. Download **[Ellis-Setup.exe](../../releases/latest/download/Ellis-Setup.exe)** from the latest release. Each release also has the same installer with its version in the name, and a `SHA256.txt`. All three are built and tested by GitHub Actions from the code at that release's tag.
2. **Check the download (recommended).** Open PowerShell in the download folder and run:
   ```powershell
   Get-FileHash .\Ellis-Setup.exe
   ```
   The hash must exactly match the one in `SHA256.txt` and on the release page. If it doesn't, delete the file and don't run it.

   With the [GitHub CLI](https://cli.github.com/) you can also check that GitHub Actions built it from this repository:
   `gh attestation verify .\Ellis-Setup.exe --repo karlsenbenj2-max/Ellis`
3. Double-click the installer. Ellis isn't code-signed yet, so Windows SmartScreen will probably say "Windows protected your PC". If you choose to continue, click **More info**, then **Run anyway**. Continuing is your decision; see the [terms of use](TERMS.md). Some antivirus products distrust new, unsigned programs, and may warn about it.
4. Setup shows "Read this before you use Ellis" with the full terms of use, and installs only after you confirm that you have read it. It installs Ellis for your Windows account only, in `%LOCALAPPDATA%\Programs\Ellis`, and doesn't need administrator rights. Ellis opens when it's done.

For scripted installs: `Ellis-Setup.exe --silent --accept-terms`. The `--accept-terms` flag states that whoever runs it has read the [terms of use](TERMS.md), and confirms what Setup asks; without it, a silent install does nothing.

To uninstall, go to **Settings > Apps > Installed apps > Ellis > Uninstall** (on Windows 10: **Settings > Apps > Apps & features > Ellis > Uninstall**). Your settings, logs, saved versions and quarantined files stay on the PC unless you tick the boxes to delete them, and so does any Windows hardening unless you choose to undo it. Programs you blocked can start again. The setup and uninstall logs stay in your Temp folder.

## Linux and macOS: ellis-scan

The full app is for Windows. On Linux and macOS there is **ellis-scan**, a command-line file checker that uses the same rules for files, but without Microsoft Defender, online look-ups or Windows' signature check. It rates files for Windows threats, such as downloads, a USB stick or a shared folder, before they reach a Windows PC. It works offline: nothing leaves your computer unless you run `--check-update`, which asks GitHub for the newest version. It never changes, moves or deletes a file.

1. From the [latest release](../../releases/latest), download `ellis-scan-<version>-linux-x86_64.tar.gz` (Linux on x86_64) or `ellis-scan-<version>-macos-arm64.tar.gz` (Macs with Apple silicon). Check its SHA-256 against `SHA256.txt` with `sha256sum` (Linux) or `shasum -a 256` (macOS).
2. Unpack it: `tar -xzf ellis-scan-*.tar.gz`
3. Go into the folder it made, then run it: `cd ellis-scan-*/` and then `./ellis-scan ~/Downloads`. The first time, it shows the main points of the [terms](TERMS.md) and asks you to confirm them. For scripts, add `--accept-terms` to confirm without a prompt.

**macOS:** ellis-scan isn't signed by Apple, so macOS will probably refuse to open it the first time. If you choose to continue, open **System Settings > Privacy & Security**, choose **Allow Anyway** for ellis-scan, and run it again. Or, in Terminal, `xattr -d com.apple.quarantine ./ellis-scan`. As with Windows SmartScreen, continuing is your decision.

**Linux:** to look inside 7z, RAR and CAB archives, ellis-scan needs `bsdtar` (on Debian and Ubuntu: `sudo apt install libarchive-tools`). Without it those archives are still flagged, but their contents aren't checked. macOS includes it.

`--check-update` tells you if a newer version is out (it changes nothing). `--json` prints one line per file, and `--all` lists Low files too. Exit codes: 0 means nothing was rated Medium or above, 1 means something was, 2 means an error, 3 means the terms weren't confirmed, and 4 means nothing was rated Medium or above but some files or folders could not be fully checked (they are listed). From source, with Python 3.13 or later: `python3 ellis_scan.py <files or folders>`. The source version works without YARA; install `yara-python` to add the YARA rules.

## Privacy

Ellis has no account, no telemetry and no advertising, and it never uploads your files. Online look-ups are **off** until you turn them on, and threat lists are downloaded only after you add your own abuse.ch key. When look-ups are on, file fingerprints (hashes) and, for services that need one, your own key are sent, and each service sees your internet address. See [PRIVACY.md](PRIVACY.md) for exactly what goes where, and for what Ellis records on your PC.

## Online services

All optional. Ellis isn't affiliated with any of these services, and each has its own terms, which are between you and the service. If you use Ellis at work, check them first: VirusTotal's free keys, abuse.ch's free access and Team Cymru's look-up are for non-commercial use.

| Service | Used for | Terms |
|---|---|---|
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | recognising known-good files | free, best effort |
| [Team Cymru Malware Hash Registry](https://www.team-cymru.com/mhr) | known-malware check (MD5, over DNS) | free for non-commercial use |
| [VirusTotal](https://www.virustotal.com/) | antivirus-engine verdicts (your own API key) | [public API: non-commercial use only](https://docs.virustotal.com/reference/public-vs-premium-api), under [Google's terms](https://cloud.google.com/terms/secops/service-terms) |
| [GitHub](https://github.com/) releases | checking for and downloading Ellis updates (only when you ask, or turn on automatic checks) | [GitHub terms](https://docs.github.com/site-policy/github-terms/github-terms-of-service) |
| [abuse.ch](https://abuse.ch/) MalwareBazaar, URLhaus and ThreatFox | threat lists and known-malware check (your own Auth-Key) | [not-for-profit use, abuse.ch terms](https://abuse.ch/terms-of-use/) |

These limits are the services' own and don't change your rights under Ellis's licence. If you build a commercial product from Ellis, the free service tiers won't cover you.

Known-good file data comes from [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/), shared under a Creative Commons Attribution licence.

## Building from source

Since 1.7.0 Ellis is a native Windows program: the window is C# (WPF on .NET 10) and the scanning engine is Python, packed inside it. You need Windows 10 or 11, Python 3.13 and the .NET 10 SDK. Install the exact build tools, then build:

```powershell
py -3.13 -m pip install --require-hashes -r requirements-build.txt
```
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File native\release.ps1
```

The installer appears in `native\dist`. `requirements-build.txt` pins every Python build tool and dependency by version and SHA-256. Releases are built the same way by [`.github/workflows/release.yml`](.github/workflows/release.yml). `build.ps1` still builds the earlier version with the web-page interface, for testing.

The build uses `py -3.13`. To use a different Python, set `ELLIS_PYTHON` to its full path.

- `python app.py` runs the earlier version with the web-page interface, without building it.
- To check that the scanner still catches its harmless samples: `python app.py --selftest`. Your antivirus may react to those samples. The self-test is not part of the installed app.
- To build ellis-scan on Linux or macOS, use Python 3.13: `python3 -m pip install --require-hashes -r requirements-scan.txt`, then `./build-scan.sh`. The download ends up in `dist/`.

## Reporting a security problem

Please don't open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## Wrong rating?

In Ellis, choose **Allow** on a file you trust. To get a rule fixed for everyone, use the **Wrong detection** issue form. Software publishers are welcome to report too. [DETECTIONS.md](DETECTIONS.md) explains how ratings are made and how disputes are handled.

## Project policies

| | |
|---|---|
| [TERMS.md](TERMS.md) | terms of use: what Ellis does, what can go wrong, and what its authors don't take responsibility for |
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

It comes with **no warranty**: see sections 15 and 16 of the licence and section 5 of the [terms of use](TERMS.md). Neither takes away rights that the law gives you and that can't be excluded, such as those in the Australian Consumer Law.

The licence has one **additional permission**: Ellis may be combined and passed on with the Microsoft .NET and WPF files it is built with. The text is in [licenses/Ellis-additional-permission.txt](licenses/Ellis-additional-permission.txt).

Ellis includes third-party software under its own licences: Python, the .NET 10 runtime with WPF and Windows Forms, Pillow, YARA and others. They're listed in [LICENSES.txt](LICENSES.txt), with full texts in [licenses/](licenses/).

- **Name, logo and mascot:** the Ellis name, the Ellis logo (a white tick on a rust tile) and the mascots, Akari and Pixel the gatekeeper before her, belong to this project. The licence covers the code and the picture files, but not the right to use the name, the logo or the characters as the name or brand of a modified version. See [TRADEMARKS.md](TRADEMARKS.md).
- **Trademarks:** Microsoft, Microsoft Defender and Windows are trademarks of the Microsoft group of companies. Ellis is not affiliated with or endorsed by Microsoft. Other names belong to their owners and are used only to identify their products.
- **AI assistance:** Portions of Ellis were written with the help of an AI tool and reviewed and edited by the author, who licenses all copyright they hold under GPL-3.0-or-later. Copyright is claimed only as far as the law allows.
- **Mascot artwork:** Akari's drawings and animations (`ui/akari/`) were made by the author with ChatGPT image generation. Where the law gives AI-assisted artwork no copyright, none is claimed, but she is still Ellis's mascot (see TRADEMARKS.md).
- **Installing:** never turn off SmartScreen, Smart App Control or Microsoft Defender to install Ellis. If Windows blocks it, check the SHA-256 against the release page, or build it from source.

Ellis is named after James Ellis, the British engineer who worked out public-key encryption in secret in 1970. The project has no connection to him or his family.
