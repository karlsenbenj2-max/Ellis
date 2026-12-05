# Ellis

A free, open-source security scanner for Windows 10 and 11. It scans files, checks Windows for weak settings and for anything suspicious that starts automatically, and explains in plain words what it found and why.

*designed by Claude Code*

> **Ellis is a second opinion, not a replacement for your antivirus.** Keep Microsoft Defender (or the antivirus you already use) switched on. Ellis can miss threats and can flag safe files. It is provided **without any warranty**: see [Licence](#licence).

Ellis is an independent project and is not made or endorsed by Anthropic.

## What it does

- **Scans files and folders** (Downloads, Desktop, start-up folders, or anything you pick) and rates each one, with the reasons.
- **Checks Windows**: weak security settings, start-up entries, services, scheduled tasks, drivers, browser extensions and browser policies, plus traces of "ClickFix" copy-and-paste attacks.
- **Real-time protection (optional)**: watches the folders you choose and warns when something new and risky appears, including on USB sticks and SD cards.
- **Quarantine**: moves a suspicious file somewhere it can't run. You can restore it later. Without asking first, Ellis only quarantines files that are Critical *and* match known malware (a threat list or Microsoft Defender).
- **Daily and weekly checks**: one button runs your chosen scans and checks, and Home keeps a streak.
- **Threat lists**: uses the free abuse.ch MalwareBazaar and URLhaus lists, with your own free Auth-Key.
- **Harden Windows (optional)**: applies recommended Windows security settings only when you click Apply. It asks for administrator permission and saves your previous settings first, so Undo puts back exactly what was changed.
- **Tools**: check a link without opening it, start a Microsoft Defender Offline scan, and see recommended add-ons from their official stores.
- **Light on your PC**: scans run at low priority, pause while you type, and skip files that haven't changed since they were found clean.

## Installing

1. Download `Ellis-Setup-<version>.exe` and `SHA256.txt` from [Releases](../../releases).
2. **Check the download.** Open PowerShell in the download folder and run:
   ```powershell
   Get-FileHash .\Ellis-Setup-<version>.exe
   ```
   The hash must match the one in `SHA256.txt` and on the release page exactly. If it doesn't, delete the file.
3. Run the installer. Ellis isn't code-signed yet, so Windows SmartScreen will probably say "Windows protected your PC". Click **More info**, check the file name, then **Run anyway**. Some antivirus products distrust any unsigned program packaged with PyInstaller, and may warn about it.
4. Setup installs Ellis for your Windows account only, in `%LOCALAPPDATA%\Programs\Ellis`. It doesn't need administrator rights.

To uninstall, go to **Settings > Apps > Installed apps > Ellis > Uninstall**. You choose whether to keep your settings and quarantine, and whether to undo any Windows hardening.

## Privacy

Ellis has no account, no telemetry and no advertising, and it never uploads your files. Online look-ups and threat-list updates are **off** until you turn them on. When they're on, only file fingerprints (hashes) are sent. See [PRIVACY.md](PRIVACY.md) for exactly what goes where.

## Online services

All optional. Ellis isn't affiliated with any of these services, and each has its own terms. By adding your own key you agree to that service's terms.

| Service | Used for | Terms |
|---|---|---|
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | recognising known-good files | free, best effort |
| [Team Cymru Malware Hash Registry](https://www.team-cymru.com/mhr) | known-malware check (MD5, over DNS) | free for non-commercial use |
| [VirusTotal](https://www.virustotal.com/) | antivirus-engine verdicts (your own API key) | [public API: non-commercial use only](https://docs.virustotal.com/docs/terms-of-service) |
| [abuse.ch](https://abuse.ch/) MalwareBazaar and URLhaus | threat lists and known-malware check (your own Auth-Key) | [abuse.ch terms](https://abuse.ch/terms-of-use/) |

Because the free tiers above are for non-commercial use, Ellis is free software with no paid edition.

## Building from source

You need Windows 10 or 11 and Python 3.13 with `pyinstaller`, `pywebview`, `pystray`, `pillow`, `pythonnet` and (optionally) `yara-python`. Then run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

The build uses `py -3.13`. To use a different Python, set `ELLIS_PYTHON` to its full path. The installer, the app folder and the SHA-256 end up in `dist\`.

- To run Ellis without building it: `python app.py`.
- The built app can test itself with `Ellis.exe --selftest` and `Ellis.exe --smoketest`.

## Reporting a security problem

Please don't open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## Licence

Copyright (C) 2026 The Ellis authors.

Ellis is free software under the [GNU General Public License v3.0 or later](LICENSE). In short:
- You may use, study, share and change it.
- Copies you hand out, changed or not, must stay under the same licence, with their source code.

It comes with **no warranty**: see sections 15 and 16 of the licence. The entire risk of using it is yours.

Ellis includes third-party software under its own licences: Python, pywebview, pystray, Pillow, pythonnet, YARA and others. They're listed in [LICENSES.txt](LICENSES.txt), with full texts in [licenses/](licenses/).

- **Name, logo and mascot:** the Ellis name, the shield logo and Pixel the gatekeeper are original to this project. The licence covers the code, not the right to present a modified version as the official Ellis.
- **Trademarks:** Microsoft, Windows and Microsoft Defender are trademarks of the Microsoft group of companies. Other names belong to their owners and are used only to identify their products.

Ellis is named after James Ellis, the British engineer who worked out public-key encryption in secret in 1970. The project has no connection to him or his family.
