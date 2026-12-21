# Privacy

Ellis runs entirely on your PC.

- **The maker of Ellis runs no servers and collects nothing.** No account, no telemetry, no crash reports, no analytics, no advertising.
- **Ellis never uploads your files.** It reads files only to check them. If a future version ever offers to upload a file, it will ask you each time, for each file.
- **The rules Ellis follows.** The author is an individual and is not covered by the Australian Privacy Principles, but follows them as good practice.

## What stays on your PC

Everything Ellis keeps is in `%LOCALAPPDATA%\Ellis`, inside your own Windows user profile:
- your settings
- the activity log and the 30-day protection history
- the scan cache
- when each program was first seen on this PC and where its copies are (`prevalence.json`, used by Spectre; turn it off in Settings)
- quarantined files, which are stored scrambled so they can't run
- the signed daily-check record
- Gatekeeper's lists of the programs you blocked, the programs you allowed and the programs it has paused (paths, SHA-256, verdicts, reasons and times), in `%LOCALAPPDATA%\Ellis\gatekeeper.json`;
- if you turn Rewind on (it is off unless you do): copies of the files in your Documents, Desktop and Pictures folders, and earlier versions of them, in `%LOCALAPPDATA%\Ellis\Rewind`. They are not encrypted, they are readable by anything running as you, and they stay until Rewind makes room, you press Delete saved versions in Settings, or you delete the folder. Files that exist only in the cloud are not downloaded for this
- a record of when you agreed to the rules (`agreement.txt`: date, version and a fingerprint of the rules)
- a keyed fingerprint beside the allow list, the settings, the restored list and the scan cache (`.seal` files), and the key for them (`.seal-key`, encrypted by Windows for your account). Ellis uses these to notice when one of those files was changed by something other than Ellis. They never leave your PC.

Your VirusTotal and abuse.ch keys are encrypted with Windows (DPAPI) for your account, and are never shown to the app's page. If Windows can't encrypt a key, Ellis doesn't save it.

The Aegis learned check runs entirely on your PC from the model file that ships with Ellis (or a newer one from an update check). It sends nothing, learns nothing from your files, and keeps nothing beyond the normal scan results.

You can delete any of it at any time: close Ellis (including from the tray), then delete the folder. When you uninstall, you choose whether to delete it.

### ellis-scan on Linux and macOS

ellis-scan sends nothing over the internet and has no online look-ups. The one exception is `ellis-scan --check-update`, which you run yourself: it asks GitHub for the latest release number, and nothing else. It keeps only a scan cache, its built-in threat list (`iocs.json`) and the agreement record, in `~/.local/share/ellis` on Linux (or `$XDG_DATA_HOME/ellis`) and in `~/Library/Application Support/Ellis` on macOS. Delete that folder at any time.

## Downloading Ellis

Ellis is downloaded from GitHub, which logs downloads and visits under the [GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement). The maker of Ellis doesn't get those logs, apart from GitHub's anonymous download counts.

If you post a log or a screenshot in an issue, remove your Windows user name and personal folder names first. Issues are public.

## What leaves your PC, and only if you turn it on

**Online look-ups are off by default.** When they're on, Ellis sends a fingerprint of each program, script, document, shortcut or archive it scans, whatever its rating. It never sends the file, its name or where it is.

| Service | What is sent | How |
|---|---|---|
| CIRCL hashlookup | SHA-256 of the file | HTTPS |
| Team Cymru Malware Hash Registry | MD5 of the file | ordinary DNS: your network and DNS provider can see this fingerprint |
| VirusTotal (only with your API key) | SHA-256 of the file, and your key | HTTPS |
| abuse.ch MalwareBazaar (only with your Auth-Key) | SHA-256 of the file, and your key | HTTPS |

**Threat-list updates are off until you add an abuse.ch Auth-Key.** With a key, Ellis downloads the recent MalwareBazaar, URLhaus and ThreatFox lists about every 6 hours and checks against them on your PC. Nothing about your files or connections is sent. For MalwareBazaar and URLhaus your key travels in the download address, as abuse.ch requires; for ThreatFox it goes in a request header.

Each of these services is run by its own operator, outside Australia, under its own privacy policy:
- [CIRCL](https://www.circl.lu/services/hashlookup/) (Luxembourg)
- [Team Cymru](https://team-cymru.com/privacy) (United States)
- [VirusTotal, part of Google](https://docs.virustotal.com/docs/privacy-policy) (United States)
- [abuse.ch](https://abuse.ch/privacy-policy/) (Switzerland)

As with any internet connection, the services see your IP address, and your network sees which services you contact. **The services may log the fingerprints you look up together with your key and your IP address.** The maker of Ellis never receives any of this.

### Microsoft Defender

- **Defender double-check (on by default).** Ellis asks the Microsoft Defender already on your PC to scan a file Ellis finds suspicious. Ellis sends nothing itself. Defender then works under your own Windows settings, which may include Microsoft's cloud protection and sample submission.
- **Harden Windows (only when you click Apply).** One of its items switches on Defender's cloud-delivered protection and automatic submission of safe samples to Microsoft, under [Microsoft's privacy statement](https://privacy.microsoft.com/privacystatement). Untick that item if you don't want this. Undo puts both back to what they were before you clicked Apply; you can also change them in Windows Security, under Virus & threat protection settings.

### Other connections, only when you ask

- **Check a link** only examines the link text on your PC. It never opens the link.
- **"Look up on VirusTotal"** and the Recommended add-ons links open in your web browser.
- **"Report wrong rating"** opens the public "Wrong detection" form on GitHub in your web browser. The form's address carries the file's fingerprint (SHA-256), its rating, the reasons Ellis showed and the Ellis version. It never carries the file, its name or its folder. Nothing is posted until you submit the form on GitHub yourself.
- **Ellis updates.** "Check for updates" in Settings asks GitHub (`api.github.com`) for the newest Ellis release. "Update now" then downloads that release's installer and its `SHA256.txt` from GitHub. Only GitHub is contacted, and it sees your IP address and that the request came from Ellis. Nothing about your PC or files is sent. Automatic checks (once a day) are off until you choose "Tell me" or "Install automatically" in Settings. Downloaded installers are kept in the `updates` folder inside Ellis's data folder until the next update. If the release includes a newer Aegis model (`aegis_model.json`), the update check also downloads it from GitHub, checks it against `SHA256.txt`, and keeps it in the `models` folder.
- The app-update check uses Windows' own `winget`. It runs when you ask for it in Tools, as a step of the weekly check, and as a step of the daily check if you chose it there. You start each of those yourself. It contacts the sources winget is set up with (normally Microsoft's winget and Microsoft Store sources) to compare version numbers. Updates you choose to install are downloaded from each app's publisher.

## Children

Ellis is intended for adults. It collects nothing from anyone, children included.

## Credits

Known-good file data comes from [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/), shared under a Creative Commons Attribution licence.

## Questions

Ask in a GitHub issue, or privately through **Security > Report a vulnerability** on the Ellis repository. See [SECURITY.md](SECURITY.md).

## Changes

If a future version sends anything new, this file and the release notes will say so before it ships.
