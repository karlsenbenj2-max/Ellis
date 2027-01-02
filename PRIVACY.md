# Privacy

Ellis works on your PC, not in a cloud. This page says what it looks at, what it keeps there, and the few things that can leave the PC.

- **The maker of Ellis runs no servers and collects nothing.** No account, no telemetry, no crash reports to the maker, no analytics, no advertising.
- **Ellis never uploads your files.** It reads files only to check them. If a future version ever offers to upload a file, it will ask you each time, for each file.
- **Who is behind it.** Ellis is made by an individual in Australia, in their own time and not as a business. The Australian Privacy Principles do not apply to that (Privacy Act 1988 (Cth), section 7B(1)). In practice the maker receives nothing from the app. The only personal information the maker sees is what you choose to post or send on GitHub, and it is used only to answer you and to fix Ellis.

## What Ellis looks at

To find signs of malware, Ellis reads some things that can be personal. It reads them on your PC, and apart from the fingerprints described below it sends none of this anywhere:
- the files you scan, and new files in the folders you let it watch. A threat scan or quick scan also looks into Documents, Temp, AppData and other places where programs put files. Start-up folders, USB drives you plug in and Minecraft's mods folder are watched too
- programs that start, the command lines of Windows' own tools such as PowerShell, and which programs open connections to which addresses
- the code that PowerShell runs, from Windows' event log, and the script files that programs are started with. To find such a file, Ellis reads which folder the program works in and the variables its command line names
- start-up entries, scheduled tasks, services and drivers
- commands typed into the Run box (Win+R) and the last 4,000 lines of PowerShell's history, to find traces of the "ClickFix" trick
- browser extensions, with the scripts in them, and browser policies. No check reads your browsing history or saved passwords
- Windows' security settings, the list of administrator accounts, shared folders, and the name and security of the Wi-Fi network you are on

**If other people use this PC,** tell them Ellis is on it and what it records. Ellis is not made for watching people, and in many places that is against the law. Employers have to follow workplace surveillance laws first.

## What stays on your PC

Almost everything Ellis keeps is in `%LOCALAPPDATA%\Ellis`, inside your own Windows user profile:
- your settings
- the activity log (`events.log`) and the 30-day protection history. **They can hold file and folder names, web and network addresses, the command lines of programs (encoded PowerShell commands also decoded), and parts of the PowerShell code that Ellis warned about, which sometimes contain a password. Ellis hides the passwords and keys it recognises, but it can miss some.** The log has no time limit: a new one is started at about 2 MB, and one older copy is kept. The history keeps at most 50,000 entries and about 80 MB; when it is full, the least important go first
- error reports for when Ellis itself crashes. They stay on your PC
- your allow list, the list of files you restored, and the threat lists
- copies of a list or of the settings, when the file was damaged or changed by something else
- the scan memory: what Ellis found about each file it checked, under a fingerprint of its path instead of its name
- when you last ran a scan or check and its result in short, and how many things Ellis checked today in each hour (`state.json`; only the numbers), and which changed tripwire files you were already told about (`baits.json`)
- when each program was first seen on this PC and where its copies are (`prevalence.json`, used by Spectre; turn it off in Settings)
- what the extensions in your browsers looked like (`extensions.json`: browser and profile, name, version, rights and what Ellis thought of each), to notice when one changes. One that you removed is forgotten after 30 days. Used while real-time protection is on; turn it off on the Real-time protection page
- quarantined files, which are stored scrambled so they can't run by accident, with where each one was and the web address it came from, if Windows had noted that
- a signed record of daily checks, if a version before 5.0 was used (not read any more)
- Gatekeeper's lists of the programs you blocked, the programs you allowed and the programs it has paused (paths, SHA-256, verdicts, reasons and times), in `%LOCALAPPDATA%\Ellis\gatekeeper.json`
- if you turn Rewind on (it is off unless you do): copies of the usual kinds of documents, pictures and other personal files in your Documents, Desktop and Pictures folders (camera RAW photos only if you turn that on too), and earlier versions of them, in `%LOCALAPPDATA%\Ellis\Rewind`. They are not encrypted, they are readable by anything running as you, and they stay until Rewind makes room, a file has more than 5 versions (only versions replaced more than 7 days ago then go), you press Delete saved versions in Settings, or you delete the folder. Files that exist only in the cloud are not downloaded for this
- a record of when you confirmed the terms (`agreement.txt`: date, version, and fingerprints of the main points and the full terms)
- a list of the encoded commands you were already told about (`told.json`): a fingerprint of each and a date, not the command. It holds at most 1,000
- a keyed fingerprint beside the allow list, the settings, the restored list, that list of commands, each record of the scan memory, Gatekeeper's list, the threat lists and a downloaded Aegis model (`.seal` files), and the key for them (`.seal-key`, encrypted by Windows for your account). Ellis uses these to notice when one of those files was changed by something other than Ellis. They never leave your PC.
- the unpacked parts of the program itself, and downloaded updates

Outside that folder, Ellis keeps:
- setup and uninstall logs (`Ellis-setup.log` and `Ellis-uninstall.log`) and some unpacked program files (in the folder `.net`), in your Temp folder
- entries in the Windows registry, for the app list, starting with Windows, notifications and the right-click menu
- if you used Harden Windows: your earlier settings, in the registry for the whole PC (`HKLM\SOFTWARE\Ellis`), so that Undo can put them back
- on each program you blocked: a Windows permission that stops it from starting
- if you turned them on: tripwire files, hidden in your document folders
- a folder `Ellis recovered` in Documents, if you restored a file whose old place no longer exists or can't be used. The uninstaller leaves it, because the files in it are yours

Your VirusTotal and abuse.ch keys are encrypted with Windows (DPAPI) for your account, and are never shown to the app's page. If Windows can't encrypt a key, Ellis doesn't save it.

The Aegis learned check runs entirely on your PC from the model file that ships with Ellis (or a newer one from an update check). It sends nothing, learns nothing from your files, and keeps nothing beyond the normal scan results.

You can delete any of it at any time. First unblock programs and undo hardening in Ellis if you used them, because deleting the folder leaves those in place. Then close Ellis (including from the tray) and delete the folder. When you uninstall, you choose whether to delete it, and the uninstaller offers to undo the rest. The setup and uninstall logs stay in your Temp folder until you or Windows clean it.

### ellis-scan on Linux and macOS

ellis-scan sends nothing over the internet and has no online look-ups. The one exception is `ellis-scan --check-update`, which you run yourself: it asks GitHub for the latest release number, and nothing else. It keeps only a scan cache, its built-in threat list (`iocs.json`) and the record that you confirmed the terms, in `~/.local/share/ellis` on Linux (or `$XDG_DATA_HOME/ellis`) and in `~/Library/Application Support/Ellis` on macOS. Delete that folder at any time.

## Downloading Ellis

Ellis is downloaded from GitHub, which logs downloads and visits under the [GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement). The maker of Ellis doesn't get those logs, apart from GitHub's anonymous download counts.

If you post a log or a screenshot in an issue, remove your Windows user name, personal folder names, keys and passwords first. Issues are public. If you posted something personal by mistake, edit or delete it, or ask for it to be removed.

## What can leave your PC

**Online look-ups are off until you turn them on.** When they're on, Ellis sends a fingerprint of each program, script, document, shortcut or archive it scans, whatever its rating. It never sends the file, its name or where it is.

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
- [VirusTotal, part of Google](https://docs.virustotal.com/docs/privacy-policy) (United States), under [Google's terms](https://cloud.google.com/terms/secops/service-terms)
- [abuse.ch](https://abuse.ch/privacy-policy/) (Switzerland)

As with any internet connection, the services see your IP address, and your network sees which services you contact. **The services may log the fingerprints you look up together with your key and your IP address.** The maker of Ellis never receives any of this.

VirusTotal's free keys, abuse.ch's free access and Team Cymru's look-up are for non-commercial use. If you use Ellis at work, check their terms before you turn them on.

### Microsoft Defender

- **Defender double-check (on by default).** Ellis asks the Microsoft Defender already on your PC to scan a file that Ellis rates Medium or higher, that came from the internet, that is part of a small scan, or that is named like a program but has content Ellis doesn't recognise. Ellis sends nothing itself. Defender then works under your own Windows settings, which may include Microsoft's cloud protection and sample submission.
- **Harden Windows (only when you click Apply).** One of its items switches on Defender's cloud-delivered protection and automatic submission of safe samples to Microsoft, under [Microsoft's privacy statement](https://privacy.microsoft.com/privacystatement). Untick that item if you don't want this. Undo puts both back to what they were before you clicked Apply; you can also change them in Windows Security, under Virus & threat protection settings.

### Other connections

Ellis makes the first five of these only when you ask, or when you switched on automatic checks.

- **Check a link** only examines the link text on your PC. It never opens the link.
- **"Look up on VirusTotal"** opens VirusTotal in your web browser. The address contains the file's fingerprint (SHA-256). The Recommended add-ons links open in your browser too.
- **"Report wrong rating"** opens the public "Wrong detection" form on GitHub in your web browser. The form's address carries the file's fingerprint (SHA-256), its rating, the reasons Ellis showed and the Ellis version. It never carries the file, its name or its folder, and leaves out results of online look-ups. Nothing is posted until you submit the form on GitHub yourself.
- **Ellis updates.** "Check for updates" in Settings asks GitHub (`api.github.com`) for the newest Ellis release. "Update now" then downloads that release's installer and its `SHA256.txt` from GitHub. Only GitHub is contacted, and it sees your IP address and that the request came from Ellis. Nothing about your PC or files is sent. Automatic checks (once a day, and again after about an hour if one fails) are off until you choose "Tell me" or "Install automatically" in Settings. Downloaded installers are kept in the `updates` folder inside Ellis's data folder until the next update. If the release includes a newer Aegis model (`aegis_model.json`), the update check also downloads it from GitHub, checks it against `SHA256.txt`, and keeps it in the `models` folder.
- **Updates for your other apps.** The app-update check uses Windows' own `winget`. It runs when you ask for it in Tools, and as a step of the weekly check. You start each of those yourself. It contacts the sources winget is set up with (normally Microsoft's winget and Microsoft Store sources) to compare version numbers, and accepts those sources' terms for you. Updates you choose to install are downloaded from each app's publisher, and Ellis accepts each app's licence terms for you when you press Update.
- **Windows itself.** If your PC does not yet have the certificate it needs to connect to one of these services, Windows downloads it from Microsoft. If Ellis crashes, Windows may send an error report to Microsoft under your Windows settings; the maker of Ellis doesn't get it.

## Children

Ellis is intended for adults. It collects nothing from anyone, children included.

## Credits

Known-good file data comes from [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/), shared under a Creative Commons Attribution licence.

## Questions

Ask in a GitHub issue, or privately through **Security > Report a vulnerability** on the Ellis repository. See [SECURITY.md](SECURITY.md).

## Changes

If a future version sends anything new, this file and the release notes will say so before it ships.
