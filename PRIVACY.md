# Privacy

Ellis runs entirely on your PC.

- **The Ellis authors run no servers and collect nothing.** No account, no telemetry, no crash reports, no analytics, no advertising.
- **Ellis never uploads your files.** It reads files only to check them.

## What stays on your PC

Everything Ellis keeps is in `%LOCALAPPDATA%\Ellis`, inside your own Windows user profile:
- your settings
- the activity log and the 30-day protection history
- the scan cache
- quarantined files, which are stored scrambled so they can't run
- the signed daily-check record

Your VirusTotal and abuse.ch keys are encrypted with Windows (DPAPI) for your account, and are never shown to the app's page. If Windows can't encrypt a key, Ellis doesn't save it.

When you uninstall, you choose whether to delete this folder.

## What leaves your PC, and only if you turn it on

**Online look-ups are off by default.** When they're on, Ellis sends a fingerprint of each risky file. It never sends the file, its name or where it is.

| Service | What is sent | How |
|---|---|---|
| CIRCL hashlookup | SHA-256 of the file | HTTPS |
| Team Cymru Malware Hash Registry | MD5 of the file | ordinary DNS: your network and DNS provider can see this fingerprint |
| VirusTotal (only with your API key) | SHA-256 of the file, and your key | HTTPS |
| abuse.ch MalwareBazaar (only with your Auth-Key) | SHA-256 of the file, and your key | HTTPS |

**Threat-list updates are off until you add an abuse.ch Auth-Key.** With a key, Ellis downloads the recent MalwareBazaar and URLhaus lists about every 6 hours and checks against them on your PC. Nothing about your files is sent. Your key travels in the download address, as abuse.ch requires.

Each of these services has its own privacy policy. The services see your IP address, as with any internet connection.

### Other connections, only when you ask

- **Check a link** only examines the link text on your PC. It never opens the link.
- **"Look up on VirusTotal"** and the Recommended add-ons links open in your web browser.
- The app-update check uses Windows' own `winget`.

## Changes

If a future version sends anything new, this file and the release notes will say so before it ships.
