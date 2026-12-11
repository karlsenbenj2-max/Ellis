# Detection changes

Every change to how Ellis rates files, newest first. Each entry is one rules version (`RULES_REV` in `engine.py`). When it changes, Ellis checks again the files it remembered as clean. Ellis's tests fail if the rules version has no entry here.

Think a rating is wrong? See [DETECTIONS.md](DETECTIONS.md#think-a-rating-is-wrong).

## 2026-12-11.2

- New **Potentially unwanted** label. It covers bundled-offer screens, changing another browser's homepage or search engine, force-installed browser extensions and scareware wording. Each reason adds 8 or 10 points. See [DETECTIONS.md](DETECTIONS.md#potentially-unwanted-programs).
- ThreatFox (abuse.ch) hashes, links, sites and control servers are used when you have an abuse.ch key. Hash and site reasons name the malware family when the list does.

## 2026-12-11.1

- **Fewer false alarms:** a window toolkit library (a DLL that creates its own windows and exports 200 or more functions) counts "can record keystrokes" and "can take screenshots" at half weight. Found on `tk86.dll` in Git for Windows, which went from Medium to Low.
- **Fewer false alarms:** "reads browser passwords, cookies or crypto wallets" needs `Local State` written as a file name or path, not just the words. Found on Git's documentation.

## 2026-12-08.1

- Aegis learned check added (Ellis 1.3.0). See [DETECTIONS.md](DETECTIONS.md#aegis-learned-check).
