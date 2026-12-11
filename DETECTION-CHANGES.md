# Detection changes

Every change to how Ellis rates files, newest first. Each entry is one rules version (`RULES_REV` in `engine.py`). When it changes, Ellis checks again the files it remembered as clean. Ellis's tests fail if the rules version has no entry here.

Think a rating is wrong? See [DETECTIONS.md](DETECTIONS.md#think-a-rating-is-wrong).

## 2026-12-12.1

- **Fewer false alarms:** files inside an archive that Ellis cannot unpack (a newer packing method, a damaged entry) are now reported once, as "could not open ... and N more". Before, every such file added its own points, so a pack of pictures could reach Very high risk for nothing else. Found on a game's texture pack (`Assets.zip`, 48 pictures), which went from Critical 100 to Low, shown as "Could not fully scan".
- **New:** when the files that cannot be unpacked include programs or scripts, that adds 20 points ("holds N program/script file(s) packed in a way Ellis cannot unpack, so they were not checked").
- **Wording:** a Team Cymru answer now reads "reported as malware: N% of antivirus engines detected it, according to Team Cymru". Its points are unchanged.

## 2026-12-11.3

- **Fewer false alarms:** .NET single-file apps are recognised. Their program part is Microsoft's .NET host with the runtime built in, so its version text ("mscordaccore.dll", Microsoft), its AMSI support and its debugger imports no longer count as the app's own. Process-injection imports count at half weight. Found on GameMaker's `ProjectTool.exe`, which went from Critical 81 to Low.
- **Looks inside instead:** the files packed into a .NET single-file app are now unpacked in memory and checked one by one, like an archive's. Self-extracting programs and MSI installers are opened the same way.

## 2026-12-11.2

- New **Potentially unwanted** label. It covers bundled-offer screens, changing another browser's homepage or search engine, force-installed browser extensions and scareware wording. Each reason adds 8 or 10 points. See [DETECTIONS.md](DETECTIONS.md#potentially-unwanted-programs).
- ThreatFox (abuse.ch) hashes, links, sites and control servers are used when you have an abuse.ch key. Hash and site reasons name the malware family when the list does.

## 2026-12-11.1

- **Fewer false alarms:** a window toolkit library (a DLL that creates its own windows and exports 200 or more functions) counts "can record keystrokes" and "can take screenshots" at half weight. Found on `tk86.dll` in Git for Windows, which went from Medium to Low.
- **Fewer false alarms:** "reads browser passwords, cookies or crypto wallets" needs `Local State` written as a file name or path, not just the words. Found on Git's documentation.

## 2026-12-08.1

- Aegis learned check added (Ellis 1.3.0). See [DETECTIONS.md](DETECTIONS.md#aegis-learned-check).
