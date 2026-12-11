# Detection changes

Every change to how Ellis rates files, newest first. Each entry is one rules version (`RULES_REV` in `engine.py`). When it changes, Ellis checks again the files it remembered as clean. Ellis's tests fail if the rules version has no entry here.

Think a rating is wrong? See [DETECTIONS.md](DETECTIONS.md#think-a-rating-is-wrong).

## 2026-12-12.2

Gaps found by testing Ellis with harmless imitations of known evasion tricks:

- **Hidden scripts:** a script with zero bytes added to its end, or inside its words, or saved as UTF-32, was read as gibberish and rated Low. Ellis now works out the text encoding from the start of the file, reads UTF-32, and drops zero characters.
- **Archive names:** a file inside an archive named `run.bat.` or `run.bat::$DATA` is unpacked by Windows as `run.bat`. Ellis now reads the name the same way and checks it as a script.
- **Encrypted files inside an archive** always make the result "Could not fully scan", never "No threats found".
- **Threat lists inside archives:** a file inside a zip is now compared with your threat list and the abuse.ch list, as a file outside one is.
- **Shortcuts:** `cmd /q /c`, `cmd /v:on /c`, `cmd /r` and a shortcut with a working folder set are now seen as running a command line. Before, only `cmd /c` and `cmd /k` were.
- **Publishers:** "Microsoft Windows Hardware Compatibility Publisher" is no longer on the built-in publisher list. Microsoft uses that name to sign other companies' drivers, so it does not say who wrote the driver. Such a signature still lowers a score like any other valid signature.
- **Drives without change numbers:** on FAT and exFAT drives (most USB sticks), Ellis no longer reuses an earlier clean result, because a rewritten file cannot be told from an unchanged one there.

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
