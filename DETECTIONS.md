# How Ellis rates files, and how to dispute a rating

Ellis rates files with published, behaviour-based rules. It never rates a file as risky because of who made it. This page explains how ratings work. It also explains what to do if you think a rating is wrong, whether you're a user or the publisher of the software.

## How a rating is made

1. Ellis looks for **reasons**: things a file *is* or *does*. Examples:
   - a program disguised as a document (`invoice.pdf.exe`)
   - a script that downloads and runs code from the internet
   - a shortcut that runs a hidden command
   - a Minecraft mod that carries a Windows program
2. Each reason has points. Some reasons lower the score, for example a valid signature from a known publisher. Every reason and its points are shown to the user next to the file.
3. The total gives the level: **Low** (under 20), **Medium** (20 to 44), **High** (45 to 74) or **Critical** (75 and over).
4. The label shown with the level ("Suspicious", "High risk", "Very high risk") is **Ellis's automated opinion, based on the reasons shown**. It is not a statement of fact about the file, its author or its publisher. The app tells users so, and lets them Allow any file they trust.
5. **"Listed as known malware"** appears only when an outside source or a documented malware family identifies the exact file:
   - its fingerprint is on the abuse.ch MalwareBazaar list, or on a threat list the user added themselves
   - Microsoft Defender identifies it
   - five or more VirusTotal engines detect it (only with the user's own VirusTotal key)
   - it contains the published indicators of a documented malware family, such as the Fractureiser Minecraft malware

   The reason names the source. A Team Cymru match is shown as a reason, never as "known malware" on its own.

The rules are in the source code (`engine.py`, `syscheck.py` and `yara_rules/`), so anyone can see exactly why a file got its rating.

## What Ellis does with a rating

- Ellis only **acts without asking** when a file is Critical *and* listed as known malware *and* in a folder the user's account can write to: it moves the file to quarantine. It leaves Windows's own files where they are, and doesn't move a file again after the user restored it. Users can turn this off, and can restore any quarantined file.
- Everything else is the **user's decision**: quarantine, Allow, or leave the file alone.
- Ellis **never deletes a scanned file on its own**. Files are only deleted when the user asks, for example when emptying the quarantine.
- Ellis doesn't block programs from starting, and only stops a running program when the user asks it to.

## Rules Ellis follows

- **No paid listings.** Nobody can pay to get software rated lower, or to get a competitor rated higher. Ellis is free and has no paid edition.
- **No labels by name.** Ellis has no lists of companies or products marked "bad". Reasons describe behaviour. Some checks recognise well-known file-sharing sites or remote-access tools, and those reasons are worded neutrally. Remote-access tools, for example, are described as legitimate.
- **No hidden rules.** Every rule that affects a rating is in the public source code.
- **Our own rules.** Every detection rule, including the YARA rules in `yara_rules/ellis.yar`, was written for Ellis and is under the same GPL-3.0-or-later licence. Rules from anywhere else would be listed with their source and licence in LICENSES.txt.
- **Files, not people.** Reasons describe the file: "not signed", "signed by a certificate that was withdrawn", "matches a MalwareBazaar entry". They never say a person or company is malicious.
- **Same rules for everyone.** A rating changes only when a rule changes, and that rule change applies to every file it matches.
- **A signature can lower a score, never raise one.** A valid signature that Windows could check for withdrawal takes 15 points off, and the heuristic reasons then count for 60%. For a short list of large publishers it takes 25 points off and they count for 40%. That list is `TRUSTED_SIGNERS` in `engine.py`: the whole certificate name must match, and as with every rule, nobody can pay to be on it. Points from hard evidence are never discounted, and a file "Listed as known malware" stays Critical whoever signed it. You can also choose your own trusted command launchers, as below.

### Trusted command launchers (your choice)

Programs such as coding assistants and build tools often run hidden or encoded PowerShell commands. Ellis rates those Medium. If you use such a program, you can list its signer name in **Settings > Allowed files and folders > Trusted command launchers**, exactly as Windows shows it (separate names with `;`). The list is empty unless you fill it in.

When a command was started by a program signed by a name on your list:
- A Medium "suspicious command" alert is shown as Info, with the launcher and its signer named.
- Commands that download with `certutil`, run script code through `rundll32`, tamper with antivirus, delete backups or restore points, read saved logins or sessions, send data to a chat bot, add a user, clear event logs, or are heavily disguised are always shown at their real level.
- Alerts rated High or Critical, and alerts about where a program runs from or a look-alike name, are never lowered.

The launcher is found by walking the process's parent chain and checking the signature of the first program that isn't a shell. A parent can be faked, which is why the list only lowers Medium alerts.

### Potentially unwanted programs

Some programs aren't malware but do things many people don't want. Ellis labels a file **Potentially unwanted** only for what it contains, never for who made it:
- screens offering to install other software during setup (bundled offers)
- code that changes *another* browser's homepage or search engine (the setting names together with that browser's profile folder)
- a browser policy that force-installs extensions you can't remove
- several pieces of alarming "errors found, buy now to fix" wording (scareware style)

Each reason adds only 8 or 10 points, so the label alone stays Low. A potentially unwanted file is never quarantined by itself. Whether to keep it is your call.

### Aegis learned check

Aegis is a learned model that compares the structure of a Windows program (`.exe`, `.dll`, `.sys` and other PE files) with millions of known clean and malicious programs. It looks at the file's layout, not who made it: headers, sections, imported functions, byte statistics and printable strings. It was built from the public EMBER2024 feature set (see LICENSES.txt); no malware was downloaded or run to make it.

- **Offline.** Aegis runs on your computer and sends nothing anywhere.
- **Open.** The whole model is `aegis_model.json` in the source, and the code that reads it is `aegis.py`. Ellis checks the model file's fingerprint before using it and ignores a changed file.
- **A reason, never a verdict.** A close match adds 20 points ("closely matches known malware"), a weaker match 10 points ("resembles malware"). Like every other heuristic, these count less for a validly signed program. On its own Aegis can rate a file **Medium** at most. It never makes a file "Listed as known malware", and never quarantines anything by itself.
- **The reason says why.** It names the parts of the file that weighed most, for example its imports or its section layout. The match percentage is shown in the file's details.
- **Measured mistakes.** On a held-out set of programs from 2024, about 1 clean program in 700 got the weaker reason and about 1 in 1,900 the stronger one. Unusual but legitimate programs, such as packed, protected or very old ones, are the most likely to be flagged. On the same set it caught about 88% of malicious programs, but only about a third of the harder samples in the set's "challenge" group, so a clean Aegis result means little on its own.
- **Limits.** Aegis reads at most 256 MB of a file; above 4 MB it ignores byte and string statistics. It skips Ellis's own program files. Turn it off in **Settings > Aegis learned check**.

## Think a rating is wrong?

### If you're a user

Click **Allow** on the file in Ellis. To report it, click **Report wrong rating** in the file's details: it opens the form below filled in with the fingerprint and reasons, without the file's name or folder. Ellis then trusts that exact file (by its SHA-256) on your PC, and stops flagging it.

Please also report it, so the rule can be fixed for everyone. Open an issue with the **Wrong detection** form, and give the file's **SHA-256**, the reasons Ellis showed, and where the file came from. **Don't upload the file**, especially if it holds personal data.

### If you publish the software

Open an issue with the **Wrong detection** form. If you'd rather not post publicly, use the private channel in [SECURITY.md](SECURITY.md). Please include:
- the file name, version and SHA-256
- the reasons Ellis showed
- where users download it (official URL)
- if it's signed, the signer name

We'll look at it as soon as we can. This is a volunteer project, so there's no guaranteed response time; see [SUPPORT.md](SUPPORT.md). If a rule was wrong, it is fixed in the next release, and the fix is listed in [DETECTION-CHANGES.md](DETECTION-CHANGES.md) and the [changelog](CHANGELOG.md).

Things that often lower a rating are a valid code signature, product and company information in the file, and not using packers or obfuscation that hide code.

### If you disagree with our answer

Reply on the issue with more information. The rules and the discussion are public, so anyone can check the reasoning.

## Other antivirus products

Ellis's ratings are its own. It doesn't share them with antivirus vendors or threat lists, and doesn't upload files anywhere. Disputes with Microsoft Defender, VirusTotal engines, abuse.ch or Team Cymru go to those services directly.
