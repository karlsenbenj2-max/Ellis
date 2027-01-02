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
5. **"Reported as malware"** appears only when a source outside Ellis's own scoring identifies the file, something inside it (such as a file in an archive), or the web address it came from:
   - its fingerprint is on the abuse.ch MalwareBazaar list, on the short list that comes with Ellis, or on a list the user added themselves
   - it was downloaded from, or contains, an address on the abuse.ch lists of malware links (URLhaus and ThreatFox), or a site on the short list or the user's own list
   - Microsoft Defender identifies it
   - five or more VirusTotal engines detect it (only with the user's own VirusTotal key)
   - it contains the published indicators of a documented malware family, such as the Fractureiser Minecraft malware

   The reason names the source, and Ellis only passes on what that source says: sources can be wrong or out of date, and a harmless file, such as a security article, can contain a listed address or marker. A Team Cymru match is shown as a reason, never as "Reported as malware" on its own.

Other labels are "Zip bomb - do not extract", "Could not fully scan", "Not checked: only online", "Low risk", "Trusted (signed)" and "No threats found". The last one means that Ellis found nothing, not that nothing is there.

The rules are in the source code (`engine.py`, `syscheck.py`, `yara_rules/` and smaller files beside them, such as `fetchrun.py` and `shellthief.py`), so anyone can see exactly why a file got its rating.

## What Ellis does with a rating

- Ellis only **moves a file without asking** when it is Critical *and* reported as malware *and* in a folder the user's account can write to: it goes to quarantine. It leaves Windows's own files where they are, and doesn't move a file again after the user restored it. Users can turn this off, and can restore any quarantined file.
- What happens to a file is otherwise the **user's decision**: quarantine, Allow, or leave the file alone.
- Ellis **never deletes a scanned file on its own**. Files are only deleted when the user asks, for example when emptying the quarantine.
- **Gatekeeper pauses, and asks.** It is on by default, and can be set to Watch only or Off in Settings. A program that starts from any folder outside Windows and Program Files, which includes apps installed only for the user, is paused for up to 3 seconds while Ellis checks it. It continues as soon as Ellis finds a valid signature, or a rating of Low or Medium. If it is rated High or Critical, or Ellis could not check it (an error, or a file it may not read), it stays paused and Ellis asks: **Allow** or **Block**. One kind of program that it may not read is let go without a question: a game or app from the Microsoft Store whose file Windows keeps closed to everybody. That counts only if Windows itself says that the running program belongs to a Store package and lies in its folder, and if programs without administrator rights can neither read nor write the file and do not own it. Such a program is not checked. If the scan takes longer than 3 seconds the program is let go, and is paused again only if the finished scan rates it High or Critical. The question shows the reasons and says plainly that Ellis can be wrong. Only if the user chooses Block is the program closed, with any other running copy of it, and stopped from starting again (Windows then refuses it with "Access is denied"), and Unblock takes that off again. Block does the same when the program was let go while the question was open, unless its file was changed since. Block adds a permission to the file; what is in it isn't changed, and it isn't moved or deleted. It can't pause a program that was started as administrator, because Ellis runs without administrator rights, or more than 8 programs at once. Ellis still checks such a program and warns you if it is risky, but it keeps running. Programs started from a network share are not looked at.
- Apart from that, Ellis stops a running program only when the user asks it to.

## Rules Ellis follows

- **No paid listings.** Nobody can pay to get software rated lower, or to get a competitor rated higher. Ellis is free and has no paid edition.
- **No blacklist of companies.** Ellis has no list of companies marked "bad", and no reason says that a maker is. Two lists do contain names. The system check knows about 30 drivers with published security holes, by file name and maker, because attackers misuse them; it says that legitimate tools use them too. And a few file, folder and site names that malware has used come with Ellis (`DEFAULT_IOCS` in `engine.py`; `LICENSES.txt` says where each one comes from); a file name alone adds 20 points at most, and the reason says only that malware has also used that name.
- **Tools people use for good and bad.** Some checks recognise file-sharing sites and tools for remote access or administration. The reason says what was seen, not that the tool is bad.
- **No hidden rules.** Every rule that affects a rating is in the public source code.
- **Our own rules.** Every detection rule, including the YARA rules in `yara_rules/ellis.yar`, was written for Ellis and is under the same GPL-3.0-or-later licence. Rules from anywhere else would be listed with their source and licence in LICENSES.txt.
- **Files, not people.** Reasons describe the file: "not signed", "signed by a certificate that was withdrawn", "is on the abuse.ch list of malware samples". They never say a person or company is malicious.
- **Same rules for everyone.** A rating changes only when a rule changes, and that rule change applies to every file it matches. The one exception is Ellis's own program: the rules that read text skip the engine's own files, which contain those rules, as long as each file is exactly the one that came with this copy of Ellis (by its SHA-256), and Aegis skips Ellis's program files. All other checks still apply to them. Ellis's own setups up to version 1.6.1 hold the same rules in a form that can be read. They are recognised by the SHA-256 published on GitHub, and what is packed in them is not rated.
- **A valid signature can only lower a score.** A broken, untrusted or false one raises it, and a program without any gets a few points more. A valid signature that Windows could check for withdrawal takes 15 points off, and the heuristic reasons then count for 60%. For a short list of large publishers it takes 25 points off and they count for 40%. If a file came from the internet and its certificate was issued in the last 30 days (large publishers and Microsoft aside), the signature takes only 8 points off and the heuristic reasons count for 80%. That is no reason against the program, and it ends by itself. The list of large publishers is `TRUSTED_SIGNERS` in `engine.py`: the whole certificate name must match, and as with every rule, nobody can pay to be on it. If Windows accepts a signature but has no list to check whether the certificate was withdrawn, the signature takes 12 points off and the heuristic reasons count for 70%, or 22 points and 50% for those publishers, and the result says that this could not be checked. If Windows accepts it only with that check left out, it takes nothing off. What lies outside the signed part of a file, such as a program in an alternate data stream, counts in full. Hard evidence always counts for 100%, though the points for the signature still come off the total, and a file "Reported as malware" stays Critical whoever signed it. A program that says OpenAI or Anthropic made it, but is signed by somebody else, gets 10 points for what it says. You can also choose your own trusted command launchers, as below.

### Programs made with Python

Many tools are written in Python and packed with PyInstaller: a small starter, the same in all of them, with the program's code behind it. Ellis reads that code and the files packed with it, without running them, and rates what it finds.

- What the starter looks like no longer counts when it is exactly one that PyInstaller 3.6 to 6.22.3 brings along, everything behind it could be read, and nothing in there speaks against it. The starters of other versions, and ones that somebody built or changed themselves, still count.
- Harmful Python code that no rule knows can then rate Low. The rules look for common ways to do harm, such as reading saved logins, or unpacking hidden code and running it.
- Code encrypted with PyArmor cannot be read. The result says so.
- Files that the program loads from its own folder or from the internet are not part of this check.

### Scripts and setups

Ellis reads scripts and setups without running them. It undoes common ways to hide a command (encoded, compressed, backwards, cut into pieces), and rates what comes out. It also checks a program that a script carries in its own text, and the files in setups made with NSIS or Inno Setup. It also reads what Windows installer packages (`.msi`) and setups made with IExpress, 7-Zip or WinRAR start, and the script in programs made with AutoHotkey. The same for AutoIt is new and has not been tried on genuine files yet.

- A setup that needs a password, or that was made in a way Ellis doesn't know, can't be opened. The result says so.
- The rules know common ways to hide code and to do harm. New ones can get past them.
- In a very large script, single words that also occur in malware count together only where they stand close together.
- A text file with a command in it is not rated as a script unless its lines are built like one.

### Code that runs

A command line does not always show what a command does. PowerShell can take its code from a file, a variable or the internet after it has started. So while "Programs and scripts as they start" is on, Ellis also looks at:

- **The code PowerShell runs,** from Windows' own record of it (the event log "Microsoft-Windows-PowerShell/Operational"). Windows writes it there decoded. Ellis tells you only about code that does harm.
- **Script files that a program is started with,** in folders you can write to. They are read at once, so a script that deletes itself is still checked.

What this does not see:

- **It warns after the code has started. It does not stop it.** Gatekeeper can pause programs, not scripts.
- **Without the Windows setting "script block logging"** Windows records only code it finds suspicious itself. You can turn the setting on in Harden Windows ("Record PowerShell script activity in the event log"). It needs administrator rights. The record then holds all PowerShell code that runs on this PC, also from other people who use it, and any password written in that code.
- PowerShell 7 has its own record, which is only there when it was set up for that.
- Code inside other programs and languages (Python, Node.js, Office macros, `cmd` typed by hand) is not recorded by Windows. Of those Ellis sees the command line and the script file.
- Script files on a network share are not opened, because opening them can give away your Windows login. Files that are only online (OneDrive) are not downloaded for the check. A script that another script starts is only seen when a program is started for it.
- Ellis looks for new programs about a hundred times a second. One that is gone again within a hundredth of a second can be missed, and somewhat longer ones while Ellis is scanning something big. For PowerShell, Windows' record still shows it.
- A program with administrator rights can switch the record off or empty it. Ellis says so when it can no longer read the record.
- A script that is made, run and deleted within a few thousandths of a second is usually gone before Ellis can read it.
- Of a script of many megabytes, only the start and the end are read. The Event log says so.
- The rules know common ways to do harm. New wording can get past them.

If you put a script on the Allow list, the code Windows records from that exact file is allowed too.

### Trusted command launchers (your choice)

Programs such as coding assistants and build tools often run hidden or encoded PowerShell commands. Ellis decodes them and rates what they say. One it finds no harm in but cannot judge is Medium when it is long or hides its window, and you are told about it once (once a day if it hides its window), however often it is started. After three a day from one program, the rest come together in one notification, up to four hours later. One that is long, hides its window and could not be read in full is High, and you are told every time. If a program you know keeps starting new ones and you do not want to be told, you can list its signer name in **Settings > Protection > Allowed files and folders > Trusted command launchers** (in the simple view, press **Show everything** at the foot of Settings first), exactly as Windows shows it (separate names with `;`). The list is empty unless you fill it in.

When a command was started by a program signed by a name on your list:
- A Medium "suspicious command" alert is shown as Info, with the launcher and its signer named.
- Commands that download with `certutil`, run script code through `rundll32`, tamper with antivirus, delete backups or restore points, read saved logins or sessions, send data to a chat bot, add a user, clear event logs, or are heavily disguised (more than an encoded command that Ellis could read in full) are always shown at their real level.
- Alerts rated High or Critical, and alerts about where a program runs from or a look-alike name, are never lowered.

The launcher is found by walking the process's parent chain and checking the signature of the first program that isn't a shell. A parent can be faked, which is why the list only lowers Medium alerts.

### Potentially unwanted programs

Some programs aren't malware but do things many people don't want. Ellis labels a file **Potentially unwanted** only for what it contains, never for who made it:
- screens offering to install other software during setup (bundled offers)
- code that changes *another* browser's homepage or search engine (the setting names together with that browser's profile folder)
- a browser policy that force-installs extensions you can't remove
- several pieces of alarming "errors found, buy now to fix" wording (scareware style)

Each reason adds only 8 or 10 points. One alone stays Low; two can already make a file Medium, for example the two 10-point ones, or two together with a missing signature. A potentially unwanted file is never quarantined by itself. Whether to keep it is your call.

### Browser extensions

The system check, the watch on extensions and **Tools > Your browser extensions** rate each installed extension. Their levels differ from a file's: **Medium** from 25 points, **High** from 45, and **Critical** only when a single reason is worth 85 or more. That takes one of these: the browser's maker lists the extension as malware, a script of it is on the abuse.ch MalwareBazaar list, or it talks to a server that is on a list of malware servers. Ellis then says "This is malware". It passes on what the list says, and lists can be wrong.

Other reasons come from what its scripts do (such as sending passwords, keys, cookies, visited pages or chats with an AI assistant to somebody else, swapping a copied wallet address, taking away the protection of websites and putting code from a server into them, or keeping you from opening the page on which extensions are removed), from a script that is no longer the one the store gave out, from what the browser notes about it, from how it was installed and from its rights. One that is switched off is rated lower. None of these three removes or changes an extension: you remove it in the browser.

### Aegis learned check

Aegis is a learned model that rates the structure of a Windows program (`.exe`, `.dll`, `.sys` and other PE files). It learned what to look for from data describing millions of clean and malicious programs; it doesn't look a program up in a list of them. It looks at the file's layout, not who made it: headers, sections, imported functions, byte statistics and printable strings. It was built from the public EMBER2024 feature set (see LICENSES.txt); no malware was downloaded or run to make it.

- **Offline.** Aegis runs on your computer and sends nothing anywhere.
- **Open.** The whole model is `aegis_model.json` in the source, and the code that reads it is `aegis.py`. Ellis checks the model file's fingerprint before using it and ignores a changed file.
- **A reason, never a verdict.** A score over 99.99% adds 45 points ("looks almost exactly like malware the model learned from"), a high one 20 points ("looks much like"), a lower one 10 points ("looks somewhat like"). Like every other heuristic, these count less for a validly signed program. One exception: if a publisher that is not on Ellis's list of well-known ones signed it and the score is 99.8% or more, the program is rated **Medium** at least, because certificates are also bought and stolen. Of 49,068 harmless signed programs in the four weeks described below, none came that far (the closest had 99.5%), and 38% of the harmful ones whose signature could be valid did (51% of all harmful ones with a signature, but nearly half of those signatures are probably broken). It also works the other way round: if Aegis takes a program for clearly harmless (under 1%) and the file wasn't downloaded, then abilities, packing, a changed name, the name of a Windows library, a missing or self-made signature and unread parts don't add up to a warning by themselves. Only 0.21% of 90,000 harmful programs looked that harmless, and 91% of the harmless ones. Ellis still lists these facts. On its own Aegis can rate an unsigned file **High** at most, and only at the highest of the three levels. Gatekeeper treats such a file like any other High one: an unsigned program is held until you decide, if Gatekeeper is on. It never makes a file "Reported as malware", and never quarantines anything by itself.
- **The reason says why.** It names the parts of the file that weighed most, for example its imports or its section layout. The model's score is shown with the reason. It is a number between 0 and 100% that the model gives, not the chance that the file is malware.
- **Measured mistakes.** These figures are for the model in this version, on four later weeks of EMBER2024 data that it wasn't trained on. About 1 clean program in 1,000 got the weaker reason, and about 1 in 10,000 the stronger one. The same four weeks were used to set the level of the weaker reason and to decide when to stop training, so these figures are a little better than they would be on other weeks: for earlier versions of the model it was about 1 in 700. Unusual but legitimate programs, such as packed, protected or very old ones, are the most likely to be flagged. On the same weeks the weaker reason caught about 92% of the malicious programs and the stronger one about 83%, but it misses nearly all of the hardest ones: of 192 samples in the set's "challenge" group (malware that no antivirus program recognised at first) from weeks it hadn't learned from, the weaker reason caught 7, about 4%. Over the whole group it is about 42%, but most of that group comes from weeks it did learn from. So a clean Aegis result means little on its own. These are results on one set of data, not a promise: on your PC, and with newer malware, they can be worse.
- **The highest level** was measured on the same four weeks: none of 89,995 clean programs reached it (the closest had a score of 99.92%), and 62% of the 90,000 malicious ones did. None in 89,995 is not the same as never: up to about 1 in 30,000 would still fit that result.
- **Limits.** Aegis reads at most 256 MB of a file; above 4 MB it ignores byte and string statistics. It skips Ellis's own program files. Turn it off in **Settings > Checks > Aegis learned check** (in the simple view, press **Show everything** at the foot of Settings first).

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

The aim is to look at a report from a publisher within about 7 days. This is a volunteer project, so that is an aim, not a promise; see [SUPPORT.md](SUPPORT.md). What happens then:
1. The rating is made again with the current rules, and the reasons are checked one by one.
2. If a rule or a list entry that comes with Ellis was wrong, it is fixed in the next release and the issue says so publicly.
3. If the rating came from another source (abuse.ch, VirusTotal, Microsoft Defender), you are told which one, because only that source can correct its entry.
4. If the rating stays, you are told why.

Posts on the issue that attack a company or a person are removed; tell us through the private channel if you see one. A fix is listed in [DETECTION-CHANGES.md](DETECTION-CHANGES.md) and the [changelog](CHANGELOG.md).

Things that often lower a rating are a valid code signature, product and company information in the file, and not using packers or obfuscation that hide code.

### If you disagree with our answer

Reply on the issue with more information. The rules and the discussion are public, so anyone can check the reasoning.

## Other antivirus products

Ellis's ratings are its own. It doesn't share them with antivirus vendors or threat lists, and doesn't upload files anywhere. Disputes with Microsoft Defender, VirusTotal engines, abuse.ch or Team Cymru go to those services directly.
