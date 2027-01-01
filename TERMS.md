ELLIS - TERMS OF USE
====================

Terms version 6, 2 January 2027

Please read this before you install or use Ellis. It says what Ellis does to your computer, what can go wrong, and what the people who make it do and do not take responsibility for.

"Ellis" means the Ellis software, its installer, its uninstaller, ellis-scan (its command-line file checker, published for Linux and macOS) and its documentation. "The authors" means Riza Karlsen and everyone who has contributed to Ellis.

Ellis is published by an individual in Australia, in their own time. There is no company behind it. To contact the publisher, use the Ellis repository on GitHub (https://github.com/karlsenbenj2-max/Ellis): open an issue, or, for anything private (security problems, fake copies, legal notices), use Security > Report a vulnerability. SECURITY.md there explains how.

In Ellis for Windows, open this document, PRIVACY, DETECTIONS and the licences from Settings > Data and about. In ellis-scan they are next to the program. In the source code they are .md files.


THE MAIN POINTS

The app, Setup and ellis-scan show this list and ask you to confirm it before Ellis does anything. The numbered sections below say the same in full. If the two ever seem to differ, section 1 comes first, then the full sections, then this list.

1. Your legal rights come first. Nothing here takes away a right that the law does not let anyone take away, such as your rights under the Australian Consumer Law, or your rights under the GPL licence. Every point below is subject to this one.
2. Ellis does not catch everything, and it can be wrong. Its ratings are automated opinions. It does not replace your antivirus: keep that switched on, and keep backups of anything that matters to you.
3. On Windows, Ellis does two things without asking you each time. It moves a file into quarantine when it is rated Critical and reported as malware; you can restore it. And its Gatekeeper pauses programs that start from outside Windows and Program Files for up to 3 seconds while it checks them. One that looks risky stays paused until you choose Allow or Block. Block closes it, so unsaved work in it is lost. Gatekeeper cannot pause every program or check each one in time. You can switch both off.
4. Everything else is your choice. Quarantining, deleting, stopping or blocking the wrong thing, or changing Windows settings, can stop a program or part of Windows from working. Most of it can be undone. Deleting cannot.
5. Ellis is free, made by a volunteer, and given as it is, with no promise that it works or suits you. Subject to point 1, the authors do not accept responsibility for loss or damage from using it, such as lost files, missed malware or a computer that stops working, even if a mistake in Ellis caused it. If you do not want to take that risk, do not use Ellis.
6. Use Ellis only on a computer you own or are allowed to manage. It keeps a record on that computer of programs that start, commands that look suspicious and the extensions in your browsers. If other people use the computer, tell them. Never use it to watch anyone.
7. Online checks are off until you turn them on. The services behind them have their own terms, and some are not for use at work.
8. Use Ellis lawfully, and never to harm other people or their computers.
9. The full Terms of Use say all of this in more detail.


1. YOUR LEGAL RIGHTS COME FIRST

Some laws give people rights that a document like this cannot take away. In Australia these include the rights in the Australian Consumer Law (Schedule 2 to the Competition and Consumer Act 2010), where it applies. Other countries have laws like it.

Nothing in these terms, in LICENSES.txt or in the app excludes, restricts or changes any right, remedy, guarantee or liability that the law does not allow to be excluded, restricted or changed. Every other section is subject to this one. If another sentence seems to say something different, this section wins.

If a part of these terms cannot be enforced, the rest still applies.


2. FREE SOFTWARE, AND HOW THESE TERMS FIT WITH ITS LICENCE

Ellis is free software under the GNU General Public License, version 3 or later (the "GPL"), with one additional permission that LICENSES.txt sets out. You may run it for any purpose, study it, change it and share it under that licence.

- You do not have to accept anything to have those rights. The screen that asks you to confirm the main points is there so that you know what Ellis does before it does it, and so that Ellis only acts on a computer whose owner or manager wants it to. It is not a condition of the licence.
- Sections 5 and 8 contain additional terms of the kinds that section 7 of the GPL allows. Everything else in this document is information and notices, not a condition of the licence.
- Nothing here takes away a right the GPL gives you. If these terms and the GPL ever conflict, the GPL prevails.

Ellis.exe also contains some unmodified files made by Microsoft, which LICENSES.txt lists. Those files, and only those, are licensed to you under Microsoft's own terms, which come with Ellis. This does not limit your GPL rights in Ellis itself.


3. WHAT ELLIS DOES, AND WHAT CAN GO WRONG

If you read only one section, read this one.

What Ellis for Windows does without asking you each time. Both of these are part of its standard settings, and you can switch both off.

- Automatic quarantine. Ellis moves a file into quarantine without asking only when all of these are true: it is rated Critical, it is reported as malware as section 4 explains, and it is in a folder your user account can write to. If Ellis is wrong, a program that needs the file stops working until you restore it. You can restore it from Quarantine until you delete it. To switch this off: Real-time protection.
- Gatekeeper. While real-time protection is on, Ellis pauses each program that starts from a folder outside Windows and Program Files, which includes many apps installed only for you, for up to 3 seconds while it checks it. A program that is rated High or Critical, or that could not be checked, stays paused until you choose Allow or Block. A download, a call or a connection the program had open can break off while it is paused. Block closes the program, so unsaved work in it is lost, and adds a Windows permission to its file that stops it from starting until you unblock it in Ellis. To switch this off, or to let it only watch: Settings > Protection ("Gatekeeper", or "Risky programs" in the simple view).

Gatekeeper does not stop everything. It notices a program just after it has started, so the program has already run for a moment. If the check is not finished after 3 seconds, the program goes on; Ellis tries to pause it again if the finished check rates it High or Critical. It does not keep a program with a valid digital signature paused, although signed programs can be harmful too. It pauses at most 8 programs at a time, and it cannot pause programs that run as administrator.

Ellis also does some smaller things by itself: it adds "Scan with Ellis" to the right-click menu, keeps a log and other small files of its own (PRIVACY lists them), notes which extensions your browsers have while real-time protection is on, asks Microsoft Defender on your computer about some files (you can switch that off in Settings), and, if you switch on online look-ups, threat lists, Rewind, tripwire files or automatic updates, does what those settings say.

ellis-scan only reads files and reports. It does not change, move or delete them.

What Ellis does only when you choose it. For example:
- moving files to quarantine, restoring them, or deleting them
- stopping or blocking programs, and removing start-up entries
- changing Windows security settings ("Harden Windows"), and undoing that
- creating restore points, and restarting into the Microsoft Defender Offline scan
- cleaning up temporary files, and installing updates for your apps through winget
- uninstalling Ellis

Any of these can stop a program, a device or part of Windows from working, or lose something you needed, if it is the wrong choice for your computer. Most of them can be undone. Some cannot: a deleted file is gone, and undoing "Harden Windows" leaves some settings as Ellis set them (the page lists which). If the computer is managed by an employer, a school or another organisation, ask its IT staff first.

Getting Ellis onto your computer. Ellis is not code-signed, so Windows SmartScreen, your browser or your antivirus may warn about it or block it. Whether you continue is up to you. Before you do, compare the file's SHA-256 with the one on the official release page. If they differ, do not run it. Never switch your protection off to install Ellis.

Keep backups of anything that matters to you, somewhere other than this computer.


4. RATINGS ARE OPINIONS, AND ELLIS IS A SECOND OPINION

- Ellis can miss threats. "Nothing found" does not mean that nothing is there.
- Ellis can rate safe files as risky.
- It does not replace Microsoft Defender or any other antivirus. Keep yours switched on.
- No antivirus testing lab has certified or tested it.

Ellis's ratings, labels and messages, such as "Suspicious", "High risk" or "Reported as malware", are automated opinions. They are made by published rules from the reasons Ellis shows, by a program that knows nothing else about the file. They are not statements of fact about any file, program, company or person, however short a message is.

"Reported as malware" means that a source outside Ellis's own scoring says so, and nothing more. Ellis uses it when one of these is true:
- The file's fingerprint is on a threat list (abuse.ch's, the short list that comes with Ellis, or one you added), or Microsoft Defender or an online look-up you switched on reports the file as malware.
- The file was downloaded from, or contains, a web address or site that such a list gives as spreading malware.
- The file contains the published markers of a documented malware family.
- An archive holds a file for which one of these is true.

About a browser extension Ellis says "This is malware" when the maker of the browser or a threat list names it, when such a list names a script in it, or when it contacts a server that is on such a list. That means the same, and nothing more.

The reasons name the source. Sources can be wrong or out of date, and a harmless file can contain a listed address or marker: a security article or a block list, for example. DETECTIONS explains how ratings work and how to dispute one.

Nothing Ellis shows you is professional security, legal or technical advice.


5. WHAT THE AUTHORS DO NOT PROMISE, AND DO NOT TAKE RESPONSIBILITY FOR

This section is subject to section 1. It is a disclaimer of warranty and a limitation of liability of the kind section 7(a) of the GPL allows, and it adds to sections 15 and 16 of the GPL.

Ellis is given away free, as it is. The authors give no warranty of any kind, express or implied. They do not promise that Ellis is accurate, complete, reliable or free of faults, that it is fit for your purpose, or that it will stay available.

The authors do not accept responsibility for loss or damage that comes from getting, installing, using, not being able to use, or removing Ellis. For example:
- malware that Ellis missed
- a safe file or program that Ellis rated wrongly, moved, paused or blocked
- lost or damaged files, and lost unsaved work
- a program, a device or Windows that stops working
- lost time, money or business

This is so even if a mistake or carelessness of the authors caused it, whatever the legal basis of the claim (contract, negligence or anything else), and even if the authors were told that it could happen.

Whether to take these risks is your decision. If you do not want to take them, do not use Ellis.


6. SERVICES AND SOFTWARE OF OTHERS

- Online look-ups and threat lists (CIRCL, Team Cymru, VirusTotal and abuse.ch) are off until you turn them on or add a key. They are run by others, under their own terms and privacy policies. If you use them, you deal with those services yourself, with your own keys. VirusTotal's free keys, abuse.ch's free access and Team Cymru's look-up are for non-commercial use: check their terms before you use them at work.
- GitHub hosts Ellis and its updates, under its own terms.
- Updates for your other apps come through Microsoft's winget. When you press Update, Ellis accepts, for you, the licence terms of each app you chose and the terms of the source it comes from. The update check accepts the sources' terms for you. If you have not agreed to those terms, do not use these two functions.
- Microsoft Defender works under your own Windows settings, also when Ellis asks it about a file.

The authors do not control these services and programs, and section 5 covers them too.


7. USE IT LAWFULLY, AND FAIRLY TO OTHER PEOPLE

Only on computers that are yours to manage. Use Ellis only on a computer you own or are allowed to manage. It looks at the computer it runs on, and at drives and network folders connected to it when you choose them.

Other people who use the computer. Ellis keeps a record, on that computer, of programs that start, of commands that look suspicious, of some connections they make and of the extensions in the browsers of your Windows account. If other people use the computer, tell them that Ellis is on it and what it records. Do not put it on someone else's computer without their agreement, and never use it to watch anyone: in many places, including parts of Australia, that is a crime. Employers have to follow workplace surveillance laws, which can require written notice to staff in advance.

Cryptography. Ellis uses standard, published cryptography: to fingerprint files, to check digital signatures, to notice when its own files were changed, to keep your service keys encrypted on your computer (by Windows), and to connect securely to GitHub and to the services you turn on. It has no encryption of its own design.

Exports and sanctions. Ellis is published openly, for anyone to download. Laws on exports and sanctions may still apply to what you do with it; following them is up to you. The authors do not provide help, custom versions or anything else to people or organisations they know to be under Australian or United Nations sanctions. This is a notice, not a restriction on your GPL rights.

Ellis is intended for adults. Younger people should use it with a parent or guardian.


8. MODIFIED VERSIONS, THE ELLIS NAME, AND OFFICIAL COPIES

These are additional terms under section 7 of the GPL. They apply to anyone who conveys Ellis or a modified version of it:
- (b) Keep these notices. Keep the copyright notice, LICENSES.txt, these terms and the "no warranty" notices in every copy you convey.
- (c) Mark modified versions. A modified version must be clearly marked as changed, and must not be presented as an official release of Ellis. This includes its program name, installer name, window titles and download page.
- (d) Don't use the authors for publicity. Do not use the names of the authors or contributors to promote a modified version.
- (e) No trademark rights. The GPL does not grant any right to use the name "Ellis", the Ellis logo or the characters Akari and Pixel as the name or brand of a modified version. You may still say truthfully that your version is based on Ellis. See TRADEMARKS.
- (f) Promises you make are yours. If you convey Ellis or a modified version and take on contractual liability to the recipients (for example a warranty or a support contract), you must indemnify the authors against any liability that those promises put directly on them.

Official copies of Ellis come only from the official GitHub releases of this project. Copies from anywhere else, and modified versions, are not from the authors, and the authors cannot vouch for them.


9. NO SUPPORT OR UPDATES PROMISED

Ellis is a volunteer project. The authors do not promise support, answers, fixes or updates, or that Ellis will stay available. See SUPPORT.


10. NOT A COMMERCIAL PRODUCT

Ellis is free and open-source software, developed and supplied outside the course of any commercial activity. The authors do not sell it, charge for it, sell support for it or advertise in it. They have no paid edition, and they do not collect personal data through it.


11. CHANGES

A new version of Ellis may come with new terms, and asks you again when the main points change. The terms for a copy of Ellis are the ones that came with it. Changes apply only to later versions: you may keep using an earlier release under the terms that came with it.


Copyright (C) 2026 Riza Karlsen.
