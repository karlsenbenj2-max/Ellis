ELLIS - TERMS OF USE AND DISCLAIMER
===================================

Terms version 4, 12 December 2026

Please read these terms before you download, install or use Ellis.

By downloading, installing, running or using Ellis, you confirm that you have read these terms, understand them and accept them. If you do not accept them, do not download, install or use Ellis.

"Ellis" means the Ellis software, its installer, its uninstaller, ellis-scan (its command-line file checker, published for Linux and macOS) and its documentation. "The authors" means Riza Karlsen and everyone who has contributed to Ellis.

Ellis is published by an individual in Australia. There is no company behind it. To contact the publisher, use the Ellis repository on GitHub: open an issue, or, for anything private (security problems, fake copies, legal notices), use Security > Report a vulnerability. See SECURITY.md.

The documents these terms refer to (PRIVACY, DETECTIONS, TRADEMARKS and SUPPORT) are in the source code as .md files, and in the install folder as .txt files.


THE RULES IN SHORT

The app, Setup and ellis-scan ask "Do you agree to these rules?" and show this list before you start. The numbered sections below are the full terms; if anything here seems to differ from them, the full terms apply.

1. Ellis is free and comes with no warranty. It is given "as is".
2. You use Ellis at your own risk. To the extent the law allows, the authors are not responsible for any damage to your device, loss of data or other loss that comes from using it.
3. You are responsible for the choices you make in Ellis, such as what you quarantine, delete, stop or change, and for keeping backups of anything that matters to you.
4. You use Ellis only on computers you own or are allowed to manage.
5. Ratings are automated opinions and can be wrong. Ellis does not replace your antivirus: keep it switched on.
6. If you turn on online checks, you follow the terms of those services.
7. You use Ellis lawfully: not to harm other people or their computers, and not where export or sanctions laws forbid it.
8. Nothing in these rules takes away rights you have under consumer law that cannot be excluded, or under the GPL licence.
9. The full Terms of Use (TERMS) apply. By agreeing, you confirm you have read them.

1. FREE SOFTWARE, PROVIDED "AS IS"

Ellis is free software under the GNU General Public License, version 3 or later (the "GPL"). It is given away free of charge and is provided "AS IS", without warranty of any kind, express or implied. This includes, but is not limited to:
- any warranty of merchantability
- any warranty of fitness for a particular purpose
- any warranty of non-infringement
- any warranty that Ellis will be accurate, reliable, error-free, uninterrupted or free of defects

How these terms relate to the GPL:
- These terms are additional terms under section 7 of the GPL. Sections 1 to 4 and 9 add a warranty disclaimer and a limitation of liability (section 7(a)). Section 6 covers modified versions and names (sections 7(b) to 7(f)).
- The rest of these terms are information and notices, not conditions of the licence.
- Accepting these terms in Setup means you acknowledge them. It is not a condition of your rights under the GPL, and nothing here takes away any right the GPL gives you.
- If these terms and the GPL ever conflict, the GPL prevails.


2. YOU USE ELLIS AT YOUR OWN RISK

You decide to download, install and use Ellis. You accept all risk that comes from that decision, including:
- Downloading and running a program from the internet.
- Overriding warnings. Ellis is not code-signed, so Windows SmartScreen, your browser or your antivirus may warn about it or block it. If you choose "More info" and "Run anyway", "Keep" or any similar option, that is your own decision, and you accept the risk of it. The same goes for allowing ellis-scan on macOS in Privacy & Security, or removing its quarantine attribute.
- Checking the download. Check that the installer's SHA-256 matches the one published on the official release page. If it doesn't, do not run it.
- Every action you take in Ellis, including:
  - moving files to quarantine or deleting them
  - stopping programs
  - removing start-up entries
  - changing Windows security settings ("Harden Windows") and undoing them
  - creating restore points
  - restarting into the Microsoft Defender Offline scan
  - installing updates through winget
  - uninstalling Ellis

  Ellis asks before it changes anything important, but the decision is yours. If your computer is managed by an employer, school or other organisation, ask its IT staff before changing security settings.
- Automatic quarantine. Ellis moves a file to quarantine without asking only when all of these are true: it is rated Critical, it matches known malware as section 3 defines it (a threat list, Microsoft Defender, an online look-up or the published markers of a documented malware family), and it is in a folder your user account can write to. This is on by default. You can turn it off in Real-time protection, and you can restore any quarantined file from Quarantine until you delete it.

Keep backups of anything that matters to you before you use Ellis.


3. NO GUARANTEE OF SECURITY, AND RATINGS ARE OPINIONS

Ellis is a second opinion, not a complete security product:
- It can miss threats.
- It can flag safe files as risky (false positives). Acting on a false positive, for example quarantining a file a program needs, can stop that program from working.
- It does not replace Microsoft Defender or any other antivirus. Keep yours switched on.
- It has not been certified or tested by any antivirus testing lab.

Ellis's ratings, labels and messages (such as "Suspicious", "High risk" or "matches known malware") are automated opinions, made by published rules from the reasons Ellis shows. They are not statements of fact about any file, program, company or person, however shortly a message is worded.

"Known malware" in Ellis means a match, and nothing more. Ellis uses the words when one of these is true:
- The file's fingerprint is on a threat list (your own, or one from abuse.ch), or Microsoft Defender or an online look-up you switched on reports it as malware.
- The file was downloaded from, or contains, a web address that a threat list gives as spreading malware, or a site on your own threat list.
- The file contains the published markers of a documented malware family.

A match reports what that list, service or marker says. Lists and services can be wrong or out of date, and a harmless file can contain a listed address or marker: a security article or a block list, for example. How ratings work, and how to dispute one, is explained in DETECTIONS.md.

Nothing Ellis shows you is professional security, legal or technical advice.


4. LIMITATION OF LIABILITY

To the maximum extent permitted by applicable law, the authors are not liable to you or anyone else for any damages or losses. This applies however they are caused and under any theory of liability (contract, tort, negligence or otherwise). It covers:
- direct, indirect, incidental, special, consequential or punitive damages
- loss or corruption of data
- damage to your computer, its operating system or its programs
- infection by malware
- lost time, profits or business

It covers damages or losses that arise from downloading, installing, running, using, being unable to use, or uninstalling Ellis. It applies even if the authors were told such damage was possible.


5. ONLINE SERVICES

Ellis can use third-party services if you switch them on: CIRCL, Team Cymru, VirusTotal and abuse.ch. Those services are run by others, under their own terms and privacy policies:
- You are responsible for following those terms, including any "non-commercial use only" limits that come with your own API keys. Businesses may need a paid licence from those services.
- The authors do not control those services, and are not responsible for their availability, their results or how they handle what they receive.


6. MODIFIED VERSIONS, THE ELLIS NAME, AND OFFICIAL COPIES

These are additional terms under section 7 of the GPL. They apply to anyone who conveys Ellis or a modified version of it:
- (b) Keep these notices. Keep the copyright notice, LICENSES.txt, these terms and the "no warranty" notices in every copy you convey.
- (c) Mark modified versions. A modified version must be clearly marked as changed, and must not be presented as an official release of Ellis. This includes its program name, installer name, window titles and download page.
- (d) Don't use the authors for publicity. Do not use the names of the authors or contributors to promote a modified version.
- (e) No trademark rights. The GPL does not grant any right to use the name "Ellis", the shield logo or the Pixel mascot as the name or brand of a modified version. You may still say truthfully that your version is based on Ellis. See TRADEMARKS.md.
- (f) Indemnify the authors for promises you make. If you convey Ellis or a modified version and take on contractual liability to the recipients (for example a warranty or a support contract), you must indemnify the authors against any liability that those promises put directly on them.

Official copies of Ellis come only from the official GitHub releases of this project. The authors are not responsible for copies obtained anywhere else, or for modified versions.


7. YOUR RESPONSIBILITY TO USE IT LAWFULLY

You are responsible for using Ellis lawfully where you are, and only on computers you own or are authorised to manage. Ellis only examines the computer it runs on.

Ellis uses cryptography only for hashing and signature checks. It is a defensive tool, published openly. You are responsible for following the laws where you use it, including export and sanctions laws. Do not use it to support anyone subject to Australian or United Nations sanctions.

Ellis is intended for adults. Younger people should use it with a parent or guardian.


8. NO SUPPORT OR UPDATES PROMISED

Ellis is a volunteer project. The authors have no obligation to provide support, answer questions, fix problems, release updates, or keep Ellis or its download available. See SUPPORT.md.


9. YOUR LOCAL LAWS

Some countries and states do not allow some warranties to be excluded, or some liability to be limited. Consumer-protection laws are an example. Where that is the case:
- These terms apply to the fullest extent the law allows.
- Nothing in them limits any liability that cannot lawfully be limited.

Nothing in these terms excludes, restricts or modifies any right, remedy or guarantee (including under the Australian Consumer Law) that cannot lawfully be excluded or limited.

If any part of these terms cannot be enforced, the rest still applies.


10. NOT A COMMERCIAL PRODUCT

Ellis is free and open-source software, developed and supplied outside the course of any commercial activity:
- The authors do not sell it, charge for it, sell support for it or advertise in it.
- They do not collect personal data through it.
- They have no paid edition.


11. CHANGES

New versions of Ellis may come with updated terms. The terms that apply to a copy of Ellis are the ones included with that copy, as TERMS.txt in the install folder. Changes apply only to later versions: you may keep using an earlier release under the terms that came with it.


Copyright (C) 2026 Riza Karlsen.
