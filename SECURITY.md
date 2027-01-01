# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

1. Open this repository's **Security** tab.
2. Click **Report a vulnerability**. This is GitHub's private vulnerability reporting, so only the maintainers can see your report.

Please include:
- the Ellis version (shown in **Settings > Data and about**)
- your Windows version
- the steps to reproduce the problem
- what an attacker could gain from it

Ellis is maintained by one person in their own time. The aim is to acknowledge a report within a few days, and to fix or disclose it within 90 days. You'll be kept up to date along the way. Credit in the release notes is yours if you want it.

Confirmed vulnerabilities get a GitHub security advisory once a fixed release is out, with a CVE where one is appropriate.

## Supported versions

Only the latest release gets security fixes. Please update before reporting.

## What counts

Problems in Ellis's own code are in scope, for example:
- a way for a web page, a scanned file, another user or a non-admin program to make Ellis run code
- a way to gain administrator rights through Ellis
- a way to delete or change files outside what Ellis is meant to touch
- a way to make Ellis send data it says it doesn't send

Two things are not in scope:
- **Malware that Ellis doesn't detect (false negatives) and safe files that it flags (false positives).** Please report these as normal issues, and **never attach live malware**: give its SHA-256 instead.
- **Bugs in third-party components** (Python, .NET with WPF and Windows Forms, Pillow, YARA). Please report those upstream as well.

## False positives, abuse reports and antivirus vendors

- **A file wrongly rated, or a rating you dispute:** open an issue (it's public) or use the private channel below. [DETECTIONS.md](DETECTIONS.md) explains what to include.
- **Antivirus vendors** whose product flags Ellis or its rule files: please use the private channel below, and include the detection name and the SHA-256. The rule files are text that describes malware, not malware.
- **Abuse:** if you think Ellis, its repository or a copy of it is being used to cause harm, use the private channel below.

Never attach live malware to anything, including private reports. Give its SHA-256 instead.

## Other private reports

The same private channel (**Security > Report a vulnerability**) is also for:
- **Fake or tampered copies of Ellis**, such as a download site or installer that pretends to be Ellis. Include the link and the file's SHA-256.
- **Rating disputes from software publishers** who would rather not post publicly. [DETECTIONS.md](DETECTIONS.md#if-you-publish-the-software) says what happens with them.
- **Something posted in this project about you or your company** that is untrue, or that shows personal details. Say which post it is and what is wrong with it.
- **Legal notices about the project's content.** Copyright notices can also go through [GitHub's DMCA process](https://docs.github.com/site-policy/content-removal-policies/dmca-takedown-policy).

## Safe harbour

Good-faith research on your own PC, following this policy, is welcome. Please don't test against other people's computers or data, and give a reasonable time for a fix before you publish details.

If you research in good faith and follow this policy, the author will not take legal action against you or ask anyone else to. This can't bind third parties or authorities.
