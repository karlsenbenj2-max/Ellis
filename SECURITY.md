# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

1. Open this repository's **Security** tab.
2. Click **Report a vulnerability**. This is GitHub's private vulnerability reporting, so only the maintainers can see your report.

Please include:
- the Ellis version (shown in **Settings > About**)
- your Windows version
- the steps to reproduce the problem
- what an attacker could gain from it

Reports get an acknowledgement as soon as possible, and you'll be kept up to date on the fix. Credit in the release notes is yours if you want it.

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
- **Bugs in third-party components** (Python, pywebview, pystray, YARA, WebView2). Please report those upstream as well.

## Safe harbour

Good-faith research on your own PC, following this policy, is welcome. Please don't test against other people's computers or data, and give a reasonable time for a fix before you publish details.
