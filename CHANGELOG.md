# Changelog

All notable changes to Ellis. Each version's installer is built from the matching tag (see [GOVERNANCE.md](GOVERNANCE.md)).

## 1.1.0

First public release.

- **Downloads:** each release has `Ellis-Setup.exe`, a copy named with the version, and `SHA256.txt`. They're built and self-tested by GitHub Actions from the release tag, and carry a signed build-provenance attestation.
- **Setup:** a Terms step shows the [terms of use and disclaimer](TERMS.md). Setup installs only after you accept them. Scripted installs need `--silent --accept-terms`.
- **Ratings:**
  - Heuristic ratings are now labelled "High risk" and "Very high risk", not "Likely malicious" and "Very likely malicious".
  - "Known malware" is now "Listed as known malware", and says which source listed it.
  - Each risky file shows a note that its rating is an automated opinion and can be wrong. See [DETECTIONS.md](DETECTIONS.md).
- **Security fixes** from the 1.0.3 review:
  - Web requests only follow redirects to HTTPS, and to the same host for API calls.
  - Team Cymru alone no longer marks a file as known malware.
  - Windows tools are run from System32 by full path.
  - Folders that are too broad (such as all of Downloads) can't be allowed.
  - Exported CSVs can't trigger spreadsheet formulas.
  - Keys that Windows can't encrypt aren't saved.
  - A content security policy is set on every page.
  - The uninstaller now checks every path it removes.
- **Legal and project files:**
  - [LICENSE](LICENSE) (GPL-3.0-or-later)
  - [LICENSES.txt](LICENSES.txt), with full licence texts in `licenses/`
  - [TERMS.md](TERMS.md), [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md)
  - [DETECTIONS.md](DETECTIONS.md), [TRADEMARKS.md](TRADEMARKS.md), [GOVERNANCE.md](GOVERNANCE.md)
  - [CONTRIBUTING.md](CONTRIBUTING.md) (sign-off required), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SUPPORT.md](SUPPORT.md)
- Publisher is now "The Ellis authors".
