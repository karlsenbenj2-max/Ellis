# Governance

## Who runs Ellis

Ellis is maintained by its volunteer authors ("The Ellis authors"). The maintainers decide what is merged and released. They use the project's GitHub account, and don't publish personal contact details. Project contact goes through GitHub: issues, and private vulnerability reporting for security problems.

## Funding and commercial status

Ellis is free and open-source software. It is developed and supplied **outside the course of any commercial activity**:
- No price, paid edition, paid features, or early or private builds for payers.
- No advertising, affiliate links or bundled offers.
- No paid support.
- No collecting or selling of personal data: Ellis has no telemetry, and online look-ups are off by default.

If the project ever accepts voluntary donations, they won't buy anything. Every release, fix and feature stays public and free for everyone.

These rules keep Ellis what it is: a free community tool, with no commercial interest in how any file or program is rated (see [DETECTIONS.md](DETECTIONS.md)). Any change to them would be announced in advance in the changelog, together with the legal review that change would need first.

## Releases

- Every release is built by GitHub Actions from a public tag ([`.github/workflows/release.yml`](.github/workflows/release.yml)), with pinned build tools.
- The release notes give the SHA-256 checksums.
- Each installer carries a signed build-provenance attestation, which proves which commit and workflow built it. Anyone can check it:

  ```
  gh attestation verify Ellis-Setup.exe --repo <owner>/<repo>
  ```

- The source code for every release stays available at its tag for as long as that release is offered.

## If the project stops

If the maintainers stop working on Ellis, they will say so in the README and archive the repository. They won't hand the name, the repository or the release channel to anyone without announcing it publicly first. Existing releases keep working, and the GPL lets anyone continue the code under a different name (see [TRADEMARKS.md](TRADEMARKS.md)).
