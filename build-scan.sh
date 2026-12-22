#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
# Builds ellis-scan, the command-line file checker, for Linux or macOS into dist/ellis-scan-<version>-<platform>.tar.gz.
#   python3 -m pip install --require-hashes -r requirements-scan.txt
#   ./build-scan.sh
# Set ELLIS_PYTHON to choose the Python (default python3).
set -euo pipefail
cd "$(dirname "$0")"
PY="${ELLIS_PYTHON:-python3}"
VERSION="$(sed -n "s/^VERSION = '\([0-9.]*\)'.*/\1/p" ellis_scan.py)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  PLAT=linux-x86_64 ;;
  Darwin-arm64)  PLAT=macos-arm64 ;;
  *)             PLAT="$(uname -s | tr A-Z a-z)-$(uname -m)" ;;
esac
NAME="ellis-scan-$VERSION-$PLAT"
rm -rf build/ellis-scan "dist/$NAME" "dist/$NAME.tar.gz"
"$PY" -m PyInstaller --noconfirm --clean --onefile --name ellis-scan \
  --workpath build/ellis-scan --distpath "dist/$NAME" --specpath build/ellis-scan \
  --add-data "$PWD/yara_rules/ellis.yar:yara_rules" \
  --add-data "$PWD/aegis_model.json:." --hidden-import aegis --hidden-import updater \
  --hidden-import yararules --collect-binaries yara \
  ellis_scan.py
cp LICENSE "dist/$NAME/LICENSE.txt"
cp LICENSES.txt "dist/$NAME/LICENSES.txt"
cp -r licenses "dist/$NAME/licenses"
cp TERMS.md "dist/$NAME/TERMS.txt"
cp PRIVACY.md "dist/$NAME/PRIVACY.txt"
cp DETECTIONS.md "dist/$NAME/DETECTIONS.txt"
cat > "dist/$NAME/README.txt" <<TXT
ellis-scan $VERSION ($PLAT)

Checks files for Windows threats (programs, scripts, shortcuts, documents and archives). It works offline:
nothing leaves this computer unless you run --check-update, which asks GitHub for the newest version. It never
changes, moves or deletes a file.

  ./ellis-scan ~/Downloads            check a folder
  ./ellis-scan --json file.exe        one JSON line per file
  ./ellis-scan --rules                show the main points of the terms

Exit codes: 0 nothing rated Medium or above, 1 something was, 2 error, 3 the terms were not confirmed,
4 nothing rated Medium or above, but something could not be fully checked.

Linux: to look inside 7z, RAR and CAB archives, install bsdtar (Debian/Ubuntu: sudo apt install libarchive-tools).

macOS: this build is not signed by Apple. The first time, macOS may say it "cannot be opened". Open
System Settings > Privacy & Security and choose "Allow Anyway" for ellis-scan, then run it again. Or, in Terminal:
  xattr -d com.apple.quarantine ./ellis-scan

Ellis is free software under the GNU GPL, version 3 or later (LICENSE.txt), and comes with no warranty.
Terms of use: TERMS.txt. How files are rated: DETECTIONS.txt. Source code: https://github.com/karlsenbenj2-max/Ellis
Not affiliated with or endorsed by Microsoft or Apple.
TXT
# The binary carries the time it was built, so only the archive layout is made reproducible here.
tar -C dist -czf "dist/$NAME.tar.gz" "$NAME"
echo "built dist/$NAME.tar.gz"
