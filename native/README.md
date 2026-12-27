# Ellis — native Windows build (WPF)

Ellis's window, rebuilt with native WPF controls in C# on .NET 10. No browser, no WebView, no embedded web server.
Since 1.7.0 this is the Ellis that is released: `Ellis-Setup-<version>.exe` is this program.
The tested Python engine (the same `app.py` / `engine.py` code as the web build) runs as a hidden child process
and the window talks to it over a pipe.

## Layout

| Path | What it is |
|---|---|
| `EllisNative\` | The WPF project (`Ellis.csproj`): `App.xaml.cs` (start-up, single instance, Explorer scan requests), `MainWindow.cs` (sidebar, status bar, notices, tray icon), `Core\` (state store, formatting, theme, Akari logic, shared flows, staged settings), `Controls\Akari.cs`, `Views\` (one file per page), `Setup\` (Setup and the uninstaller), `Themes\Styles.xaml`, `Resources\` |
| `EllisPack\` | `Ellis.Pack.dll`: only `engine.zip`, so that it is in memory while the engine is unpacked and not all the time |
| `engine\uninstall_host.py` | What the uninstaller needs from Python: the hardening record, releasing Gatekeeper's locks, undoing hardening |
| `engine\engine_host.py` | Runs Ellis's `Api` over JSON lines on stdin/stdout instead of pywebview |
| `build-engine.ps1` | Packs the engine (signed python.exe renamed `ellis-engine.exe`, trimmed stdlib, yara, Pillow, Ellis sources from the folder above) into `EllisNative\Resources\engine.zip`, and writes the other generated resources: `engine-info.json` (what is in the zip), `setup-rules.json` (from `agreement.py` and `TERMS.md`) and `akari\` (PNG frames from `ui\akari`) |
| `release.ps1` | The release build: checks, engine, `Ellis.exe`, the sandboxed Setup test, then `dist\` with `Ellis-Setup-<version>.exe`, `aegis_model.json` and `SHA256.txt` |
| `tests\setup-e2e.ps1` | Installs, updates and uninstalls in a sandbox (`ELLIS_SETUP_SANDBOX`: its own registry key and folders) |

The generated resources and the build output are not in the repository (see `.gitignore`).

## Build

A release, from the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File native\release.ps1 -Py "C:\path\to\python3.13\python.exe"
```

While working on the window:

```powershell
native\build-engine.ps1 -Py "C:\path\to\python3.13\python.exe"   # first, and when the Python sources change
dotnet build native\EllisNative\Ellis.csproj
```

Needs the .NET 10 SDK and Python 3.13 with yara-python and Pillow. The exe runs on a clean Windows 10/11 x64 PC
with nothing else installed. `Ellis.csproj`'s version must match `app.py`'s; `release.ps1` checks it.

## Setup and uninstall

`Ellis.exe` is also its own Setup and uninstaller, a port of `installer\setup.py` and `installer\uninstall.py` with
the same wizard pages, command lines, exit codes, registry entries and installed-files list:

- Run as `Ellis-Setup-*.exe`, or with `--setup`, it is Setup: it copies itself to `<folder>\Ellis.exe`
  (default `%LOCALAPPDATA%\Programs\Ellis`, no administrator rights). `--silent --accept-terms`, `--dir`,
  `--no-shortcuts`, `--no-register`, `--desktop-shortcut`, `--autostart`, `--launch` and `--update` work as before,
  so 1.6.0's "Update now" installs 1.7.0 unchanged. Installing over 1.6.0 removes its `_internal` folder and
  `uninstall.exe`, and keeps the data folder.
- With `--uninstall` (the Apps entry) it is the uninstaller. It runs from a copy in `%TEMP%` so it can remove
  `Ellis.exe`, and the copy deletes itself afterwards. `--quiet`, `--delete-data`, `--delete-quarantine`,
  `--files-only` and `--install-dir` work as before.

## Differences from the web build

- **Engine process.** The engine is an embedded Python runtime unpacked on first start to
  `%LOCALAPPDATA%\Ellis\native\engine-<hash>\` and shown in Task Manager as `ellis-engine.exe`. It is not
  PyInstaller: a PyInstaller-frozen engine was quarantined by Malwarebytes as "Ransom.Filecoder.Python" (a
  heuristic for frozen Python), so the signed python.exe runs Ellis's readable source instead.
- **Data folder.** `%LOCALAPPDATA%\Ellis` (not `%AppData%`), the same folder and file formats as the web build,
  so settings, quarantine and history carry over. Window-only extras live in `%LOCALAPPDATA%\Ellis\native\`.
- **One Ellis at a time.** It uses the same single-instance lock as the web build: if the installed Ellis is
  running, starting this one shows that one instead.
- **Updates** work as in the web build: Ellis downloads `Ellis-Setup-<version>.exe`, checks it against the
  release's `SHA256.txt` and runs it with `--update --launch`. An update now keeps the desktop shortcut and
  start-up entry. When Ellis runs from somewhere other than an install, "Update now" opens the release page.
- **Explorer menu.** "Scan with Ellis" uses `Ellis.exe`'s icon and command (not the engine's).
- **Akari** plays PNG frame sequences (WPF cannot play animated WebP); same art, same timings.
- **Tables** are WPF DataGrids: same columns, sorting, Ctrl/Shift selection and keys, plus Space (toggle a row)
  and Home/End.
- **Small visual approximations.** Letter-spacing on mono capitals is gone; the year-tier streak ring is a
  rotating gradient border with no floating embers; the Modern/Legacy previews in Settings are simple drawings.
- **Memory.** On a test PC the window used about 156 MB private after every page had been opened, against about
  390 MB for the web build's window and WebView2 processes. `Ellis.exe` is not compressed (.NET would keep the
  unpacked libraries in memory), the packed engine is only loaded to unpack it, and Akari's animations are only kept
  while she can be seen.
- Debug builds have a `--snap <folder>` switch that renders every page to PNG files (a test aid; not in Release).
