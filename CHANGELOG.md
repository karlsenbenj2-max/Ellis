# Changelog

All notable changes to Ellis. Each version's installer is built from the matching tag (see [GOVERNANCE.md](GOVERNANCE.md)).

### Names

Every generation of Ellis is called after a gemstone, a harder one each time. From Topaz on, the number behind the name is the version number. Earlier versions got their names
afterwards; their tags and download files keep the old numbers.

| Name | Version numbers |
|---|---|
| Ellis Amber 1.0 to 1.7 | 1.1.0 to 1.3.0 |
| Ellis Opal 2.0 to 2.8 | 1.4.0 to 1.6.1 |
| Ellis Jade 3.0 to 3.9 | 1.7.0 to 1.7.9 |
| Ellis Garnet 4.0 to 4.15 | 1.8.0 to 1.8.15 |
| Ellis Topaz 5 | 5.0.0 and later |

## 5.0.0

In short:

1. **A new window** in the style of a terminal, light or dark. Home shows what Ellis checks while it does it, and the whole window can be used with the
   keyboard alone. The looks from before are still in Settings. The round **?** button answers questions about Ellis, without the internet.
2. **Ellis watches your browser extensions** and tells you, in plain words, when one behaves like malware. Tools lists them all.
3. **Ellis looks into far more kinds of files:** scripts in many languages, project folders, mails, Office macros, add-ins and packages.
4. **Fewer false alarms and much faster scans.** Several files are checked at a time, and files that did not change since the last scan are not read again.
5. **New terms of use.** They say more exactly what Ellis does by itself, so Ellis asks you once to read the main points again.

Everything in detail:

- **New:** finds project folders that start a harmful command as soon as they are opened in an editor, used by an AI assistant or by Git, or
  when their packages are installed. Quick and Full scans did not look into these files until now.
- **New:** finds programs in JavaScript, Python and other languages that fetch code and run it inside themselves, and ones that send a
  programmer's keys, wallets or sign-ins away or take commands from a stranger's address.
- **New:** finds browser extensions that send your cookies, passwords or what you type to a stranger, or swap a copied wallet address.
  The System check reads the scripts of the extensions in your browsers for it, which can take up to 20 seconds more.
- **New:** finds Go modules and Rust crates that fetch and start a program as soon as you build with them, and the same in C#, Java and Lua.
- **New:** finds PowerShell, batch, VBScript and AutoHotkey scripts that send your keys, sign-ins or wallets away or swap a copied wallet address.
- **New:** finds chat bots that run whatever somebody writes to them as a command on your PC.
- **Fixed:** PowerShell scripts with many line breaks in their texts were called disguised.
- **New:** finds npm packages and project folders whose install command fetches code and runs it with Node.js or Python.
- **New:** finds Office macros, HTA, WSF and JScript files that send your saved passwords away or take commands from the internet.
- **New:** finds AutoHotkey and AutoIt scripts that record what you type and send it away.
- **New:** finds PowerShell, VBScript, AutoHotkey and AutoIt scripts that send your saved passwords away by mail, FTP or in a roundabout way.
- **Fixed:** a program that copies itself to a folder is no longer mistaken for one that spreads over USB sticks.
- **New:** recognises more disguised names, such as photo.heic.exe, invoice.pdf.iso and svch0st.exe.
- **Fixed:** archives, app packages and signed programs whose download broke off no longer get warnings for what is missing.
- **Fixed:** a very long manual page was a warning because it names a command in one chapter and Ctrl+V in another.
- **Fixed:** a program that looks harmless to Aegis is no longer a warning only because of what it could do. ReShade, an add-on for games, was rated High.
- **Faster:** a large scan reads up to twelve files at a time, and on ordinary PCs about a third more than before. 90% of a test scan was done after 6 seconds, not 9.
- **Stricter:** a signature of an unknown publisher no longer hides a program that Aegis is almost certain about. It is rated Medium at least.
- **Faster:** a script that an archive holds several times is read once. Packages of templates take half the time.
- **Faster:** large JavaScript files take about a tenth less time to check, with the same ratings.
- **Fixed:** four wrong "Suspicious" ratings, found among 57,124 installed files of other makers: a signed library packed with UPX, an unsigned library of Microsoft, and two large JavaScript programs.
- **Changed:** Aegis, the learned check of programs, now rates a program High when it is almost certain, not only Medium. None of 89,995 harmless programs it was tried on came that far, and 62% of 90,000 harmful ones did.
- **Fixed:** When the Ellis engine ended by itself, protection stayed off until you closed Ellis and opened it again. Ellis now starts it again by itself, up to three times in ten minutes, and says how long nothing was being watched.
- **Fixed:** On a screen narrower than the window, such as one that stands upright, Ellis opened wider than that screen, with the close button out of reach. The window now fits the screen it opens on.
- **Changed:** The window has more room. Lines, lists, tables, buttons and the menu stand further apart, small text is larger in the Terminal look, pages have wider margins, and Ellis opens in a larger window where the screen allows it. The **?** button now stands at the foot of the menu, with its name beside it, so pages use their full height.
- **New:** a round **?** button (or F1) opens a panel where you can ask about Ellis in your own words. About 180 answers were prepared for it, and some tell what is the case on this PC, such as whether protection is on and what the last scan found. When Ellis is not sure, it offers the nearest questions instead of guessing. Nothing is sent or stored.
- **Faster:** the parts of the system check run at the same time, and it no longer reads programs and extensions again that did not change. A warning about an unchanged file is remembered for a week, too.
- **New:** the Terminal look, which Ellis now starts with. Home shows how many things were checked today, hour by hour, and a live log of them; a running scan shows file after file. Windows, Glass, Modern and Legacy are still in Settings, Appearance.
- **Changed:** A large scan reads up to eight files at the same time, in processes of its own at low priority, instead of one after the other. In a full-screen game or on battery it is two. The results are the same.
- **Changed:** Ellis remembers files it found clean for about a month and has room for a million of them (100,000 before). Until now every new week and every new threat list had all of them read again. Now the fingerprint of each unchanged file is compared with the lists of today in every scan, its signature is looked at again every week, and the file itself is read again when the rules change, and after four to eight weeks in any case.
- **Changed:** While a large scan waits for an answer of Microsoft Defender about one file, it goes on with others.
- **Changed:** the daily check, its streak and its reminders are gone. Ellis now reminds you of one check, the weekly one, which does everything the daily one did and more. "Check my PC" on Home works as often as you like. First-time set-up has one page less.
- **Changed:** web pages and scripts are checked a little sooner.
- **Improved:** Very large scripts with long lines of arithmetic are checked up to twice as fast, with the same results.
- **Fixed:** When Windows shut down before changes in Settings were applied, they were lost without a word. The next start says so.
- **Changed:** Checking programs takes a third to half less processor time, with the same ratings.
- **Fixed:** Two unusual ways to put code into a picture (.svg) went without a word.
- **Changed:** The window keeps long event logs in less memory (about 12 MB less with 20,000 events).
- **Fixed:** In Scan results and System check, sorting or filtering the list left only one of several chosen rows chosen. Screen readers now say the level of each line on Home, and a notice can be copied with the keyboard.
- **Fixed:** When a browser extension or a small kind of file is too large to be read in full, Ellis says so instead of only "OK".
- **Fixed:** The System check called PawnIO, the driver of newer hardware monitors, weak although no list of weak drivers names it.
- **Changed:** A downloaded program whose signing certificate is less than 30 days old gets less trust for its signature, and programs that pretend to come from OpenAI or Anthropic are noticed.
- **Changed:** Spectre, which is off unless you switch it on, remembers programs in less memory (about 11 MB less with 50,000 of them).
- **Changed:** Once no file has been checked for a minute, Ellis gives memory back to Windows that it kept ready (5 to 15 MB).
- **Changed:** The terms of use say more exactly what Ellis does by itself: Gatekeeper pauses a program for 3 seconds at most and cannot pause every program, Ellis notes which extensions your browsers have, and what "This is malware" means for an extension. Ellis asks everyone once to read the main points again.
- **Fixed:** The documents now say when Ellis speaks up about a browser extension (when it behaves like malware, gets new rights or is listed as malware, and only while real-time protection is on), how it rates extensions, and that it remembers a removed one for 30 days.
- **Fixed:** DETECTION-CHANGES.md and this file said that Aegis was trained and measured on twice as many programs as it really was. The published training data (EMBER2024) lists every program twice since August 2025. The percentages stay as they are, because each program was counted twice.
- **Fixed:** DETECTIONS.md gave too good a figure for the learned check (Aegis) on the hardest malware. Most of those samples come from weeks the model learned from. On weeks it hadn't seen, it caught 7 of 192, about 4%, and not 42%.
- **New:** Ellis watches your browser extensions. It remembers what each one looked like, and tells you when a new one or a changed one behaves like malware, or when the browser's maker lists it as malware. Harmless new ones only stand in the event log, without a pop-up.
- **New:** "Your browser extensions" under Tools: every extension on this PC, whether it is malware, why, and what it may do, in plain words.
- **Improved:** the system check reads the scripts of well-known extensions too, and compares each script with the checksum of the store.
- **Fixed:** larger text that is set in Windows (Settings > Accessibility > Text size) now counts in Ellis, in Setup and in the uninstaller. Before, Ellis took no notice of it.
- **Fixed:** closing Ellis, or quitting it from its icon, with changes that were not applied asks first. Before, they were lost without a word. An update waits for them too.
- **Fixed:** file names with hidden characters that turn the text around ("exe.pdf" for a program) are shown with these characters written out, as [U+202E], in the window, in notifications, in Windows' own questions and in exports.
- **Improved:** the download of an update goes on where it broke off, a few times, instead of starting from nothing. A connection that only drips is given up after about two minutes instead of holding everything up.
- **Improved:** a double click, or Enter held a little too long, counts as one press. It can no longer confirm the question that has just opened, or start the same thing twice.
- **Improved:** a window whose screen was unplugged comes back to one that is there, and a name that is cut off shows all of it under the mouse.
- **Improved:** filler, odd spellings and long detours hide less in shell scripts, PHP pages, mails, Visual Basic files and sign-in pages.
- **New:** versions have names. This one is Ellis Topaz 5.0. See [Names](#names).
- **New:** Ellis follows Windows' contrast themes: whatever look you chose, it then uses the colours of the theme.
- **New:** lists can be sorted with the keyboard: Tab to the headings, arrow keys to move, Enter or Space to sort. A screen reader says how the list is sorted.
- **Fixed:** Home said "On" and "checked" when Ellis had stopped answering or one of the checks was off. It now says what is known.
- **Improved:** the cards of every page end at the same place.
- **Fixed:** false alarms on add-ons that answer other programs on the PC, on notes that install a tool the way its maker says, on donation buttons that copy an address, on PCs that a company sends to its own proxy, on sign-in pages for a server on this PC, and on the copy of Windows kept for Windows Sandbox.
- **Fixed:** a false alarm on batch files that are a PowerShell script as well and hand their own file to PowerShell, such as `vcpkg-init.cmd` of Visual Studio.
- **Fixed:** a tiny, specially made file could keep a scan busy for a very long time or take gigabytes of memory (saved Python objects, disk images, Windows images).
- **Improved:** harmful parts hidden behind hundreds of harmless ones are found in saved Python objects, AI models, Blender scenes, Access databases, disk images, winmail.dat and registry files. What is too much to read is said.
- **Fixed:** a single odd entry in the registry, which any program can make, ended the whole check of what starts with Windows.
- **Fixed:** the system check could say that the firewall is off when a security suite brings its own, and that it is on when a policy had switched it off or its service was stopped.
- **Fixed:** false warnings in the system check: programs with names such as ssms.exe, Windows installed on another drive, Windows' own task that removes old file sharing, current versions of Avast and AVG, and extensions added by a company.
- **Fixed:** on Windows in other languages, parts of the system check and of the Device page could stay empty, and "no updates" was shown as an error.
- **Improved:** the system check says so when it could not read the scheduled tasks, WMI, the last update or BitLocker, instead of saying nothing.
- **Improved:** Harden Windows leaves Remote Desktop on while you are using the PC through it, and the advice about Secure Boot and the administrator account says what to do first.
- **Fixed:** right after an update, the ransomware tripwire could raise an alarm over a bait file that an earlier power cut had emptied, or one it had already warned about.
- **Fixed:** Setup checks that there is room for the whole of Ellis before it replaces the version you have. On a nearly full disk, the old one could be gone and the new one unable to start.
- **Fixed:** an update that finds the disk full says so instead of "Check your connection", and the installer of the last update no longer stays on the disk.
- **Fixed:** if Ellis cannot save its notes, it no longer changes its look at every start.
- **New look: Windows.** Ellis now looks and behaves like Windows 11's own apps: flat, in Windows' text sizes and colours, light or dark as Windows is set. An Ellis with the usual look of before gets it once and says so; whoever chose Legacy or another colour keeps that. Glass, Modern and Legacy stay in Settings, Appearance.
- **Improved:** Setup, the uninstaller and the first-run pages have the same new look as the window.
- **New Home:** one card with the state of the protection, then what needs attention, then a list of how things stand, each line leading to its page. The box "This PC" is gone; the data folder stands in Settings, Data and about.
- **New scan page:** the scans stand in one list with what each of them checks. A running scan shows its progress, time, items and detections in plain cards, and "New scan" stands above the results.
- **New menu:** Settings stands at the foot, next to the state of the protection. The simple view has a line "Show all pages".
- **Changed:** Akari is in the window only when switched on: Settings, Appearance, Show Akari.
- **Improved:** in all looks, a clear frame shows which button or line has the keyboard.
- **Fixed:** one short, specially made line in an installer script (.nsi) could keep a scan busy for good, and several other small files for up to a minute.
- **Improved:** scripts that call the same command under another name, or keep the address and the data in a table, are recognised as well.
- **Improved:** the whole window can be used with the keyboard: a list is one stop for the Tab key, Enter opens pages and tabs, Escape leaves the details, and the keyboard stays where it was when a page is drawn again. Screen readers get names and results they missed.
- **Improved:** harmful parts can no longer be hidden behind heaps of harmless ones in Excel files, Office documents, help files, installers, programs, add-ins, mails and several rarer kinds of file; where Ellis does reach a limit, it says so.
- **Fixed:** two kinds of specially made files could keep a scan busy for up to a minute, and a damaged old Excel file could end the check of that file with an error.
- **Improved:** Ellis tries to read the script inside programs made with AutoIt and inside .a3x files, and rates it like the script itself. This is new and has not been tried on genuine files yet; where it does not work, Ellis says as before that it cannot read the code.
- **Improved:** .NET programs that start a hidden part of themselves through a second, less known way are rated Medium; they got no points before.
- **Fixed:** a false ransomware alarm when the drive with your Documents folder was pulled out, or not back yet after sleep.
- **Fixed:** Gatekeeper could keep a program paused too long when Windows put the clock back, and did not ask when its warning could not be shown.
- **Fixed:** on a nearly full disk Rewind goes on with the smaller files instead of giving up after twenty large ones, and clears up half-written copies.
- **Fixed:** a second ransomware alarm within 30 days promised 30 more days of saved versions; now it names the days that are left.
- **Fixed:** deleting all versions that Rewind has saved gave an error when another program had one of them open for a moment.
- **Fixed:** the event log forgot things: the window kept only the newest 3,000 entries and the saved history 5,000 instead of the promised 30 days, and the oldest went first, even when they said that malware was found. Now it is up to 50,000 entries of the last 30 days (20,000 of them in the window), and when it is full the least important go first. It is cleaned up when it reaches about 100 MB. The Event log page names the limit.
- **Fixed:** the two lists of Ellis's own errors can no longer grow without end.
- **Improved:** finds .NET programs that unscramble a hidden program with a method of their own and start it from memory.
- **Improved:** Home with a screen reader: a change of the protection is read out, and a button under "Needs attention" keeps the focus when Home is updated.
- **Improved:** finds scripts in all common languages that send away the sign-ins Windows has saved.
- **Fixed:** a harmful script or web page could get a low score when much filler stood in front of it, such as thousands of empty lines.
- **Improved:** a heap of harmless files inside a .NET program can no longer hide a harmful one, and scripts in it are found under any name.
- **Improved:** scripts, web pages and large packages are checked 14 to 40 % faster, with the same results.
- **Improved:** the window moves softly: pages slide in, the marker in the menu glides to the open page, and a scan shows its progress in a ring that ends in a tick or a warning sign. If animations are switched off in Windows, nothing moves.
- **Improved:** scripts can no longer hide behind well-known addresses where anybody can upload, behind a licence remark or behind a word about localhost.
- **Fixed:** a small Word document made for it could make a scan hang. Four other slow spots in presentations, tables and zip files are gone as well.
- **Improved:** more hidden places in winmail.dat, old Excel and PowerPoint files and macro sheets are read.
- **Improved:** .NET programs: hidden programs inside are unpacked and checked, and loading one into memory to start it is noticed in many more forms.
- **Added:** when a bait file was touched, Rewind keeps the versions it holds for 30 days, also when it is full.
- **Fixed:** a bait file that was changed while Ellis was closed sets off the alarm at the next start.
- **Added:** attachments inside a `winmail.dat` from Outlook are opened and checked.
- **Added:** PowerPoint shapes that run a command, old Excel macro sheets that run by themselves, and add-ins that a document brings along are noticed.
- **Added:** files dropped into Word, Excel and PowerPoint documents are opened and checked.
- **Fixed:** zip archives with a wrong number in a header, which Windows opens anyway, are checked in full.
- **Fixed:** what Ellis found inside a program no longer gets lost when data or a signature follows the program.
- **Fixed:** small, deliberately damaged installers, help files and programs can no longer stall a scan or end it early.
- **Fixed:** programs with an honest name close to one of Windows (Ssms.exe, Service1.exe) or with two endings (PortableGit.7z.exe) are not called disguised,
  and the name of a program in an archive no longer counts twice.
- **Fixed:** one file that Rewind could not save (too large for the room left on the disk) kept all files after it from being saved, unnoticed.
- **Fixed:** after a restore that failed because the file was open, Rewind no longer set your current version aside for good.
- **Fixed:** Gatekeeper lets a paused program continue at once when its check cannot start because the PC is out of memory.
- **New:** opens packages for Debian and Ubuntu (.deb), as WSL uses them.
- **New:** reads the script in programs made from PowerShell scripts, and the files that .NET programs carry inside.
- **New:** reads the script in programs made with AutoHotkey and the command of setups made with IExpress, 7-Zip and WinRAR.
- **New:** reads the pages in compiled help files (.chm) and what they start.
- **New:** looks inside Excel add-ins that are programs, and notices a changed start file of Discord.
- **New:** reads the JavaScript in programs made with Bun, Node.js, pkg and nexe.
- **New:** reads what an installer package (.msi) runs and writes to the registry while it installs, not only the files in it.
- **Fixed:** fewer false alarms about old Windows fonts, app packages without a signature and files with search rules.
- **Fixed:** the libraries of Windows (Documents, Music, Pictures …) are no longer said to open a remote folder.
- **New:** finds more of what packed Python programs do, and reads compiled Python files.
- **New:** reads Java programs and game mods class by class and finds those that steal sign-ins or fetch and run code.
- **Better:** the tricks with zip files that hide a program are also found in 7z, RAR, TAR and CAB files.
- **New:** finds more kinds of browser extensions that spy on you.
- **New:** finds shortcuts that misuse harmless programs to open something foreign.
- **New:** finds Office macros that fetch templates, copy or mail themselves. Workbooks whose macros only do office work no longer cause a warning.
- **New:** reads the text of saved mails: links that lie, senders that are not who they say, login forms and "press Windows+R" tricks.
- **New:** finds many more back doors for web servers (PHP, ASP, JSP, Perl, Ruby), also when they hide in a picture.
- **New:** reads the scripts that installers are built from (Inno Setup, NSIS, WiX).
- **New:** reads registry files (`.reg`) entry by entry, and no longer warns about ones that only start an ordinary program with Windows.
- **New:** finds zip files that are packed to fool you, for example a shortcut next to hidden programs or a note that says to turn off your antivirus.
- **New:** finds files that secretly order an AI assistant to work against you, userscripts that steal cookies, and back doors in scripts for FiveM and Garry's Mod.
- **New:** finds fake login pages and pictures that come with mails, for example one in the name of Microsoft that sends your password elsewhere.
- **New:** warns about folders, calendar entries and Windows Sandbox files that fetch from a stranger's computer or open your whole drive.
- **New:** finds scripts that hide their real code in a picture, a font, the registry or characters nobody can see.
- **New:** warns when a script sets up AnyDesk, RustDesk, ScreenConnect or a similar program without asking, as scammers do to get into a PC.
- **New:** finds scripts for AutoHotkey, AutoIt, Node.js, Lua and Python that slip code into other programs, or copy the saved passwords of Windows from memory.
- **New:** finds programs and scripts that copy themselves somewhere else, hide the copy and start it with Windows.
- **New:** finds more kinds of remote control: programs that run commands which reach them over a chat service, mail, a web page or an open connection.
- **New:** finds programs that send your saved passwords or wallets away by chat bot, mail, FTP or cloud storage, also when they copy or pack them first.
- **New:** reads code in R, Julia, Ruby, Perl, PHP, Groovy, Dart, Nim, Scala, MATLAB and Visual Basic for programs that are fetched and started, and finds
  PHP pages that run whatever a visitor sends.
- **Fixed:** code given to Ruby, Perl or PHP on a command line was read as another language; R and Julia are known now too.
- **New:** finds Python and Node.js programs that swap a copied wallet address for another one, or send pictures of your screen to a chat.
- **Better:** looks for the same signs in the code of Electron programs, in user scripts (Tampermonkey) and in the settings of AI tools; finds
  login pages that send your password to a stranger's chat.
- **Better:** harmful commands for Linux and macOS are found inside build files and program code, not only in shell scripts; and the settings of
  more tools for programmers (JetBrains, Visual Studio, Nx, nodemon, dev containers and others) are read. Instructions for AI assistants, too.
- **New:** finds more of the rarer ways in which scripts make a program start with Windows.
- **Clearer:** Settings and the README now say that Gatekeeper lets a program go on when its check takes longer than 3 seconds. That was so before.

## 1.8.15

- **Changed:** "Block it" closes and blocks a program also when it was let go while the question was still open. Until now Ellis only said
  that it was too late.
- **New:** Rewind can save camera RAW photos too (Settings, off at first). They get at most half of its space.
- **Changed:** Gatekeeper no longer asks about Microsoft Store games whose program file Windows lets nobody read (`storeapp.py`).

## 1.8.14

- **New:** finds commands whose letters a script moved to other places and puts back when it runs (`shuffled.py`).
- **New:** opens commands and programs that a script carries encrypted when the key is in the same script: AES, 3DES, RC4, Fernet, CryptoJS,
  OpenSSL and PowerShell's SecureString (`locked.py`).
- **New:** rates shell scripts for Linux, macOS and Git Bash by what they would do, also in archives (`unixcode.py`). Until now they were
  hardly rated at all.
- **New:** reads commands hidden with a key that changes by a rule of the script's own, whatever the rule is (`keyrule.py`).

## 1.8.13

- **New:** opens `.zst` files that ask for more than 128 MB of memory (packed with `--long`). Windows itself refuses them.
- **New:** finds commands and programs that a script puts right in a loop of its own (`ownloop.py`). Ellis works out the key by itself.
- **Fixed:** a harmful script could hide behind thousands of harmless ones of another kind in a `.tar.gz` or an installer.
- **Changed:** more files of an archive with thousands of scripts are checked in full, as long as there is time.
- **Changed:** the learned check takes less memory and is about a quarter faster. Its scores are the same.
- **Changed:** of a program over 256 MB in an archive, the first 256 MB are checked instead of 64 MB.

## 1.8.12

- **The simple view never leaves out a setting that is in use.** Online look-ups that are on, a protection that is off, a saved key or a trusted launcher stay visible in Settings. The free abuse.ch key, which Ellis recommends, is always there.
- "Threat lists are out of date" on Home and the tip under Check a link open the right setting.
- The simple view leaves the points, fingerprint and ID out of the details of a quarantined file too, as it does on the Scan page.
- When Ellis was closed or the PC went off in the middle of a scan, a temporary copy of an archive (up to 1 GB) could stay in Ellis's data folder for good. Ellis now deletes such copies when it starts.
- Ellis skips files that have not changed since the last scan. With more than 30,000 files to check (a large Downloads folder with program code, for example) that never worked, and each "Check my PC" read them all again. There is now room for 100,000 files in about the same memory, and with even more, as many as fit are skipped.
- Temporary files that were deleted between listing and checking no longer count as "could not be scanned".
- Files that can never be checked completely (a few gigabytes, or packed in a way Ellis cannot undo) took minutes in every daily
  check. When two checks come to the same, Ellis keeps that result for the rest of the week, and still says "not fully checked".
- Folders with several Python programs are scanned in about 40% less time: exact copies of a file that had nothing in it are taken apart once per scan.
- **New: Ellis looks inside AI models and Blender scenes.** A model (`.pkl`, `.pt`, `.ckpt`, `.joblib`, `.keras`, `.h5`, `.gguf`) or a scene (`.blend`) from the internet can run a command as soon as a program loads it. Ellis finds such commands without loading the file.
- Ellis reads the commands in instructions for AI assistants (`SKILL.md`, `AGENTS.md`, `.cursorrules`), and in scripts of Godot, Adobe programs, 3ds Max, Maya and AutoCAD, C# source, `.yml`, `.toml`, `.mof`, `.rdp` and Dockerfiles.
- **Fixed:** harmful commands in `package.json`, `tasks.json` and similar files were missed when the file lay in a folder of an archive, as in every zip from GitHub, or in a `.tgz`, `.tar.gz`, `.7z`, `.rar`, `.cab` or `.iso`, as in every npm package; and a harmful script behind hundreds of harmless ones, in archives and in disk images.
- Ellis also checks playlists that load a file from a stranger's share (Windows can send your sign-in there), Excel's database queries (`.oqy`, `.rqy`, `.odc`) and changes to installers (`.mst`).
- Ellis uses much less memory on a PC with many files: what it remembers of 30,000 checked files took 79 MB, now 21 MB, and nothing while there is nothing to check.
- Large game mods and other archives with thousands of small files are checked completely, and no longer called "not fully checked".
- System check: what an uninstalled program left in the start-up list is a small note now, and so are the signed drivers that CPU-Z and similar tools unpack; they cause no warning either.
- System check: an untouched hosts file that begins with a byte-order mark is no longer called changed, blocking advertisements in it is no redirect, and well-known extensions that another program had the browser fetch from its store (Malwarebytes Browser Guard, Google Docs Offline) are no longer flagged.
- **Fixed:** a harmful script or web page could hide behind tens of megabytes of harmless text. Ellis looks through all of it now.
- **Fixed:** `.tar.gz` and `.tar.xz` files are checked to the end. Only the first 64 MB of what they unpack to were read, so one
  large file at the front hid everything after it. Large archives inside archives, mails, calendar files, OneNote files, RTF and
  old Office documents are read further, too.
- **Fixed:** a crafted large JavaScript file could hold up its scan for a minute.
- Web pages that save a hidden file: files of any usual size are taken out and checked (1.5 MB before). Large notebooks are read.
- In archives the small files are opened first, so large harmless ones cannot use up the time.
- Programs of up to 256 MB inside an archive are checked whole, with their signature and what a setup carries (64 MB before).
- **Fixed:** PDFs over 16 MB, such as scanned books, are checked to the end and no longer say "not fully checked".
- Setups of large Electron apps are read up to the app itself, which lies at the end, and an unsigned one is no longer
  "suspicious" for its size alone.
- Setup packages of Chrome, Brave and others are no longer "suspicious": inside an archive, their signature was not accepted
  because of its older kind of time stamp.
- Fewer false alarms for programs made with Electron, for Hugging Face's command line tool, for NVIDIA's CUDA tools and for the Firebase and Mono libraries in Unity games. What the browser engine in them can do (follow keys, copy the screen, change its own privileges) counts a fifth, so NZXT CAM, SteelSeries GG, Medal and CrosshairX are no longer Suspicious, and an unsigned app is no longer High for that alone. The app's own code is still checked and counts in full.
- The text of very large programs is searched up to 256 MB (was 160 MB).
- The largest CUDA library of PyTorch and a game library that its maker signed with a certificate of its own are no longer Suspicious.
- Archives in archives are opened seven levels deep instead of four, so more is found, and a setup that brings another setup is no longer called a "ZIP BOMB".
- A large zip inside another archive is no longer said to hide files when Ellis read only its first part.
- Narrator says what the filter box on the Scan page is for. Every control on every page is now checked for this.

## 1.8.11

- **One button on Home: Check my PC.** It runs the threat scan and the system check one after the other. The first one of a day is your daily check, and you can repeat it as often as you like. The single checks are still there, under "More checks".
- **Every result starts with what to do**, in one or two plain sentences, with the main button right below. The reasons, the score and the file's details come after it.
- **Set-up has three steps instead of eight.** The other five (free keys, the daily check, stronger Windows settings and the tour) are one press away on its last page, and stay in the menu.
- **The security score explains itself.** "What lowers it?" on Home lists what costs points in the last system check, how many, and what to do about it.
- **A finding opens the right page.** Where the advice names a page of Windows Security, Windows Settings or Ellis's own Harden Windows, a button takes you there.
- **A simple view and a full one.** The simple view leaves out what needs some knowledge: points, fingerprints, keys, the names of Ellis's own parts and two pages of the menu. It never hides a risk, and Ellis protects in the same way. A new Ellis starts with it; yours keeps showing everything. The switch is below the menu.
- **Larger text.** Settings, General: Normal, Large and Extra large. The whole window grows with the text.
- **Settings has tabs and a search box.** The search looks through all of them, and knows other words for some settings.
- The caution on Blocked programs shows only when a program is paused or blocked.

## 1.8.10

- **Glass is the look for everyone now.** 1.8.9 gave it only to a new Ellis. An Ellis that shows the usual Modern look switches to Glass once, at the first start of this version, and says so. Legacy, and Modern in another colour than Ember, stay as they are. To go back: Settings, Appearance, Modern; that choice is kept.

## 1.8.9

- **A glass look, and four colours to choose from.** Settings, Appearance: Glass lays see-through cards over a soft light. Glass and Modern (the look of 1.8.8) come in Ember (the usual orange), Ocean, Violet and Sakura. Text stays readable in every one, and red, orange, yellow and green beside a result still always mean its risk. A new Ellis, and Setup, start with Glass. An Ellis that you already have keeps its look until you choose another.
- On a laptop with Windows set to 150%, the whole menu fits again: "Settings" was half hidden behind the picture of Akari, who now gets a little smaller there.
- Ellis needs a little less processor time while it only watches (about 2% of one processor core). On Windows 11 24H2 and newer, listing the running programs costs less than a tenth of what it did. It looks as often as before.
- **A crash of the PC no longer empties what Ellis has just saved.** When Windows crashed or lost power within seconds of a save, some files could be left holding only zeros: files that Rewind had put back, the protection history, the list of programs seen before, results of earlier scans, a downloaded detection model, and Ellis's own files right after an update. Ellis now waits until they are on the disk. The first entry in the history after a crash is not lost any more either.
- **Ellis says so when Windows blocks a part of it.** Smart App Control, or a rule on a managed PC, can block programs that are not signed. If that hit the named rules (YARA), Ellis found less and said nothing; if it hit the engine, the message did not explain it. Both are told in plain words now, and files checked without the named rules are checked again later.

## 1.8.8

- **The window has a new look.** Calmer colours, one typeface, rounded cards, icons in the menu, and one clear state with the security score on Home. The strip along the top is gone, because the menu already says whether real-time protection is on. Every page, button and setting is still where it was. Setup looks the same way.
- **Windows images in their smallest form (`.esd`, LZMS) are opened and checked.** Ellis only said that they were not checked.
- **Access databases (`.mdb`, `.accdb` and their relatives) are looked at.** Ellis reads their macros, and commands that other macros or fields hold. Databases that are locked with a password, or hold their macros only in compiled form, are reported as not fully checked.

## 1.8.7

- **Commands that switch Microsoft Defender off, or have it skip a whole drive or all programs, are High by themselves.** Leaving out one folder of your own stays at Medium.
- **Fewer false alarms about web pages:** install guides with a copy button, lists of keyboard shortcuts and articles about the "paste this command" trick are left alone.
- **Projects from the internet:** Ellis reads the commands in Makefiles, CMake, Gradle, Ant, Maven and other build files, in hooks of Git, and in program code (Rust, Go, Java and more).
- **Disguised commands are read by their real name:** cut up, backwards, with swapped letters, made of numbers, or encoded several times. This also works on the command line of a running program, in shortcuts, in Office macros and in .NET programs, even when the program decodes the command with a function of its own.
- **More typical acts of harmful scripts are recognised:** exchanged wallet addresses, documents packed and sent away, a remote shell in JavaScript, everything in the user folder deleted, and others.
- **More kinds of Office files are looked at in a scan.** Excel add-ins (`.xla`), PowerPoint shows and templates (`.pps`, `.pot`, `.ppa`), Publisher, Visio and Project files, and LibreOffice documents were left out of the scan of a folder, although Ellis could already read the macros in most of them.
- **Macros in more places.** Ellis now reads the macros of LibreOffice and OpenOffice documents, and those of Word documents that were saved as a web page (`.mht`) or as XML. Links in `.xlsb` files that start a program are recognised too.
- **Provisioning packages (`.ppkg`) are opened**, and the command they run while they set up Windows is rated.
- **Disc images (`.iso`) made with Windows' own tools are opened and checked.** Ellis could not read the list of files that Windows shows (UDF) and only said "not checked".
- **Documents that attack the old Equation Editor or load an object from the web are recognised, also in RTF.**
- **Attachments are found in saved e-mails that are not written by the rules.**
- **Macros in old Office files are read even when their pieces lie scattered over the file.**
- **Cabinets (`.cab`) with an unusual list of files are opened** instead of only being called damaged. Some large installers are checked more completely for the same reason.
- **Programs that hide what they can do behind odd headers are read as Windows reads them.** Functions that a program loads only when it needs them count as well.
- **Shortcuts that start a program in a folder on another computer are recognised.**
- **Gatekeeper blocks a program's file also when its permissions change at that very moment.** Now and then blocking failed with "The data area passed to a system call is too small", most easily when several copies of the program were running.
- **Shortcuts that show one program and start another are recognised.**
- **Zips that hide files from their own list no longer look empty.** Windows' Explorer unpacked some of them although Ellis saw nothing inside.
- **Internet shortcuts that open a Windows tool or a file on another computer are recognised.** A shortcut to a file on your own PC is no longer called a network share.
- **More kinds of files that Windows opens on a double-click are checked:** extensions of Visual Studio and LibreOffice, older LibreOffice documents, theme packs, `.xar`, `.xht`, `.udl`, `.wcx`, `.osdx` and `.xbap`.
- **Windows images (`.wim`) are opened and checked.** Those packed with LZMS cannot be read; Ellis then says that they were not checked.
- **Code that Python runs by itself is read:** the `import` lines of `.pth` files, notebooks (`.ipynb`) and Python apps (`.pyz`). In archives and in a full scan, Ellis also looks at the commands that TypeScript, PHP, Ruby, Perl, Gradle and shell scripts hand to Windows.
- **Web pages saved as one file (`.mht`) are really read.** Browsers write the page into such a file in an encoded form, which Ellis did not decode, so it missed what the page does. Files hidden in one, and files in the old `.uue` form, are checked too.
- **17 more harmful acts are recognised in scripts and commands,** among them: a script that copies itself to USB sticks or other computers, back doors on the sign-in screen, stopping a security program from starting, drivers and libraries out of folders that any program can write to, sending internet traffic through a stranger's computer, and locking the Task Manager.
- **Ellis now reads the code of .NET programs.** Many password stealers and remote-control programs are written in .NET, and until now Ellis saw little of what they do. It goes through their code on paper, without running it, and recognises among other things: switching off Defender, stealing browser passwords, recording the keyboard and sending it away, loading a hidden program into memory, putting code into another program, and spreading to USB sticks.
- **Scripts in Python, JavaScript, Lua, AutoIt and AutoHotkey, and C# code inside a script, that change Windows without starting a command are recognised.** Before, Ellis mostly saw such changes only when a script used a command for them: switching off Defender or the administrator prompt, locking the Task Manager, copying itself to USB sticks or into the start-up folder and more.
- **More ways to start with Windows are recognised,** such as a changed screen saver, a hidden command in the profile of PowerShell, or a file that a script in any of seven languages puts into the start-up folder.
- **Stolen keys and logins count more.** A script that sends away the keys of several services, all environment variables, or browser cookies and game logins is now High instead of Medium.
- **Fewer false alarms:** installing a tool with the command on its maker's page (uv, Scoop, Bun, Claude Code and others) and reading a web service with `curl` and Python give no warning any more, nor does a script that puts an ordinary shortcut into the start-up folder. Looking up the password of your own Wi-Fi network was rated High and is no reason any more. Setting a debugger for a program of your own counts less.
- Fewer false alarms about scripts with pictures in them (VS Code, Vite, Playwright), npm packages, and the installers of Forge and NeoForge.
- No more warnings about the uninstallers (`unins000.exe`) of programs whose makers do not sign them.
- A program that was not downloaded completely is said to be cut off.
- Fewer false alarms about unsigned installers of Electron apps, unsigned games and Unity games, Java's own library, Git for Windows, Blender, hardware monitors, apps with a built-in browser, and AI packages for Python.
- On Windows 11, Ellis looks into zip files that use the newer Zstandard, XZ or PPMd packing, and into single files packed as `.zst`.
- Ellis checks the digital signature of programs inside archives and setups too, so a download with signed programs of a known maker gives fewer false alarms.

## 1.8.6

- **Files inside mails, notebooks and PDFs are now opened and checked.** Until now Ellis did not look at the attachments of a mail saved by Outlook (`.msg`), at the files on a OneNote page (only their names), at those attached to a PDF (only the names of programs and scripts) or in a calendar entry (`.ics`). They are now rated like any other file, also when the mail is inside an archive or attached to another mail.
- **Documents that start a program without a macro are recognised.** A field in a Word file, or a link in an Excel file, can ask "another program" for a value, and that program can be `cmd` with any command (Windows calls this DDE). Ellis now sees this in `.docx`, `.doc`, `.rtf`, `.xlsx`, `.xls` and `.csv` files, also when the field is cut into pieces or spelled with numbers, and rates the command too. Links to other documents or to trading programs give no points.
- **More kinds of archives are opened:** `.tar.zst` and `.tzst` (Windows 11 opens these itself), `.lzma`, `.cpio` and `.lzh`. A 7z, RAR or CAB archive inside another archive or a mail is now opened too, instead of only being reported as not checked.
- **Ellis needs much less memory while its window is out of sight.** The driver of the graphics card keeps 60 to 100 MB in every program that draws with it. A minute after nobody can see the window any more, Ellis now lets go of the card, and it takes the card back as soon as the window can be seen.
- **Ellis no longer draws for nobody when it starts behind a game.** Windows then keeps the game in front, but Ellis believed its own window was in use and went on drawing, at about 4.5% of one processor core. Now it asks Windows, and a covered window takes 0.4%.
- **Real-time protection takes less processor time while nothing happens.** The list of running programs is only read again when a program started or ended.
- **Real-time protection no longer pauses when programs go online.** The first time a program from a user folder opened a connection, the same loop that looks for new programs, files and ransomware scanned it, which can take seconds. After signing in, when many programs go online, this added up. These scans now run beside it, as do those of new start-up entries, and so does the question to Windows whether Microsoft Defender is on, which took more than a second every 5 minutes.
- **A list of programs that Windows does not give no longer makes every running program look new.** Before, Ellis would have checked all of them again at once.

## 1.8.5

- **The Ellis window no longer stays blank after Windows' display program crashed.** When `dwm.exe`, the part of Windows that draws the screen, crashes and starts again, a fault in Microsoft's window toolkit can leave a program's window blank until it is closed. Ellis now notices this, closes and opens again by itself, and tells you why. Protection pauses for the few seconds that takes.

## 1.8.4

- **Fewer false alarms about apps made with Electron.** The Claude app was rated Suspicious in a scan. Many such apps hold the fingerprint of their own code in the signed program file. Ellis now checks it, and when all of the code is unchanged and a well-known publisher signed it, the signature counts for the code too. A command that an app only shows in an install guide no longer counts as one that it runs.
- **Ellis no longer rates its own program Suspicious.** Its installer had a kilobyte in it that Ellis could not place. It is a harmless leftover of the tool that packs .NET programs, and Ellis now recognises it.
- **Stop works at once,** also while Ellis is reading a very large file. It could take several seconds.
- **Ellis needs less memory the longer it runs.** After checking large programs it kept word lists that took over 10 MB each, up to 16 of them. Each now takes less than 1 MB.
- **The Ellis window needs less memory.** The icon beside the clock is made with Windows' own functions instead of a whole second window toolkit, Akari's pictures are only kept while she can be seen, and the packed engine is only loaded when it has to be unpacked (once after an update). The program is also no longer compressed: Windows can use its parts straight from the file instead of keeping unpacked copies in memory. In a test the window took 156 MB instead of 297. The download is bigger for it, about 180 MB instead of 118.

## 1.8.3

- **Scans recognise many more dangerous scripts before you start them.** Ellis already knew techniques such as switching off Defender, stealing saved passwords or opening your PC to someone else, but only noticed them once a script was running. It now finds them in script files, registry files and shortcuts as well. There are new rules for Python and JavaScript too.
- **Ellis reads the commands inside other files.** A scheduled task, a build project, the install script of a package, the settings of VS Code, a style sheet, an Office macro or a program in Python, JavaScript, Lua, AutoIt or AutoHotkey can hand a harmful command to Windows. Ellis now cuts such commands out and checks them like a script of their own.
- **Ellis sees through disguised scripts.** Attackers rarely write a harmful command plainly: they encode or compress it, write it backwards or as numbers, cut it into pieces or swap its letters. Ellis now undoes this, layer by layer, and rates what comes out. It only works on the text and never runs any of it. In a test with 60 known techniques in 34 disguises it recognised 98 in 100, up from 21.
- **Code typed into a command is read as well.** Python, Node.js, `mshta` and others can be given code on their command line, without any file. Ellis now reads it, also when it is disguised, in running programs, services, start-up entries and the Run box. It stays quiet about ordinary code, which developers and coding assistants run all day.
- **Scripts that start programs without end** until the PC stops responding are recognised in more forms: batch files in one line, PowerShell, VBScript, JavaScript and Python, also when they are hidden or inside another file. A setup that starts itself once more as an administrator is no longer taken for one.
- **Web pages that hide a harmful command or file.** Ellis now reads what a page puts on your clipboard to paste, and what it builds for you to save, also when the page hides it first. Fake "are you human" checks that copy a command are rated High.
- **Programs hidden inside scripts.** A script can carry a whole program in its own text and unpack it when it runs. Ellis now takes that program out in memory, without running anything, and checks it like any other file. It also finds programs that are compressed, cut into pieces, written backwards or scrambled.
- **Programs saved as plain text.** A program can be kept in a `.txt`, `.log` or other text file as rows of letters or numbers, or dressed up as a certificate (`.crt`, `.pem`). One Windows command turns it back into a program. Ellis now finds these, also in a Full scan, and checks the program inside. None of 50,000 ordinary text files on a real PC was flagged.
- **Scripts under a harmless name.** A harmful script can lie on the PC as `notes.txt` or `photo.jpg` until something runs it. Ellis now recognises such files by how their lines are built and rates them like a script. A guide that explains a command is still just text.
- **C# code inside PowerShell scripts.** PowerShell can compile C# while it runs, and attackers use that to reach parts of Windows a script normally can't. Ellis now reads that code with rules of its own, in scripts, in running commands and in build files.
- **Ellis looks inside more setup programs.** Many setups are made with NSIS or Inno Setup. Until now Ellis could only say that it hadn't checked what was in them. It now opens them without running anything, checks the files they would install, and reads which commands their script starts. If a setup can't be opened, for example because it needs a password, Ellis says so.
- **Large JavaScript programs are no false alarm any more.** The program files of Visual Studio Code were rated High, because single words that also occur in malware are scattered over 26 MB. Such words now count together only where they stand close together. A harmful part hidden in a large file is still found.
- **A few of Windows' own files are no longer flagged,** such as WebView2's library. Their signature can only be checked inside Microsoft, but Windows also lists them in a signed catalog, and Ellis now looks there too.
- **`install_tools.bat`, which comes with Node.js, is no longer flagged.** It runs the official installer of Chocolatey.
- **Fewer false alarms about the keyboard.** A script that only waits for a hot key, or blocks the Windows key, is no longer taken for one that records what you type.
- **Large programs are checked about two to four times as fast.** All words that Ellis looks for in a program are now searched in one pass. The first check of the programs that start with Windows gains most from this. The ratings stay the same.
- **Fewer false alarms about files that well-known programs bring along.** FFmpeg, the shader compiler of Electron apps, CUDA libraries that come with PyTorch, .NET's own `comhost.dll`, the Java that Minecraft uses and large Minecraft mods were rated Medium without a good reason.
- **VBScript files are read more closely.** Ellis now follows a command that a script first puts into a variable, and one with quotes inside it.
- **Tools that only ask which Chrome profile was used last are no longer flagged,** such as Playwright.
- **The old `nuget.exe` that comes with many Electron projects is no longer flagged.** This goes only for exactly that file.
- **All files in a .NET program that is one single file are checked,** up to 2,000. Before, Ellis stopped after 300, so it left out more than half of Proton Drive. Each of them is checked in about two thirds of the time.
- **Saved install guides are no longer flagged.** A page that only shows a command, such as the install guide of a developer tool, was rated Medium or even High. A browser cannot run what it shows.
- **Large JavaScript files are checked faster,** in about 40% less time.
- **Fewer false alarms.** Rating thousands of files of ordinary programs showed what Ellis got wrong: shortcuts to PowerShell, help files, Minecraft and its mods, VS Code, installers that download from their maker, and more. In samples of such files, Ellis warned about 1 in 100 before and about 1 in 500 now.
- **More Python programs are judged by what is inside.** Ellis 1.8.2 knew the starters of one version of PyInstaller. It now knows those of all versions from 3.6 to 6.22.3, for 32-bit, 64-bit and ARM.
- **A threat list that is cut off while downloading is no longer thrown away.** Ellis uses the part that arrived, and says in Settings and in the Event log that only a part came.
- **The list of malware links keeps the right ones when it is full.** Ellis dropped links by the alphabet and took the same ones back as new at the next update. It now goes by the day URLhaus added a link, and links that still work stay first.
- **No more High warning when a well-known program installs itself.** Starting, going online and starting with Windows is what malware does, and also what a game does. It is now only listed when every program in the chain, and every library beside them, is signed by a well-known publisher and rated Low. Programs from Microsoft, except OneDrive, still give the High warning, because many of them run other people's code. Apps made with Electron, such as Discord, give a Medium one: their signature does not cover all of their code.
- **Ellis no longer draws its animations when nobody can see them.** Behind a game or another window it went on drawing, which cost about a tenth of a processor core and part of the graphics card. Slow animations also use half the pictures or less.
- **Ellis needs much less memory.** Its Aegis model, the threat lists and what it remembers about checked files stay in memory for as long as it runs. They are now kept in a compact form: with lists of 245,000 entries they take about 50 MB instead of 150. The window also gives back memory it no longer needs once it is out of sight. Nothing about what Ellis finds changes, and Aegis works out a score about a fifth faster.
- **Alerts that come in while Ellis is behind another window count as unread,** also when its Event log is open.
- **Scripts in the work folders of tools are rated lower.** A folder whose name is a long number counted as a hiding place, also when the script was in a folder far below it.
- **All libraries beside a program get their turn.** Ellis checks up to 50 new ones at a start. The rest was never checked; now it follows when a program there starts again.
- **No more daily warnings about Windows' own tasks.** Windows sets up a few new tasks for its notifications every day, and each gave a Medium warning, because such a task names a part of a program and not a file. Ellis now looks up that part and the file behind it. It still warns when the part can't be found, when it belongs to neither Windows nor a signed program, or when it was registered in a place that any program can write to.
- **New drivers are really checked.** Ellis cut off a driver's path at the first space, or didn't find the file, so every new driver gave a Medium warning and none was looked at. Now a signed one is only listed. Ellis still warns about unsigned drivers, those in folders any program can write to, and those that attackers are known to abuse, also when they were renamed.

## 1.8.2

- **Ellis now looks inside Python programs.** Many tools are made with Python and packed with PyInstaller. Until now Ellis saw only the small starter in front, which is the same in all of them, and its Aegis model takes that starter for malware. So harmless tools were called Suspicious, and harm inside such a program could go unnoticed. Ellis now reads the packed code and files without running them, and rates those. If the starter is PyInstaller's own, unchanged, and all that it starts was checked, the starter no longer counts.
- **A new program is no longer called "changed" when it starts for the first time.** Windows itself marks a program at its first start, and Ellis took that for a change of the file. It then left out the program's valid signature and rated it too high, up to High.
- **A Suspicious program you use every day gives one notification a day,** not one at every start. The Event log still lists every start. A program that was changed, or that is rated differently, gives a new notification.

## 1.8.1

- **No more stream of warnings about encoded commands.** Coding assistants, build tools and others start PowerShell with encoded commands all day, and Ellis warned about every one without reading it. It now reads what the command says and judges that, whoever started it and whoever signed that program. One it finds no harm in but cannot judge is told once, not at every start (once a day if it hides its window). When a program starts many different ones, they are summed up in one notification, up to four hours later. All of them are listed in the Event log. Ellis also warned about its own helpers; that is fixed too.
- **Ellis reads the code PowerShell really runs.** A command can fetch its code from a file, a variable or the internet after it has started, so its command line shows nothing. Ellis now also reads Windows' own record of the code that PowerShell runs, and warns when that code does harm. How much Windows records depends on a setting: turn on "Record PowerShell script activity in the event log" in Harden Windows, or Ellis only sees what Windows itself finds suspicious.
- **Script files are checked when a program is started with them,** from any folder you can write to and whatever their name or ending, also when they delete or change themselves right after. Until now only new files in Downloads, Desktop and the start-up folder were.
- **Passwords and keys in commands are hidden** in warnings, in the history and in what you export from it, as far as Ellis recognises them.
- **Very short commands are noticed.** Ellis meant to look for them every 20 ms, but Windows made that about 31 ms, so some that were over sooner were missed. It now looks every 10 ms, also while it scans something.
- **A program can no longer stall real-time protection by holding a file open.** A program without special rights could make Ellis wait for as long as it liked. Ellis now gives up after a second and tries again later.
- **Encoded commands that do harm are recognised,** also short ones, ones encoded twice, and ones with blanks or quotes put in to hide them. The same goes for start-up entries, scheduled tasks, services and the Run box.
- **High findings are no longer dropped when there are many.** After five about the same tool within two minutes the others got no notification. They now come together in one, about two minutes later, unless Ellis is closed before that.

## 1.8.0

A search of the whole app for mistakes. About 350 were found and fixed, and nearly all have a test in `tests/`. The list below names what you would notice. What changed in how files are rated is in [DETECTION-CHANGES.md](DETECTION-CHANGES.md#2026-12-241).

**Scanning**

- **One bad file or folder no longer ends a scan.** A damaged folder, or a USB stick pulled out in the middle, ended the whole scan or even stopped Ellis's engine, and real-time protection with it. Ellis now goes on with the rest and says what it could not read.
- **No more freezes.** A few small, specially made files (a shortcut, a remote desktop file, a PDF, an e-mail, a photo, a `.gz`, a web address) could keep Ellis busy for minutes or hours. They are now read in moments or refused, and Stop works everywhere, also while a Full scan goes through folders of photos, in the middle of one long script, and while threat lists are being downloaded.
- **Moved folders are scanned.** Quick, Threat and daily scans skipped Downloads, Desktop or Documents when they had been moved to another drive or into OneDrive, and did not say so.
- **Quick and Threat scans look deeper into Downloads and Desktop:** up to eight folders deep instead of one or two. They can take a little longer.
- **"Scan with Ellis"** works on a whole drive, scans every file you select, opens one window instead of several, and says so when something cannot be scanned.
- **A stopped or failed scan says how far it really came.** It counted every file it had listed, also those it had not checked yet, and could say "Nothing risky found" about the rest.
- **Files that are only online** (OneDrive) are listed as not scanned, with the way to have them checked. They were counted as checked, and a scan of them could say "Nothing risky found".
- **More is opened, or said to be unopened.** `.bz2` files, small cabinets and helper programs in installers, cabinets as Node.js's installer has them or inside a program itself, e-mails that start like another kind of file, archives behind other data, FAT32 and compressed NTFS files in disk images, and Office macros over 2 MB were skipped, some without a word. Installers that Ellis cannot open (NSIS, Inno Setup and others) now read "Could not fully scan" instead of "Low risk".
- **Fewer false alarms.** Some of Windows' own scripts were rated High, and so were saved web pages with pictures. Fillable PDF forms, help pages that mention Win+R, build scripts, everyday Python programs, code highlighters, downloads with a Windows driver in them, unsigned copies of `sqlite3.dll` and large archives of source code were rated too high. In a comparison of 2,062 ordinary files from one PC, none is rated High any more (it was three), and none got a worse rating.
- **Remembered results.** After a Full scan, scanning one file by itself showed the remembered answer without asking Microsoft Defender. New online keys and new YARA rules of your own only counted a week later or after a restart. A failed Defender check was remembered as clean.

**Signatures and trust**

- **Ellis is honest about signatures it could not fully check.** Since 1.1.1 this list said that a signature lowers a file's score only when Windows could check that its certificate was not withdrawn. In fact Windows also says "valid" when it has no list to look in, which is the case for nearly half of the signed programs. Ellis now sees the difference, says "could not check whether this certificate has been withdrawn", and lowers the score a little less. None of 607 such programs on one PC got a worse rating.
- **A signature says nothing about what is hidden beside the signed file.** A program or script in a hidden part of a signed file (an alternate data stream) lost most of its points to the signature, and the file could read "Trusted (signed)". It now counts in full.
- **Lists whose seal was deleted are no longer believed.** A program could add itself to Gatekeeper's allowed list, or change the threat lists, and delete the small file that shows such changes. Ellis takes over the lists you have now, once. After that a missing seal counts as a change. If something deletes the key of the seals while Ellis runs, Ellis writes it back.
- **A seal, key or list that a backup or another antivirus has open** is no longer mistaken for one that was changed. Your allow list stays where it is.
- **Allowing one exact file** now also works when its folder is already on the allow list and the file is reported as malware.

**Real-time protection and Gatekeeper**

- **Gatekeeper asks when it cannot read a program.** It was let go as if it were clean.
- **Block closes every running copy,** and Ellis tells you when Windows did not let it block or close something. It also says so when the program had been let go before you chose Block. A program once let go is checked again the next time it starts.
- **Gatekeeper's limits are written down:** it cannot pause programs that were started as administrator, and it does not look at programs started from a network share.
- **New libraries next to a program that starts are scanned too,** because a genuine program can be made to load a harmful one.
- **The ransomware tripwire says when it is not set.** If Windows refused the hidden file in one folder, no folder was watched, and Ellis still showed the tripwire as on.
- **"Protected" needs an antivirus that is switched on.** One that is switched off, snoozed or expired counted as well.
- **The USB check says what it did not check,** starts with programs and scripts, and notices cards put into a built-in card reader.
- **Fewer false warnings** after waking the PC, when many new files are unpacked, and when a folder is added to the watched ones.
- **Protection starts although the settings file is in use** or the disk is full. The engine could stop, or stay off until the next start.
- **Notifications reach you** when Ellis started hidden with Windows and its window was never opened.

**Ransomware watch and Rewind**

- **A full Rewind saves your edits again.** Once a large photo folder had filled its space, no edit of any document was saved any more, and deleting the photos did not help. The last fifth is now kept for files that already have a saved version, and the copies of files you deleted more than 30 days ago make room. The newest version of a file you still have is never removed.
- **A second attack no longer brings damaged files back.** After files had been put back once, Rewind could later take the damaged contents, which it had kept so that the restore can be undone, for the good version. "Put back" no longer uses those.
- **Moved and renamed files stay protected** when Rewind is full, and so do files that were put back. "Save again" now looks at all files right away.
- **Rewind leaves good work alone.** Going back a day also took back undamaged files that you had changed since.
- **More files are covered:** Office files with macros, Publisher, TIFF and WebP. Camera RAW photos are watched but not saved, because a few dozen of them would fill the space.
- **Encrypted data written out as letters and digits** is now recognised as damage, and tagging photos with ExifTool no longer raises the alarm.
- **Long paths** are saved and put back, and Ellis says why when a file could not be put back.

**Quarantine and history**

- **A file is erased from quarantine only when the restored one is there and complete.** If another program removed or blocked it at that moment, both were gone.
- **Files named in an unusual way** by a start-up entry can be restored, also those that an earlier version put in quarantine. Links are left alone, and Ellis says where the real file is.
- **"Stop and quarantine" records only what it really stopped,** and is no longer offered for Ellis's own window.
- **The pages agree with each other:** after a restore or a quarantine, the Scan, System check and Quarantine pages show it at once.
- **The history** keeps entries with odd file names, can always be exported, and is cleared of entries over 30 days old while Ellis runs.

**System check and tools**

- **The security settings check works on every PC.** It stopped with an error where no attack-surface rule had ever been set, and called Defender's absence critical next to another antivirus.
- **Start-up entries are read correctly:** scripts started through another program, services, tasks with accented letters, folders with a dot in the name, and extensions loaded from a folder. An entry that leaves out the `.exe` of its program was called safe to remove, and the program was not scanned. Two rarely used places (Winlogon's Taskman and AppSetup) are looked at as well.
- **Extensions of Opera and Opera GX** are checked. Newer versions keep them in another place, and Ellis did not say that it found none.
- **Dates are right in every region.** On a PC set to Thai, the last Windows update always counted as installed today.
- **Undo on the Harden Windows page keeps your saved settings** until everything is really set back.
- **Local Security Authority protection** was called on where Windows ignores the setting (Windows 10 and the first Windows 11). The score of such a PC can drop a little.
- **The temporary files clean-up** keeps saved e-mails, drawings, sound, film and Office files with macros for 30 days, and leaves the folder of a running program alone.
- **"Update all"** no longer stops for every app because of one with a shortened name. The Wi-Fi check shows "Encrypted", "Weak" or "Unsafe" again.

**Links, threat lists and updates**

- **The link checker reads addresses the way browsers do.** Leaving out `https://`, a backslash, a final dot, look-alike letters or an IP address written as one number could hide a listed site.
- **One listed page no longer marks a whole big site** such as YouTube or Steam Community. One customer's own address at Amazon or CloudFront still counts.
- **Online look-ups that could not reach a service** are said, and the next scan asks again. The file was remembered as clean for the week.
- **Threat list updates that were cut short** are shown as failed, and the entries you have stay.
- **A failed update check** no longer says "It is up to date". An automatic update waits while Gatekeeper has a program paused.
- **Team Cymru look-ups** no longer ask for the file's fingerprint under your own network's name first.

**The window**

- **The Settings page no longer redraws itself without a pause,** which used processor time and swallowed clicks.
- **Ellis stays on when a shutdown is cancelled.** It had closed itself, and protection stayed off.
- **A setting that could not be saved stays as it was.** Ellis said that it could not save it, but used the new value until the next start.
- **It fits small and strongly scaled screens,** and the buttons of a long question stay in sight. Screen readers get names for buttons, choices and rows, and read out notices and the end of a scan or check.
- **The older web window** says when a scan did not finish, waits with a second question until the first is answered, and shows the programs you allowed past Gatekeeper.

**Setup**

- **Setup starts Ellis again** when an update fails or is cancelled, and when you close its last page with X or Esc.
- **If the new Ellis.exe disappears while it is being installed** (another antivirus can do that), the old version is put back. Setup had deleted it and said "installed". A double click on Install no longer starts two installs at once.
- **Installing into another folder moves Ellis** instead of leaving a second copy behind. Your settings and quarantine stay.
- **An older Setup file asks first** before it puts an older version in place.
- **Shortcuts** work with user names in any alphabet, and one you removed is not put back by an update.
- **"Start with Windows"** stays off when you untick it in Setup.

**ellis-scan (Linux and macOS)**

- **It names folders it was not allowed to look at** and ends with exit code 4 then. It also looks into folders named like Windows' own.
- **A file that gets shorter while it is read** no longer ends the scan, and every result is printed at once.
- **`--check-update`** finds the certificates of macOS, Fedora and Arch.

## 1.7.9

- **No more false crash reports from updates.** Setup closes Ellis's window during an update, and the engine then wrote a report to `crash.log` because it could not send its last answer. It had already finished its work, so nothing was lost.
- **A genuine program is off the built-in malware list.** The short list held the name and a fingerprint of Twake, a real file storage program that the G.SKILL attackers of December 2026 misused. Its file name alone added up to 20 points. That was wrong, and both are gone. So are five more entries that were random, out of date or pointed at another misused program. Ellis also passes over them in the copy of the list that older versions wrote to `iocs.json`; your own entries stay. `LICENSES.txt` now says where every entry comes from. Rules version 2026-12-23.2. See DETECTION-CHANGES.md.

## 1.7.8

A review of the whole app and of everything it says about itself. Everything here has a test in `tests/`.

- **New terms of use (version 5). Ellis asks everyone to confirm them once more.** They now start with your legal rights, say plainly what Ellis does without asking each time (automatic quarantine, and Gatekeeper pausing programs), what can go wrong, and what the authors don't take responsibility for. The first screen, Setup and ellis-scan show the same nine points. Your settings, lists and quarantined files stay as they are.
- **The licence has an additional permission,** so that anyone may pass Ellis on together with the Microsoft files inside it. The notices of .NET, WPF, Windows Forms, Python, YARA and Pillow now all come with Ellis: Settings > About > Licence texts.
- **Ellis now runs on .NET 10.** Microsoft stopped fixing security holes in .NET 8 on 10 November 2026, and Ellis carries its own copy of .NET, which Windows Update can't fix. .NET 10 gets fixes until November 2028. Nothing looks or works differently, and there is nothing extra to install.
- **Ellis says what it knows, and who says so.** "Listed as known malware" is now "Reported as malware", and the reason names the list or scanner. A file name, a port or a look-alike name is described as a hint, not as proof. A program is no longer rated High only because malware has used the same file name. Rules version 2026-12-23.1. See DETECTION-CHANGES.md.
- **The privacy page is complete.** It lists what Ellis looks at, everything it keeps and where, also outside its own folder, and that the log can hold command lines. If other people use your PC, tell them Ellis is on it.
- **Many small statements corrected** in the app, Setup and the documents, for example: online look-ups also send your own key, Gatekeeper covers every folder outside Windows and Program Files, updating other apps accepts their licence terms for you, and Setup shows the space Ellis needs including its engine.
- **"Report wrong rating" leaves out results of VirusTotal and other online look-ups,** because the form is public and their terms don't allow sharing.

- **Scans: files can no longer hide behind a limit or a false mark.** Programs and scripts behind many harmless files in a 7z, RAR or CAB file, programs with a harmless name in an archive, batch files with a UTF-16 mark, Java classes with a wrong checksum, cut-short disk images, and folders merely named like a Windows folder are now checked or reported. When part of a file could not be checked, the result says so; password-protected Word, Excel and PowerPoint files in the old 97-2003 format are recognised too. That alone no longer makes a large harmless archive Suspicious. Files made to keep a scan busy for minutes now end quickly. Rules version 2026-12-22.2. See DETECTION-CHANGES.md.
- **Fewer false alarms.** Unsigned Electron apps, Playwright's headless browser and Microsoft's .NET single-file host are no longer rated High for abilities that come with the browser engine or the .NET runtime inside them, so Gatekeeper no longer stops them. Rules version 2026-12-22.3.
- **Ellis reads the code of Electron apps.** What such an app does is not in its `.exe` but in `resources\app.asar` or `resources\app` next to it. Ellis now looks there for code that takes saved passwords, Discord logins or crypto wallets and sends them away, switches off antivirus, or deletes backups. A signature on the `.exe` does not excuse it, and a program is checked again when its code changes. Rules version 2026-12-22.4.
- **More attack commands are reported, also very short ones.** Ellis now reports `certutil` used to download files, script code run through `rundll32`, and `schtasks` setting up risky tasks. Such commands are often over in a fraction of a second; Ellis used to miss most of them and now notices most of them, fewer while it is scanning. Ellis's own administrator scripts, such as Hardening, are no longer reported as suspicious commands. Rules version 2026-12-22.5.
- **Gatekeeper.** A blocked file stays on the list when it is moved, and it can still be unblocked. Uninstalling Ellis frees the blocked files and lets paused programs go on; if one cannot be freed, or the list cannot be read, the uninstaller says so and keeps the list. If the list of allowed programs is changed by something other than Ellis, it is not believed, and Ellis tells you once. The list is no longer lost when another program has its file open. A blocked file on a USB drive that comes back under another letter can be unblocked, and one on a lost drive can be taken off the list. Turning real-time protection off waits until every paused program goes on.
- **The ransomware watch notices slow and partial damage.** It used to warn only when ten files were damaged within 30 seconds, and it looked only at the start of each file. Damaged files are now counted over a day (from ten files on), and files are also checked further in, so ransomware that takes its time, leaves the start of a file alone or damages only every other piece is reported too. So is an encrypted copy that takes the place of a file. Adding `.bak` to many names no longer raises the alarm. Ellis still only warns: it does not stop the program.
- **Rewind.** A power cut can no longer lose the list of kept copies, and a file is only replaced once its kept copy has been read in full. A file that was moved away and back is protected again at once. "Put back" now also finds files whose old date was set again after the damage, files damaged only further in after the alarm, and files marked read-only. The "downloaded from the internet" mark stays on a restored file.
- **Ransomware protection** also covers Documents, Pictures and Desktop when they were moved to another place, and recognises more kinds of files. One folder that cannot be watched no longer holds back alarms about the others.
- **One odd thing no longer hides the rest.** A program, command, start-up entry, connection or Run-box line that made one of the real-time checks fail also kept that check from looking at everything after it, and an odd start-up entry could do so for good. Each is now looked at on its own.
- **More start-up places are watched**: logon scripts, the old `Load` and `Run` values, screen savers from your own folders, and a Startup folder that was pointed somewhere else.
- **A program that starts itself many times is scanned once.** Many scans of the same file at the same time slowed each other until Gatekeeper had to let every copy go.
- **Several ways around the scanner are closed.** An Electron app could keep its code from being read with a damaged archive, an empty folder or an unusual place, and two folder links could make a scan run without end. Risky commands written with extra quotes or forward slashes, or longer than about 32,000 letters, were missed. A second, different command of the same tool within two minutes was hidden as a repeat. When a scan of a starting program crashes, Gatekeeper now asks you instead of letting the program go. Rules version 2026-12-22.6.
- **The ransomware watch: two ways around it closed, two false alarms fixed.** It now notices damaged copies that are put in the place of your files, and originals that are renamed before they are deleted. Photos with a short film behind them (as many phones make) and games that save a picture with each save no longer count as damage, nor do PNG, ZIP, Word and PDF files of which only the last few bytes are missing. The number in the alarm is now the number of files.
- **Your settings and lists are no longer lost** when another program (a backup, for example) has the file open as Ellis starts, or when it was saved with Notepad. Ellis used its standard settings then and saved them over yours, with your keys. It now tries again, never saves over a file it could not read, keeps a damaged one under another name, and tells you. The same goes for the allow list (two files allowed at the same moment also lost entries), the list of restored files and the threat lists.
- **Quarantine gives back files it could not before:** files from a network folder, files with a very long path, and files from a drive that is no longer there. Those go to `Documents\Ellis recovered`.
- **Rewind keeps what it replaces, also when the PC goes off in the middle.** The version from just before a restore was removed at the next snapshot when Ellis ended during the restore.
- **The temporary files clean-up leaves your documents alone for 30 days,** and everything else for a day (it was 10 minutes). A document opened from a ZIP file or an e-mail is edited in that folder, and it may be the only copy.
- **Scans and checks say when they did not look.** A scan of a folder that is not there or cannot be opened said "nothing risky". Folders named `node_modules`, `assembly` and the like in a folder you picked were left out without a word; Windows' own folders are now known by their place, not their name. A system check of which most parts failed no longer counts as done, a file VirusTotal or MalwareBazaar gave no answer about is not remembered as clean, and the device page no longer shows Defender as fine when it is switched off.
- **A wrong clock no longer stops the weekly check, the threat-list update and the update check** until that date.
- **Harden Windows leaves stricter settings alone.** SmartScreen on "Block" was turned down to "Warn", and when Defender did not answer, a rule its owner had on Block could be turned down too. Undo also puts back a CPU limit of 0.
- **Changes to Ellis's own files are easier to notice:** a Windows notification while the window is hidden, and an entry in the protection history. The downloaded threat lists and the downloaded detection model are now protected like the settings are.
- **The window no longer says all is well when it does not know.** A threat scan that stopped with an error ended with "No threats found", and a system check with "No problems found" when Ellis's engine stopped in the middle. When the window lost contact with the engine, the sidebar and the Real-time protection page went on showing protection as on. Scans now also show how many files and folders could not be opened.
- **Ellis no longer starts without a sign of life.** When its engine did not answer at the start, there was no window and no tray icon; now the icon is there first and Ellis tells you. Opening Ellis while another copy hangs, or has not quite closed yet after an update, did nothing; it now waits for a moment or tells you what to do. An engine that ends at once is unpacked again at the next start.
- **Setup and uninstall.** Setup started as administrator no longer starts Ellis as administrator, and it says so when it would install Ellis for another account. Setup and the uninstaller cannot run at the same time any more. Files named `_internal` or `uninstall.exe` that belong to another program in the same folder are left alone. The uninstaller tells you what it could not undo, free or delete, and also removes the unpacked engine when you keep your data.
- **Automatic updates wait for a running scan,** and Ellis tells you when one did not install.
- **More than 1,000 files can go to quarantine at once;** the rest was left out without a word. An event from an earlier day offers "Scan this file" instead of a quarantine button that could not work.
- **The history is no longer emptied** when another program has its file open while Ellis tidies it up.
- **No burst of start-up alerts** when Windows was slow to list its scheduled tasks as Ellis started.
- **Ellis tells you when a protection stops.** If real-time scanning, Rewind or the ransomware check fails, or the daily or weekly check could not finish, Ellis says so. Scanning is started again by itself.
- **More questions before protection is lowered.** Restoring or allowing a file rated High or Critical, and switching off more kinds of protection, now ask in a Windows dialog.
- **Hardening leaves stricter settings alone** instead of replacing them with its own.
- **Updates.** Setup is checked again at the moment it starts, so it cannot be swapped after the download.
- **Privacy.** File, folder and user names are left out of the text for a GitHub report.
- **Fixed: the scan page showed only one result.** Every risky file a scan found replaced the one before it in the list. All of them are shown now. The files were always checked, and the event log had them.
- **Fixed: when Ellis's engine stopped, the window still said the PC was protected.** It now says protection is off, also from the tray icon.
- **Fixed: Ellis could fail to start for good** after one of its engine's files was removed by a cleaner or lost in a power cut. The engine is now unpacked again when it is not whole. After a failed update, the version that was there is started again.
- **The self-test is no longer installed.** It writes harmless files that look like malware, which other antivirus programs react to.
- **ellis-scan:** new exit code 4, "nothing Medium or above, but something could not be fully checked" (it was 0). `--json` also gives `verdict` and `incomplete`. `--all` lists allowed files, and names in any alphabet no longer stop it.

## 1.7.7

- **Fixed: Ellis's own program showed "Aegis: 70.9% similar to malware".** Aegis has always skipped the running copy of Ellis, but since 1.7.0 the rule missed the window program, `Ellis.exe`. It added no points, only an alarming line in the details. Rules version 2026-12-14.3.

## 1.7.6

- **Fixed: Ellis rated its own program as Suspicious.** A .NET program keeps its built-in files in the same section as its code, and Ellis measured them as code: any .NET app with a zip or pictures built in was told "its code is compressed or encrypted". Ellis carries its engine that way, so it said so about itself (Medium, 33). The code is now measured on its own; Ellis rates itself Low. Rules version 2026-12-14.2. See DETECTION-CHANGES.md.
- **Fixed: `ellis-scan` stopped with an error on a file you had allowed.**
- **Scrolling Settings no longer catches on the boxes inside it.** Settings has small scrolling boxes in the page (the allowed list, the licence text). When the pointer passed over one while you scrolled, the page stopped and the box scrolled instead. One turn of the wheel now stays with whatever it started on; after half a second's pause the box under the pointer takes the wheel as before.
- **Steadier text while a page glides.** The page now moves in whole screen pixels, so text and lines no longer shimmer at 125% or 150% display scaling.

## 1.7.5

- **Fixed: the event log stopped showing events.** Once more than 60 saved events had to be loaded, the list failed on every update: it kept its first few rows, showed nothing new, and the failures made the whole app slow. The saved history itself was complete. The list now takes any number of events.
- **Fixed: saved events were listed in a jumbled order.** They are newest first again.
- **Fixed: a failed Microsoft Defender scan was reported as known malware.** When Ellis asks Defender about a risky program and Defender's scan fails (the file was deleted or locked meanwhile), Ellis read the answer as a detection: "Listed as known malware", Critical, with the reason "(unnamed threat)", and real-time protection tried to quarantine the file. Now only an answer in which Defender names or counts a threat is a detection. Rules version 2026-12-14.1.

## 1.7.4

- **Smoother scrolling.** Turning the mouse wheel made a page jump in large steps, which looked like stutter on long pages such as Settings. Pages now glide to where the wheel sends them. The wheel also no longer changes a drop-down list that happens to be under the pointer while a page scrolls. Lists that scroll by row (scan results, the event log) are unchanged.

## 1.7.3

- **Gatekeeper now pauses and asks by default.** Until now it was in Watch only unless you turned it on. Now a program that starts from your own folders and is rated High or Critical is paused and Ellis asks you: Allow or Block. Signed programs are let go at once, and Ellis still never blocks by itself. If you already use Ellis, your saved setting is kept: choose "Pause and ask" in Settings to turn it on, or "Watch only" or "Off" to have it quieter.
- **Fixed: Ellis could report itself for going online.** When a second process of the installed Ellis (a right-click scan, for example) looked a file up while the tray copy was watching, the log said "unsigned program from a user folder went online: Ellis.exe". A second process of the same installed program now counts as Ellis itself. A copy of Ellis anywhere else is reported as before.

## 1.7.2

- **The event log has its own tab.** The Real-time protection page now has two tabs, Protection and Event log, instead of showing the settings and the log squeezed one above the other. The Event log tab shows how many events there are, and "Open log" on the Home page goes straight to it.
- **Rewind: a file damaged in the same instant it was saved is no longer called unchanged.** Rewind decided a file was untouched when its size and time matched the saved version. Encrypting a file in place keeps its size, and a write that lands in the same tick of the file clock keeps its time, so such a file was left out of the restore list. For files written during the incident Rewind now compares the contents.

## 1.7.1

- **The title bar matches the app.** The bar at the top of the window is now drawn in the app's own colours instead of Windows' white or grey, in both themes. It is still the Windows title bar, so dragging, snapping and the three buttons work as before. The colours need Windows 11.
- **Fixed: "No events yet" could sit on top of the first event** in the real-time event log.
- **Akari is a little bigger** in the sidebar.
- **Gatekeeper no longer makes signed programs wait.** A program with a valid signature is let go as soon as its signature is checked (a few milliseconds) instead of staying paused for its whole scan; it is still scanned. Large programs such as music players and chat apps often ran into the 3-second limit before.
- **Gatekeeper asks even when the scan was late.** If a scan is not finished in 3 seconds the program is let continue, as before. New: if that scan then rates it High or Critical and the program is still running, it is paused again and you are asked.

## 1.7.0

- **Gatekeeper asks you instead of deciding (trial).** It no longer stops a file from running by itself. A program that starts from your own folders is paused while it is scanned; one rated High risk stays paused and a Windows box shows what it is, the rating, the reasons, and a plain warning that Ellis could be completely wrong. **Allow** asks "are you sure" once more, then the program carries on and is not paused again. **Block** closes it and stops the file from being started. **Decide later** leaves it paused. The setting's on choice is now called "Pause and ask".
- **New page: Blocked programs,** next to Quarantine. It lists what is paused and waiting for your answer, what you blocked (with the reasons, and an Unblock button if it was not harmful) and what you allowed (with "Ask again").
- **Ellis is now a native Windows program.** The window is built with WPF on .NET 8 instead of a web page in a browser view, so it looks and behaves like the rest of Windows and no longer needs the Edge WebView2 runtime. Everything works as before: the same checks, scans, real-time protection, quarantine, settings and data folder (`%LOCALAPPDATA%\Ellis`). Ellis.exe is one file that carries everything it needs.
- **Setup and the uninstaller are part of Ellis.exe.** The installer you download, Ellis-Setup-1.7.0.exe, is the program itself. It installs for your Windows account only, without administrator rights, asks the same questions as before and takes the same command-line options. Installing over 1.6.0 replaces the old program files and keeps your settings, quarantine and history. Remove Ellis in Settings > Apps as before.
- **"Update now" keeps your shortcuts.** An update installed from inside Ellis now keeps the desktop shortcut and start-up entry you chose.
- **Fixed: the Explorer "Scan with Ellis" menu could show the wrong icon** and, when turned off, could stay in the menu until Ellis was restarted.

- **Meet Akari, the new buddy.** She replaces Pixel in the sidebar, on the scan screen and in the opening animation, and what she does follows what Ellis is doing: she types calmly while Ellis rests, her laptop lights up while a scan or system check runs, her shield flares when something risky turns up, and she has a think when a finished job leaves something for you to look at. Click her and she has a think too. With reduced motion turned on in Windows she stays still.
- **A new scan screen animation.** Akari sits at her laptop in front of falling green 0s and 1s while a scan runs. The digits turn amber once something is found, and a bright sweep runs down the screen when a scan finishes clean.

- **Fixed: parts of Ellis were cut off in a small window.** Real-time protection could not scroll, so in a small window (or with display scaling on) its event log and the lower options could not be reached. Pages now scroll when the window is too short, and the lists on Scan, System check, Real-time protection and Quarantine keep a usable height. Headers and toolbars wrap instead of pushing buttons off the edge. In a narrow window, Home puts "This PC" under the main panel and the details pane moves under the list.

## 1.6.1

- **Aegis, the learned check, was retrained with eight newer weeks of data added.** On four later weeks that neither model trained on, it catches 91.6% of malware at its mild setting against 89.3% for the 1.6.0 model, and flags fewer safe files (0.10% against 0.13%).

## 1.6.0

- **Aegis, the learned check, was retrained on the whole training set** instead of 30% of it. On files it had never seen it catches more malware (90.4% against 89.1% at its mild setting) and flags fewer safe files (0.13% against 0.15%). The model file is larger (12.6 MB, was 6.5 MB).
- **Gatekeeper (trial).** The fifth protection agent is built. It works without administrator rights, only on programs in your own folders, and never on Windows, installed programs in Program Files or programs with a valid signature. It starts in **Watch only**: nothing is paused or stopped, and the log says what it would have done. Choose **Block** in Settings > Gatekeeper to let it act:
  - A program file rated High risk or Critical is stopped from being started (Windows answers "Access is denied"). The file is not moved or changed, and "Allow it to run" in Settings undoes it after a confirmation.
  - A program that starts is paused while it is scanned, for 3 seconds at most. Low and Medium: it continues. High or Critical: it stays paused until you choose "Let it continue" or "Stop it". Ellis never ends a program by itself.
  - Limits, said plainly: Ellis notices a program about a fifth of a second after it starts, so this is not a block before launch. Scripts are not stopped. Everything paused continues when real-time protection is turned off or Ellis closes. The uninstaller lets every stopped file run again.

## 1.5.2

- **Rewind: put one file back.** Settings > Rewind has a search box: type part of a file's name, pick which saved version you want, and put that one back. Windows asks you to confirm, and Ellis keeps what it replaces.
- **Rewind saves sooner.** A file in Documents, Desktop or Pictures is now saved about two minutes after you stop changing it, when the ransomware watch is on, instead of waiting for the half-hourly pass (which still runs).
- **A program hidden in a disk image under a harmless name is found.** Files inside an `.iso`, `.vhd`, `.vhdx` or `.img` are now also judged by how they start, so a program named like a picture is opened and checked.
- **Password-protected Office documents read "Could not fully scan"** instead of looking checked: nothing in them can be read without the password.
- **Aegis, the learned check, was retrained** for longer on the same data. On files it had never seen it catches slightly more malware (89.1% against 88.3% at its mild setting) with about the same share of safe files flagged (0.15%). The model file is larger (6.5 MB, was 3.8 MB).
- **More PDFs are read fully.** Parts packed with ASCII hex, ASCII 85, LZW or run-length are unpacked; a part that cannot be, and a password-protected PDF with encrypted objects, read "Could not fully scan".

## 1.5.1

- **Fixed:** the threat lists could show "URLhaus: failed (certificate verify failed: unable to get local issuer certificate)" with a valid key. Windows keeps only the certificate authorities it has needed so far and fetches the others from Microsoft when asked; Ellis only saw the ones already on the PC, and read them once at start. When a certificate check fails for that reason, Ellis now asks Windows to fetch the missing authority and tries once more. The check itself is never skipped: if it fails again, the update fails as before. Windows may contact Microsoft for the certificate; Ellis contacts nothing new.
- **Fixed:** Ellis warned about itself ("unsigned program from a user folder went online: Ellis.exe") when it fetched its threat lists or checked for an update. Ellis's own running program is no longer reported for going online. A connection from it to a listed malware server or a suspicious port is still reported, and so is any other program, whatever it is called.

## 1.5.0

- **Rewind can be turned on (trial).** In Settings, "Keep earlier versions of my documents and pictures" is off until you turn it on. While real-time protection is on, Ellis then copies changed files from Documents, Desktop and Pictures into its own folder about every half hour. When the ransomware watch raises an alarm, saving stops, so what an attack wrote cannot replace the good versions, and the alert says how many files have an earlier version. In Settings you can see what would be put back for the last 10 minutes, hour, day or 7 days before the alarm, and put it back; Windows asks you to confirm, and Ellis keeps what it replaces. The copies are not encrypted and are on the same disk as your files, so this is not a backup: keep your backups or OneDrive version history.
- **Limits of Rewind in this version:** it does not stop ransomware; a file changed and attacked within the same half hour has only its older version; files over 256 MB, files kept only in the cloud, Music and Videos are not saved; ransomware that runs as administrator could delete the store.
- **Fixed:** the "Updates" choice in Settings showed "Off" after a restart whatever was saved. It now shows the saved choice.
- **Calmer look in the Modern theme.** Labels and headings use the normal font in sentence case instead of small spaced capitals; numbers, times and paths stay in the fixed-width font. The faint grid behind every page is gone, the green protection dot no longer pulses, and the status panel shows its colour as one stripe instead of corner brackets. The status bar is hidden on Home, where the panel below says the same. The protection layers are plain rows like the rest of the page. The Legacy theme is unchanged.
- **Fixed:** Recent activity on Home showed "12 De" for events from another day. It now shows "12 Dec", with the full time on hover.
- The uninstaller says that deleting your Ellis data also deletes the versions Rewind saved.
- The built app's self-test now saves a file with Rewind and puts it back.

## 1.4.3

- **Hidden streams are checked.** Windows can keep extra content under a file's name that Explorer does not show (an "alternate data stream"). Ellis now looks there: a program, shortcut or harmful script hidden in one is reported with the file that carries it, and Full scan finds such files whatever they are called.
- **Bare disk copies are opened.** `.img` and similar files made by disk-copying tools are opened like `.vhd` files and their contents checked.
- **Very large programs are searched further** (160 MB of text, up from 48 MB). An unsigned program larger than that is shown as "Could not fully scan".
- **"Low risk" in place of "No threats found"** for a file that has a reason against it but stays under Medium. "No threats found" now means nothing was noted at all.
- **Two reasons reworded** to say what Ellis saw and nothing about anyone's intent: an address "uses the name" of a company (was "imitates the brand"), and a domain ending "often appears on threat lists" (was "heavily used for malware and scams").
- **Automatic updates: the limit is stated beside the setting.** Ellis checks that an update is the file in the official GitHub release; it cannot check who published the release, because Ellis is not code-signed.
- **Disk-image reading checked on real disks.** The reader for `.vhd` and `.vhdx` files was compared, file by file, against 18 real FAT, exFAT and NTFS images. Everything matched.
- **Rewind (not switched on yet) made safe to switch on later:** a program that rewrites every file can no longer push the good saved versions out of the store, saving stops when the ransomware watch raises an alarm, and cloud-only files are never opened.

## 1.4.2

- **New logo.** Ellis's icon is now a white tick on a rust rounded-square tile, the shape modern app icons use, in place of the shield. You'll see it on the taskbar, in the Start menu, in the tray (the tile still changes colour to show Ellis's state), in notifications, in the app window and in Setup.
- The Terms of Use, README and TRADEMARKS.md now call it "the Ellis logo". The terms are otherwise unchanged and stay at version 4, so updating from 1.4.1 does not ask you to agree again.

## 1.4.1

- **Fixed: 1.4.0 set your allow list aside on its first start.** After an upgrade, 1.4.0 treated the allow list and the list of restored files from the version before as changed by something else, stopped using them and kept them as `allowed.json.changed-<date>` and `restored.json.changed-<date>`. Ellis now takes over every file from the version before in one step. If 1.4.0 did this to you: close Ellis, rename the kept file back to `allowed.json` in `%LOCALAPPDATA%\Ellis`, delete `.seal-key` and the `.seal` files there, and start Ellis again.

## 1.4.0

- **Full scan goes by what a file is, not only by its name.** A program or shortcut saved under another ending, such as `photo.jpg`, is now found and checked: Full scan reads the first bytes of every file. It also goes through folders it used to skip (`node_modules`, `.git`, `__pycache__`), because any program can make a folder with such a name. Full scan takes longer because of this. The other scan types are unchanged.
- **Looks inside more kinds of file.** Virtual hard disks (`.vhd`, `.vhdx`), old-format tar archives, files embedded in RTF documents, and e-mail files (`.eml`) with their attachments are now opened and their contents checked. When Ellis cannot read part of one, the result says "Could not fully scan" and never "No threats found".
- **Ellis notices when its own files were changed by something else.** The allow list, the settings, the list of files you restored and the list of files already found clean each get a keyed fingerprint when Ellis writes them.
  - An allow list or restored list changed outside Ellis is not used. The changed file is kept beside the original, named `...changed-<date>`, and Ellis tells you.
  - A changed list of clean files is thrown away, so those files are checked again.
  - Changed settings are still used, and Ellis tells you to check your switches.
  - This catches edits by hand, by a script or by a copied-in file. A program written to attack Ellis and running under your account can still get past it, as it can with any app that works without a password.
- **A second question, outside the app's page, before protection is lowered.** Windows shows its own Yes/No box (No is the default) before Ellis restores a file rated High or Critical, allows a file that is rated High or Critical or matches known malware, switches off real-time protection, one of its watches, the Defender double-check or automatic quarantine, or adds a trusted signer. The page alone can no longer do these.
- **Old plain-text API keys are removed.** If a data folder from one of Ellis's earlier names still holds a key in plain text, Ellis now empties that key in the old settings file and tells you. Nothing else in the old folder is touched, and Ellis's own encrypted copy is unchanged.
- **Terms version 4.** Setup, the app and ellis-scan ask you to agree again. The numbered rules are the same. What changed in the full terms:
  - "Known malware" is defined: a match with a threat list, Microsoft Defender, an online look-up, a listed web address the file came from or contains, or the published markers of a documented malware family. A match reports what that source says and can be wrong.
  - Ratings, labels and messages are opinions however shortly they are worded.
  - The automatic-quarantine sentence names every kind of match that counts.
  - ellis-scan is described as published for Linux and macOS.
- The notice after an automatic quarantine reads "matches known malware", not "is known malware".
- **Three false alarms fixed** (details in DETECTION-CHANGES.md): the terminal `mintty.exe` and the profiler `ssp.exe` in Git for Windows, and Windows SDK `.winmd` files that hold names but no code. All three are now Low.
- **Harden Windows says when a step failed.** Removing SMBv1 and PowerShell 2.0 used to hide any error. Each now reports "already removed", "not part of this Windows" or the reason Windows refused, and the last line says how many steps could not be applied.
- **Harder to slip past.** Seven gaps found by testing Ellis with harmless imitations of evasion tricks are closed: scripts hidden with zero bytes or UTF-32, archive names ending in a dot, encrypted files in archives shown as clean, threat-list matches inside zips, shortcut command lines with extra switches, a driver-testing signature treated as a trusted publisher, and reused results on USB drives. Details are in DETECTION-CHANGES.md.
- **Real-time protection** no longer passes over programs and scripts whose names start with `~$` (only Office's own lock files are skipped), and checks a program again when a different file is put at the same path.
- **A false alarm fixed.** An archive whose files Ellis cannot unpack was rated higher for every file inside, so a game's pack of 48 pictures came out as Very high risk. It is now Low and shown as "Could not fully scan", with one line saying what was not opened. If the files that cannot be unpacked are programs or scripts, that still counts against the archive.
- **Files Ellis could not fully check are always listed.** They used to be hidden together with the clean files unless "Show clean files" was on.
- **Wording that matches what happened.** Pixel says "Quarantined something" only when a file was moved, and "Spotted something" otherwise. A system check that could not run some checks says so. The streak reads "Daily check done N days in a row". The "Potentially unwanted" label now shows on results. The first-run pages give the full rule for automatic quarantine.
- **Documents corrected.** PRIVACY.md now covers Microsoft Defender (the double-check, and the cloud protection and sample sending that Harden Windows switches on) and says look-ups cover every program, script, document, shortcut and archive scanned, not only risky ones. README says what Undo leaves as it is and what the update check can and cannot show.
- **API keys are better guarded.**
  - The app's page can now call only the app's own listed functions. Before, a script running in the page could have reached the saved keys through an internal name. No way to get such a script into the page is known; the door is now shut anyway.
  - A redirect to another port or another site never carries a key along, and the abuse.ch list downloads follow redirects only on their own site.
  - Old log lines are cleaned once: versions before 1.1.0 could write the abuse.ch key into an error line.
  - If an earlier-named data folder still holds a key in plain text, Ellis tells you which folder so you can delete it. Ellis does not change that folder.
  - Ellis now says so in the log if it could not re-save an old plain-text key encrypted.
  - Any program running under your Windows account can still ask Windows to decrypt the keys. That is how Windows protects them and Ellis cannot change it.
- **Faster scans of scripts and web pages.** Before a script rule runs, Ellis now looks for the plain words that rule needs, and skips the rule when they are not in the file. On a test folder of 1,800 ordinary installed files a scan took less than half the time. The rules and every rating are unchanged.
- **Update Ellis from the app.** Settings > Updates has **Check for updates** and **Update now**.
  - Only this project's official GitHub releases are used. The installer runs only after its SHA-256 matches the release's `SHA256.txt`; anything else is deleted.
  - Setup opens as usual, so you see the rules, and your settings, quarantine and history are kept.
- **Automatic update checks (off by default):** once a day, **Tell me** or **Install automatically**. They wait during scans, on battery saver, on metered connections and in full-screen apps.
  - Automatic installs are silent only if you already agreed to the same version of the rules on this PC. If an update changes the rules, Setup opens so you can read them first (`Ellis-Setup.exe --update`).
- `ellis-scan --check-update` says whether a newer version is out. It downloads and changes nothing.
- PRIVACY and README list GitHub as the service contacted for updates.
- **ThreatFox threat list** (with the same free abuse.ch key): malware hashes, links, sites and control-server addresses. Reasons now name the malware family when the list says it. Real-time protection warns (High) when a program connects to a listed control server; it doesn't block the connection.
- **Ransomware watch** (on by default, warns only): Ellis watches Documents, Desktop, Pictures, Music, Videos and their OneDrive copies. It warns (Critical) when many files suddenly stop looking like their type and look encrypted, get a new ending added (`report.docx.locked`), or ransom notes appear in several folders. Saving, unzipping and renaming photos don't trigger it. It reads only the first 4 KB of a changed file, and in a way that never stops other programs saving or renaming it. Turn it off in **Real-time protection**.
- **"Potentially unwanted" label** for programs and scripts with bundled-offer screens, code that changes another browser's homepage or search, forced browser extensions, or scareware wording. It is behaviour-based with small points, and never quarantines by itself (see DETECTIONS.md). A sweep of 1,500 installed programs on the test PC labelled none.
- **Harden Windows > Exploit protection** (ticked by default): makes sure Windows' own exploit protections (DEP, SEHOP, Control Flow Guard and ASLR) are on for every program. These are the Windows defaults, so on most PCs nothing changes. Undo restores the exact previous setting.
- **Report wrong rating** button in a file's details. It opens the public GitHub form filled in with the file's SHA-256, rating and reasons only, never its name or folder. You check it before posting.
- **Detection changes are logged publicly** in [DETECTION-CHANGES.md](DETECTION-CHANGES.md), one entry per rules version.
- Settings shows when each threat list (MalwareBazaar, URLhaus, ThreatFox) last updated, and why one failed.
- **Protection layers** on the Real-time page show each part of Ellis (Aegis, Sentinel, Gatekeeper, Rewind, Spectre) and what it can honestly do: detect after the fact, block, restore, or not built yet. It also shows whether each one is on, off or offline.
- A real-time check that fails 5 times in 10 minutes rests for 10 minutes and shows as offline, rather than retrying every 2 seconds. The same alert about the same file within 2 minutes is shown once, not repeatedly.
- **Behaviour chains:** when a program in your user folders does three of these within 30 minutes, Ellis sends one High alert listing the steps: is downloaded, runs, sets itself to start with Windows, goes online. A child process counts towards the program that started it. Each step alone stays as quiet as before. It warns only.
- **Looks inside installers:** self-extracting programs (a ZIP, 7z, RAR or CAB archive after the program) and MSI packages (the cabinets inside) are opened and their files checked, without installing or running anything.
- **Aegis model updates:** when you check for updates (or have automatic checks on) and the latest release has a newer Aegis model, Ellis downloads it, checks it against the release's SHA256.txt, and uses it without a reinstall. A model that doesn't fit this version, or is older, is ignored.
  - Models now carry a release date, which is how Ellis tells a newer one from an older one. A model without a date is refused, and the activity log says why.
- **Spectre (new and rare software):** Ellis remembers, on this PC only, when each program was first seen and how many copies exist. An unsigned program in your user folders that is brand new here gets a few points, never enough to change a rating by itself.
- **Fewer false alarms:** .NET single-file apps (one program with the .NET runtime and the app's files packed inside) are no longer rated by the runtime's own traits; their packed files are checked one by one instead. GameMaker's ProjectTool.exe went from Critical to Low.
- **Fewer false alarms:** window toolkit libraries such as Tk count keyboard and screen functions at half weight, and documentation that says "local state" is no longer taken for a password stealer.
- **Scans no longer hold files:** other programs can rename, move or delete a file while Ellis is reading it. Before, a download finishing or an installer replacing a file during a scan could fail with "file in use".
- Fixed: **Update now** shows the download percentage. The progress message was being handed to the app-updates list, so the button only ever said "Downloading…".
- The built app's self-test now fails if the named-rule (YARA) layer is missing, so a build without it can't be released by accident.
- Documents corrected to match what Ellis does:
  - DETECTIONS.md said there were no built-in trusted publishers. There is a short list of large publishers in `engine.py` whose valid signatures lower a score a little more than other signatures do. It now says so, and gives the automatic-quarantine rule in full.
  - PRIVACY.md lists the **Report wrong rating** button, names the GitHub address used for update checks, and says when the app-update check runs.
  - README gives the same automatic-quarantine rule as the terms and DETECTIONS.md.
  - LICENSES.txt lists ThreatFox and GitHub among the online services, and three small bundled libraries that were missing (six, packaging and part of setuptools).

## 1.3.0

- **Aegis, a learned check for Windows programs.** A small model (3.8 MB) built into Ellis rates how closely a program's structure (headers, sections, imports, byte and string statistics) matches known malware. It was trained on the public EMBER2024 feature set; no malware was downloaded or run to make it.
  - It runs offline and sends nothing.
  - A close match adds 20 points and a weaker match 10, both discounted for validly signed programs. On its own it can rate a file Medium at most, and it never quarantines anything.
  - On 540,000 held-out programs (first written here as 1.08 million: the published data lists each one twice) it caught about 88% of malware while flagging about 1 clean program in 680 (the stronger reason: 83%, about 1 in 1,900). It catches only about a third of the hardest "challenge" samples, so a clean Aegis result means little on its own.
  - Ellis checks the model file's fingerprint and ignores a changed file. It skips Ellis's own program files.
  - Turn it off in **Settings > Aegis learned check**. Cached clean results are checked again with the new model.
- ellis-scan for Linux and macOS includes Aegis too, and its download now includes the licence texts.
- The model is also attached to the release as `aegis_model.json`.

## 1.2.2

Fixes from a full review of 1.2:
- **ellis-scan on Linux and macOS:**
  - Programs no longer get a false "signed with a certificate Windows does not trust" reason (+15). Signatures can't be checked there, so none is given.
  - It no longer copies a folder named `~/Guardian` or `~/Portcullis` into its data folder. Those were old Windows data-folder names.
  - A folder containing a named pipe no longer makes it wait for ever: pipes, sockets and devices are skipped.
  - The "Type yes" prompt goes to the screen (stderr), never into `--json` output.
  - A data folder it can't write, or any other failure, now exits with 2 (error), never 1 (found). Files it couldn't read also give 2 when nothing was found.
  - Without `bsdtar` on Linux, 7z, RAR and CAB contents can't be checked, and the reason now says so. The README explains how to install it.
- **The app does nothing on its own until the rules are agreed:** no real-time watch, scheduled checks, Explorer scans or start-up changes. It starts them as soon as you agree, even if the data folder was deleted.
- The agreement screen shows its messages (such as "could not save") on the screen itself, and moves focus to the app once you agree.
- Setup: no stray blank space above the rules, and agreeing is recorded once.
- Tests never touch your real data folder on Linux or macOS. The repository check catches more names, formats and key patterns, with fewer false alarms. The release build runs these tests on Linux and macOS too.

## 1.2.1

- **No second agreement after installing:** agreeing to the rules in Setup (or installing with `--accept-terms`) now counts for the app too. The app asks only if you haven't agreed to this version of the rules on this PC.
- The agreement screen shows the Ellis shield, like the setup guide.
- PRIVACY lists the agreement record, and says what ellis-scan keeps on Linux and macOS and that it sends nothing.
- README mentions ellis-scan next to the Windows download.
- The release workflow uses current versions of GitHub's actions, which run on Node.js 24. The macOS build runs on `macos-latest`.

## 1.2.0

- **Linux and macOS: ellis-scan.** A command-line file checker with the same checks as the app. It rates files for Windows threats before they reach a Windows PC. It is offline, read-only and never moves or deletes anything. Downloads for Linux x86_64 and macOS on Apple silicon are built, tested and attested by GitHub Actions. Exit codes suit scripts, and `--json` gives machine-readable output. The engine now loads on Linux and macOS: Windows-only parts (registry, Authenticode, Defender, alternate data streams) are skipped there. Its data folder is `~/.local/share/ellis` on Linux and `~/Library/Application Support/Ellis` on macOS.
- **"Do you agree to these rules?"** The app (on first start, and once after this update), Setup and ellis-scan now show nine numbered rules before anything else, and you agree with a tick box or by typing "yes". The rules cover: no warranty; at your own risk, with no responsibility for damage or loss to the extent the law allows; you're responsible for your choices and backups; only on computers you own or manage; ratings can be wrong; online services' terms; lawful use; consumer-law rights kept; the full terms apply. Choosing "I don't agree" closes Ellis without changing anything. Each agreement is recorded with date, version and a hash of the rules in `agreement.txt` in the data folder, a new file; settings.json is unchanged.
- **Terms version 3** (TERMS.md) starts with the rules in short and covers ellis-scan.
- Tests in `tests/test_agreement.py`.

## 1.1.3

- **Terms version 2** (TERMS.md): automatic quarantine is described (on by default, Critical known malware only, can be turned off, can be restored). There are lines on export and sanctions, on age, and that changed terms apply only to later versions.
- **Setup records the acceptance:** the setup log line now has the date, the Ellis version, the terms version and the SHA-256 of the exact terms shown. Setup's summary no longer says every change has an undo: emptying the quarantine and some clean-up actions can't be undone.
- **About** has buttons that open the terms of use, the privacy notice and how ratings work. The VirusTotal key hint gives the free key's limits and says VirusTotal sees the fingerprints you look up.
- **Policies:** PRIVACY says where each online service is based, that services may log fingerprints with your key and address, what winget contacts, and credits CIRCL. SECURITY gives response times and a route for false positives, antivirus vendors and abuse reports. README has a new introduction and a Microsoft trademark notice, and says never to turn off Windows protections to install Ellis. TRADEMARKS, DETECTIONS, CODE_OF_CONDUCT, CONTRIBUTING and LICENSES.txt are updated to match.
- Tests in `tests/test_wording.py`.

## 1.1.2

- **Trusted command launchers are now your choice:** Ellis no longer has a built-in trusted launcher. Ellis 1.1.1 lowered a Medium "suspicious command" alert to Info when Claude started it. Now you list the signer names you trust in Settings > Allowed files and folders > Trusted command launchers; the list is empty by default. If you relied on the old behaviour, add `Anthropic, PBC` there. Even for a trusted launcher, a command that tampers with antivirus, deletes backups or restore points, goes after saved logins or sessions, sends data to a chat bot, adds a user, clears event logs, or is heavily disguised is shown at its real level. New setting `trusted_launchers` in settings.json (older versions ignore it). Documented in [DETECTIONS.md](DETECTIONS.md); tests in `tests/test_hardening_lows.py`.
- **Wording:** the app no longer says "Protected", "All clear" or "Nothing leaves this PC". It says what is true: "Protection on", "No problems found", and that your files stay on this PC (abuse.ch sees your key and internet address when Ellis fetches its lists). Setup's acceptance line adds "to the extent the law allows", and Setup won't let you accept terms it couldn't show you. Tests in `tests/test_wording.py`.
- **Documents:** TERMS.md names the publisher (an individual in Australia), says how to contact them, and says the terms don't limit rights under the Australian Consumer Law that can't be limited. SECURITY.md promises good-faith researchers no legal action. README says the repository contains no live malware or working exploits.

## 1.1.1

Fixes from the security review of 1.1.0 (tests in `tests/test_bypasses.py`).

- **Files read as the wrong type:**
  - A shortcut, tar or disk image with `%PDF-` near its start was read only as a PDF. File types are now recognised by their fixed markers first, and a `.lnk` is always read as a shortcut too.
  - A zip, jar or Office file with other bytes in front of it is opened. A `.zip` or `.jar` that isn't a readable archive is marked as partly checked.
  - Disk images: the long-name (Joliet) file list is read as well as the plain one, and an image whose two lists differ is flagged. Folders are followed 16 levels down, not 2. An image with a UDF file list, which Ellis doesn't read, is marked as partly checked.
  - Scripts are read to the end in 4 MB steps, up to 32 MB, so a payload after megabytes of padding is found.
- **Commands spelled to slip past the rules:**
  - Rules also run on a copy of the text with cmd carets, PowerShell backticks and empty `""` removed, such as `po^wer^shell`.
  - Every short form of `-EncodedCommand` and `-WindowStyle Hidden` is recognised, with `/` or a typographic dash, a quoted value, or `-WindowStyle 1`.
  - `Set-ExecutionPolicy Bypass` with `-Scope Process` only in a trailing comment counts again.
- **Trust given too easily:**
  - The scripts Ellis runs as administrator load modules only from PowerShell's own folder. The earlier fix used the `ProgramFiles` environment variable, which a program may be able to change.
  - A Microsoft signature clears "uses the name of a Windows system program" only when the program's built-in original name matches its file name.
  - A well-known browser extension ID is trusted only on an extension that came from the store and updates from it. The same ID on a loaded or side-installed extension is flagged.
  - Folders created at the top of the Windows drive (`C:\Games`, `C:\Intel`) count as user-writable, so programs there are checked when they start.
  - Allowing a folder no longer hides a file in it that is listed as known malware.
  - The remote-template check reads either kind of quote, spaces and character references, has no size or count cut-off, and flags network shares again.
- **Signatures and earlier results trusted too far** (tests in `tests/test_trust.py`):
  - A valid signature lowers a file's score only when Windows could check the certificate against a revocation list it has cached. When it could not, the file is still shown as signed, with a note, but nothing is lowered. Before, a stolen certificate that had since been withdrawn gave the same discount as any other.
  - A signature in Microsoft's name counts as Microsoft's only when its certificate chain ends in a Microsoft root. A certificate that merely carries the name is flagged.
  - Data placed inside a program's signature block, where the signature doesn't cover it, is reported. A valid signature doesn't discount that reason.
  - The content check and the signature check must be about the same, unchanged file. A file replaced or rewritten between the two gets no signature credit, is marked as partly checked, and is not remembered as clean.
  - Remembered results (clean, hash, signature, Defender) are also tied to the file's NTFS change number, which Windows raises on every write and a program cannot set back. A file rewritten in place with its size kept and its modified time put back is checked again. Results remembered by 1.1.0 are checked again once after the update.
- **Setup and releases** (tests in `tests/test_hardening_lows.py`):
  - Installing outside your own user profile: Setup gives the new folder permissions of its own (you, SYSTEM and Administrators), so another account on the PC can't replace the program files. It refuses a new install on a drive that has no permissions (FAT, exFAT). An existing install there can still be upgraded.
  - Setup refuses a packaged file name that starts at the root of the drive, which Python 3.13 no longer treats as an absolute path.
  - The release workflow is split in two. The job that runs the build tools, the tests and the built app can only read. A second job, which runs none of that, checks the installer's SHA-256 and then signs the provenance and attaches the files. Every action is pinned to a commit, and the code is checked out from the tag itself.
  - Software updates are installed from the source winget listed them under.
- **Smaller detection fixes:**
  - A shortcut whose command is padded with tabs or line breaks, not only spaces, is flagged, and the command after the padding is read.
  - New file types: `.msc` console files that carry script, `.rdp` files that share your drives, `.slk` and `.iqy` spreadsheet files that run or fetch something, `.theme` files that load from a network share, ClickOnce and Java Web Start launchers, `.diagcab` and `.wsc`. They are also looked at inside archives.
  - PDFs: names written with `#xx` escapes (`/J#61vaScript`) are read, compressed object streams are unpacked (up to 8 MB), and `/AA<<` counts as an automatic action.
  - Online look-ups: a Team Cymru answer, which arrives over ordinary DNS, now rates a file High at most without other findings. A CIRCL listing no longer lowers the score of a file that has a definite finding.
  - If the named-rule (YARA) check fails or times out on a file, the result is marked as partly checked. The text rules also apply to UTF-16 text without a byte-order mark and to text with a stray zero byte.
- **Disguised droppers that rated Low** (found by testing 1.1.0 with inert samples; tests in `tests/test_disguise.py`):
  - Office macros: macro source is stored compressed, so words such as `Document_Open` and `Shell` were not in the file as written. Ellis now unpacks the macro source before checking it, and runs the script rules on it too.
  - Scripts that assemble their commands at run time: before the rules run, a copy of the text has the usual tricks undone. These are strings split into pieces (`'MS'+'XM'+'L2'`), `Chr()` and `[char]` codes, `String.fromCharCode`, the PowerShell `-f` format operator, backticks, and `iex` picked out of a system variable. When the disguise was hiding a download or a command that starts something, that is a reason of its own.
  - PowerShell started hidden with an encoded command is flagged in scripts and in MSI installer actions.
  - Program checks recognise both spellings of a Windows function (`...A` and `...W`).
  - Microsoft Defender is asked about a file named like a program whose content isn't a program Ellis recognises.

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
- **Hardening review** (regression tests in `tests/`; run `python -m unittest discover -s tests -t .`):
  - **Status:** "Protected" is shown only when real-time protection is running, its new-file and new-program checks are on, no check keeps failing, and an antivirus is confirmed active. Anything Ellis can't confirm shows as "Partly protected" or "Checking…", with the reason.
  - Ellis re-reads the antivirus state every 5 minutes, restarts real-time protection if it stops unexpectedly, and says so. After three restarts in 15 minutes it stops trying and tells you protection is off.
  - A scan that crashed, or that couldn't read some files, no longer reports "All clear". The summary says how many files could not be scanned, and a failed scan doesn't count as a completed daily or weekly check.
  - A new file that is still locked is tried again several times. If it still can't be read, the log says it was not checked.
  - **Quarantine:** a file is removed only after its copy is written to disk and matches what was scanned. A file that changed since the scan is left alone.
  - **Restore:** never overwrites an existing file, never restores a damaged copy, leaves no partial file behind, and keeps the item in quarantine if anything fails.
  - **Administrator scripts** (restore point, offline scan, hardening undo) no longer write or delete files in Ellis's data folder. They report through their exit code. Undo uses only the backup kept in the registry under `HKLM`, which needs administrator rights to change. The `hardening-backup.json` file that early versions kept in the data folder is no longer used, because any program could have edited it: Ellis renames it to `hardening-backup.imported.json` and leaves it for you to read. If you hardened Windows with one of those early versions and never since, use Windows Security to change those settings back.
  - Real-time file scans run on their own bounded queue, so a folder that fills with thousands of files can't hold up the other checks.
  - The clean-result cache also checks the file's identity and creation time. A zipped threat list that expands past the size limit is refused.
  - A quarantined file whose details can't be read is now listed as "Details lost" and can be deleted or restored. It is restored to `Documents\Ellis recovered` with the ending `.quarantined`, so it can't run by accident.
  - A file you restore is not moved back to quarantine by itself. Ellis still warns about it. Quarantining it again yourself ends that.
  - The tray icon turns amber when real-time protection is running but Ellis is only partly protecting.
  - **Setup:** an upgrade now moves the old version aside and puts it back if anything fails. Before, a file in use during an upgrade could leave a folder without `Ellis.exe` that neither Setup nor the uninstaller would touch. Setup can now repair such a folder. The uninstaller checks again that Ellis is closed before removing files.
- **API keys** (VirusTotal and abuse.ch):
  - Error messages from a threat-list update can no longer contain the abuse.ch key. abuse.ch puts the key in the download address, and a failed download could copy that address into the message shown in Settings and saved with the lists.
  - Ellis no longer writes TLS session keys to the file named in the `SSLKEYLOGFILE` environment variable, which Python does by default. Certificates and host names are still checked.
  - Saving a key no longer sends it back to the window, and typed keys are cleared from the input boxes once saved.
  - A key with spaces, line breaks or other odd characters is refused.
  - `settings.json` is written whole and then swapped in, so a failed save can't wipe your settings and keys.
- **Scanner and system-check review:**
  - A script that starts with the first bytes of a PDF or an archive is still read as a script. Before, it was read only as the other type and came out clean.
  - A file larger than what Ellis reads of it (4 MB for scripts, 16 MB for web pages and PDFs) is marked as partly checked, not as clean. The same goes for a zip or tar that can't be opened, a tar with data after a damaged block, and a Java archive whose classes weren't all read. The class limit went from 3,000 to 20,000.
  - Three patterns that took minutes on a crafted web page, archive entry name or start-up command now run in linear time.
  - The scripts Ellis runs as administrator load PowerShell modules only from the two system folders, not from your Documents folder.
  - The temporary-file clean-up deletes through an open handle and checks where that handle really is, so a folder swapped for a link mid-way can't redirect it. It refuses a %TEMP% that points into Program Files, ProgramData, or your user folder outside AppData\Local. As administrator it accepts only the standard folder.
  - "Stop and quarantine" checks that the process is still the same program before ending it. Allowing a file always records its SHA-256. "Show in folder" takes only local drive paths. The window compares its own address part by part. `?demo` does nothing in the real window.
  - The system check knows Ellis's own helpers by process ID, not by parent. An IPv4 address written as IPv6 is no longer treated as private. A scheduled task under `\Microsoft\` that runs a script host is checked. One malformed browser profile no longer ends the whole extension check.
  - YARA text rules also match UTF-16 scripts, and rule files can't include other files.
- **Fewer false alarms.** A set of 38 harmless files that look like everyday software (admin scripts, build scripts, minified JavaScript, Office files, a game mod, copies of signed programs) is now part of the tests. 12 were rated Medium or above; 3 still are, on purpose, because they really download a program and run it.
  - "Downloads something from the internet and runs it" needs the download and the run tied together: run from memory, a downloaded program or script that is then started, or a Windows tool that has no everyday reason to download. A script that only downloads in one place and starts a program in another gets a smaller, separate reason.
  - Decoded text counts as "hidden or encoded" only when the decoded value itself is run.
  - `Set-ExecutionPolicy Bypass -Scope Process` no longer counts as weakening Windows security.
  - A shortcut to `powershell -File <script>` or `wscript <script>` with nothing else is rated as a shortcut to a script file.
  - A copy of a real Windows program with Microsoft's signature intact isn't called an imposter.
  - The remote-template check needs the template relationship itself to point at a web address.
  - YARA: the Discord/Telegram, ClickFix, mshta, script-dropper and remote-template rules need the whole pattern, not two words in one file. A Telegram or Discord address alone is 15 points, not 20.
- **New checks** in file types Ellis already reads, each tested with a harmless trigger and an everyday near-miss:
  - A script that loads a program straight into memory from bytes (`Assembly::Load`), so there is no file to check.
  - A script that clears Windows event logs.
  - A batch file or shortcut whose commands are split with carets (`p^o^w^e^r...`).
  - A shortcut whose command is padded with a long run of spaces.
  - A web page that opens a Windows tool through an `ms-msdt:`, `search-ms:`, `ms-officecmd:`, `ms-search:` or `ms-appinstaller:` link.
- **Settings file:** Settings > Data can export your settings to a file and import them on another PC. API keys and the allow list are never included. Import shows every change first and warns if the file switches a protection off.
- **Legal and project files:**
  - [LICENSE](LICENSE) (GPL-3.0-or-later)
  - [LICENSES.txt](LICENSES.txt), with full licence texts in `licenses/`
  - [TERMS.md](TERMS.md), [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md)
  - [DETECTIONS.md](DETECTIONS.md), [TRADEMARKS.md](TRADEMARKS.md), [GOVERNANCE.md](GOVERNANCE.md)
  - [CONTRIBUTING.md](CONTRIBUTING.md) (sign-off required), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SUPPORT.md](SUPPORT.md)
- Publisher is now "Riza Karlsen".
