# Detection changes

Every change to how Ellis rates files, newest first. Each entry is one rules version (`RULES_REV` in `engine.py`). When it changes, Ellis checks again the files it remembered as clean. Ellis's tests fail if the rules version has no entry here.

Think a rating is wrong? See [DETECTIONS.md](DETECTIONS.md#think-a-rating-is-wrong).

## 2027-01-02.180

A long web page that mentions a command in one chapter and the keys for pasting in another no longer counts as one that asks to paste the command. The list of changes in the manual of Python (2.2 million letters on one page) was Medium. In a page that shows more than 50,000 letters the keys have to be named within 5,000 letters of a command, on a shorter page they are enough as before

## 2027-01-02.179

What a program can do is no warning if it looks harmless. A graphics add-on for games (a renamed library beside the game, with hotkeys, downloads and a certificate of its own) was High, an older .NET setup that was cut off and the copy of a PowerShell library that Windows keeps itself were Medium. In a program that Aegis takes for clearly harmless (under 1%), and that was not downloaded, abilities, packing, a changed name, the name of a Windows library, a missing or self-made signature and unread parts no longer add up to a warning by themselves. They are still named. Of 90,000 harmful programs 0.21% look that harmless to the model, of 89,995 harmless ones 91%. Everything else counts as before: commands, addresses, disguises, a false maker, broken signatures and whatever was downloaded

## 2027-01-02.178

A valid signature no longer silences Aegis. In a signed program its points are cut and 15 taken off, so even the surest score ended as Low, without a word. If the publisher is not one of the well-known ones and the score is 99.8% or more, the program is now Medium at least, and a reason says why. Measured on 59,196 signed programs of four weeks the model did not learn from: 0 of 49,068 harmless ones reach it, 51% of 10,128 harmful ones do. Nearly half of those harmful ones have a signature that is probably broken, though: of the 5,438 whose signature could be valid, it is 38%

## 2027-01-02.177

Four wrong warnings found among 57,124 installed files of other makers, all Medium. What a packer such as UPX leaves behind is one fact in four sentences: in a program with a valid signature that looks like no known malware it no longer makes Medium by itself. An unsigned library of a large maker in the folder Windows keeps .NET libraries in counts for 4 points, not 10, if it looks like no known malware. A decoder that stands inside a module written as text (webpack) is not taken for what is run. In a JavaScript program of megabytes, "downloads and also starts programs" next to one more everyday sign counts for 5 points, not 10.

## 2027-01-02.176

Aegis, the learned check of programs, has a third level. A program whose score is over 99.99% now gets 45 points (High by itself), not 20 (Medium). None of 89,995 harmless programs came that far, and 62% of 90,000 harmful ones did. A valid signature still takes points off, and nothing is quarantined because of it. Gatekeeper, if it is on, holds an unsigned program with this rating until you decide, as it does with every High one.

## 2027-01-02.175

- Fewer false alarms: a batch file that is a PowerShell script as well, and hands its own whole file to PowerShell (such as `vcpkg-init.cmd` of Visual Studio), is no longer said to build code on the fly. What is in the file is rated as before, and a part of the file, another file or a changed text still counts.

## 2027-01-02.174

- Pictures (.svg) with script code: also when the script element has a prefix, or the code starts with an animation.

## 2027-01-02.173

- What was not read because it is too large is said, with no points: scripts of browser extensions, registry files, launcher files, `desktop.ini` and Windows Sandbox files over 4 MB, and project settings over 2 MB.

## 2027-01-02.172

- A program from the internet whose certificate was issued in the last 30 days: its signature takes fewer points off (8 instead of 15), and its other reasons count for 80% instead of 60%. Large publishers, Microsoft and programs that were installed on this PC are rated as before.
- A program that says OpenAI or Anthropic made it, but is unsigned or signed by somebody else, gets points for that.
- Fewer false alarms: the PawnIO driver, which newer hardware monitors use, is no longer called weak. It is on no list of weak drivers.

## 2027-01-02.171

- Browser extensions (`extwatch.py`): what the browser's maker says about one (malware, unwanted, taken out of the store), a script that is no longer the one from the store, a script or server on a list of malware, chats or the sign-in of an AI assistant that are sent away, the protection of websites taken away to put code into them, and the page for removing extensions kept shut.
- What a page's script hands to the background, and the background sends on, is followed. Scripts that other scripts name are read too, also those of well-known extensions.

## 2027-01-02.170

- Fetched shell scripts that are run with words of their own, from further places in loops and functions, and in long or late Makefile lines.
- Web pages in PHP that run what a visitor sends, also when the value takes a detour through another variable.
- Mails whose links lie about where they go, also late in the mail or between many other tags. What was too long to read is said.
- Visual Basic files behind very long remarks, and sign-in pages whose fields are written in unusual ways.

## 2027-01-02.169

- Fewer false alarms: an add-on that answers programs on the same PC is no longer taken for a back door on a website; a tool installed the way its maker says, in notes for an AI assistant; a button that copies an address for donations; a company that sends its PCs to its own proxy or name servers; a sign-in page for a server on this PC; and the copy of Windows that Windows keeps for Windows Sandbox and containers.
- What many harmless parts hid before is rated now: in saved Python objects, AI models, Blender scenes, Access databases, disk images, winmail.dat and registry files.
- What is too much to be read in one of these files is said in the result.

## 2027-01-01.168

- Script checks: a short line in an installer script can no longer keep a scan busy for good; calls under another name, settings kept in a table and filtered input are followed.

## 2027-01-01.167

- Heaps of harmless things in front of the one that counts no longer hide it: in old Excel files, Office documents, help files, installers, the resources of programs and add-ins, .NET programs, scripts for games and AutoHotkey, mails, and the rarer kinds of file. Where a limit is still reached, the result says so.
- Two kinds of file that were made to take long (a script for games, a Gradle build file) are read in less than a second instead of 20 to 60.

## 2027-01-01.166

- The script inside programs made with AutoIt and inside .a3x files is unpacked and rated like an .au3 file. Written from public descriptions of the format; not yet tried on a genuine file. What cannot be read completely still says so.

## 2027-01-01.165

- .NET programs that unscramble a hidden part, add it to themselves as a module and start it are rated Medium (25 points). Honest programs are packed like this too, so it is no warning by itself.

## 2027-01-01.164

- .NET programs that make a hidden program readable with a loop of their own, load it into memory and start it are High, like those that use a
  cipher of Windows. 2,661 real .NET programs that can load others: no new warning.

## 2027-01-01.163

- Scripts in PowerShell, batch, VBScript, AutoHotkey, AutoIt, Python and JavaScript that take the sign-ins Windows has saved and send them
  away are High now. Until now only PowerShell was noticed, and only when it copied the folder first. Using a saved sign-in of one's own, or
  looking at the list, gets no points. 41,000 real scripts: no new warning.

## 2027-01-01.162

- Scripts and web pages: filler no longer hides anything. Some rules read only the first megabytes or the first 20,000 lines, so empty lines,
  remarks or junk code in front could lower the score, and Ellis did not say so. A long script is now rated once more without its filler, or
  piece by piece. It counts only when one piece is High by itself. 2,100 real long scripts and 4,112 real web pages: no new warning.
- A download from a maker's own site is no longer excused when the script first stops checking certificates, sends its traffic through
  another computer, or gives the download command a meaning of its own.

## 2027-01-01.161

- .NET programs: a heap of harmless files can no longer hide a harmful one. Up to 400 different files inside one program are checked
  (40 before), those that were packed or disguised first, and copies of one file count once. Thousands of short texts no longer push a file
  out of sight, and up to 60 packed scripts are read (8 before). When there are more, Ellis says so.
- Scripts inside .NET programs are also found when their name does not say that they are scripts.

## 2027-01-01.160

- Speed only, no result changes: the plain pieces of the script rules are looked for in one pass, and a rule searches only around them. Scripts, web pages and packages are checked 14 to 40 % faster.

## 2027-01-01.159

- Exceptions for honest scripts closed that others could hide behind: places of Google, GitHub and Amazon where anybody can put a file, a remark in front
  of the code, a chat bot that only names the chat, a word about localhost, tables with the same name, and a few smaller ones.
- A whole file of keys in the sign-in line of a request counts as sent away.

## 2027-01-01.158

- A number field in a Word document could keep a scan busy for hours; also four other slow spots in presentations, tables and zip files.
- Mails inside winmail.dat, old Excel and PowerPoint files with other stream names, and macro sheets or slides in folders with other names are read.
- A zip with an odd list and very many files is no longer said to hide files.

## 2027-01-01.157

- .NET programs: one that loads a decrypted, fetched or base64 program into memory and starts it is noticed whatever way it starts it. Files in
  `.resources` sets and packed, reversed or XORed programs inside are opened. The PowerShell class, runspaces and WMI are followed as well.

## 2027-01-01.156

- A typing test that sends how many keys were typed, and a release script that sends the key of the gh tool to its own server, get no warning.
- Keys typed on a page are followed when they are put into another name first; `gh.exe` counts like `gh`.

## 2027-01-01.155

- The exceptions for honest scripts of .148 are narrower: programs that start other programs do not count as harmless, nor does a table of
  commands that the script fills later with what came from outside.

## 2027-01-01.154

- A user script that sends a sign-in to a webhook or form on the very site it runs on is noticed again (lost in .148).

## 2027-01-01.153

- PowerPoint shapes that run a command are noticed in the old format (.ppt, .pps) as well.

## 2027-01-01.152

- Attachments that Outlook packed into a winmail.dat are taken out and checked, also when that file is attached to a saved mail.

## 2027-01-01.151

- More ways in which an Office document starts something: a PowerPoint shape that runs a command, old Excel macro sheets that run by themselves,
  an add-in from a bare address, DDE links in Word and Excel files that are plain XML, web pages or text, and in OpenDocument files.
- Internet shortcuts and PDFs that start a program on a share of an unknown computer count for more.

## 2027-01-01.150

- Files dropped into Word, Excel and PowerPoint documents (old and new formats) are taken out and checked like files in an archive. Before, only
  the name of some of them was looked at, and only in the old formats.

## 2027-01-01.149

- A zip that Windows opens but other readers refuse (a wrong number in one header) is read by its own list of files, so nothing in it goes
  unchecked. One broken header no longer hides the other files of a zip without a list.

## 2027-01-01.148

- Honest scripts are no longer accused: a program that is written out and gets only a word from outside (pip, ffmpeg, git), a command picked
  from the script's own table, a table name in back quotes, a drawing that a page includes, a folder read from the registry, the sign-in in a
  header sent to its own server, buttons that show a password or copy an address. Of 90 honest samples 38 set off a warning before, 8 do now.

## 2027-01-01.147

- What was found inside a program (script of AutoHotkey, files in a .NET program, an Excel add-in, JavaScript) was lost when anything at all lay
  behind the program, a signature included. It counts now.
- The shortcuts that an NSIS setup makes are read; AutoHotkey programs are also known by the first line of their script; a WinRAR setup whose
  comment begins with its command; PowerShell scripts in .NET programs that begin in another alphabet.
- Damaged installer packages, help files and programs no longer end or hold up the scan of the file.

## 2027-01-01.146

- Honest names are no longer taken for imitations of Windows programs: Ssms.exe, Service1.exe, iExplorer.exe, WinUnit.exe; nor for disguised documents:
  PortableGit-64-bit.7z.exe, Company.Product.Json.exe, Concert.MKV.iso.
- The name of a program in an archive gives its points once, not a second time through the program itself.
- Found as well: names with signs that are not seen or letters of other alphabets in front of the ending, dots at the end, a second download
  (invoice.pdf (1).exe), names that only look the same (Isass.exe with a capital i), and more endings.

## 2027-01-01.145

- The commands in the project files nx.json, workspace.json and Jenkinsfile are read, as those in 30 others are.

## 2027-01-01.144

- New `nearname.py`: names made to be taken for a program of Windows (svch0st.exe, scvhost.exe, explorer.exe with a letter of another alphabet).

## 2027-01-01.143

- More names with two endings count as a disguise: further kinds of pictures, films, sound and documents (photo.heic.exe), and further kinds of
  programs, also disc images (invoice.pdf.iso, scan.jpg.jar).

## 2027-01-01.142

- A 7Z or CAB archive that is shorter than it says itself broke off while it was downloaded: 5 points instead of 20, as nothing can open it.
- A program that ends in the middle of its signature is said to be cut off (no points), not to hide data in the signature.
- A half app package is not said to lack a signature, which stands at its end.

## 2027-01-01.141

- An archive whose download broke off is no longer said to hide files from its own list: that list stands at the end and is missing for that
  reason. What is there is checked as before; a complete archive without a list still counts.

## 2027-01-01.140

- A help file whose pages could not all be read is said to be unchecked, without points for that alone.
- The command that a self-extracting archive made with 7-Zip or WinRAR starts after unpacking is rated.

## 2027-01-01.139

- Packages for Debian and Ubuntu (.deb) are opened: the scripts of the installation and the files in them are checked.

## 2027-01-01.138

- New `netfiles.py`: the scripts and programs that a .NET program carries inside itself are checked, and the script of a program made from a PowerShell script
  (PS2EXE). Only what is High by itself counts.

## 2027-01-01.137

- The command that a setup made with Windows' IExpress starts is rated, and so is the script in a program made with AutoHotkey.

## 2027-01-01.136

- New `chmfile.py`: the packed pages in compiled help files (.chm) are read. A page that runs a harmful command gets up to 60 points, one that starts a shell 33;
  scripts and programs in it are rated. Before, only the packed bytes were searched. 17 real help files with 7,659 pages: no command found.

## 2027-01-01.135

- `oddfiles.py`: 45 points for web queries of Excel, Java and ClickOnce launchers from a bare address, and for themes that load from a computer on the internet;
  50 for setup files (.inf) that have Windows fetch a script; commands that Gradle files run are rated.

## 2027-01-01.134

- New `addins.py`: an add-in for Excel or Word that is a program (.xll, .wll) gets 15 points, and the .NET libraries packed in one made with Excel-DNA are
  unpacked and checked. The start file of Discord gets 45 points when it does more than load files.

## 2027-01-01.133

- New `jspack.py`: the JavaScript in programs that bring their own engine for it (Bun, Node.js "single executable", pkg, nexe) is found and rated like the code of
  an Electron app, and the programs packed with it are checked. Before, such a program was only looked at from the outside.

## 2027-01-01.132

- New `msitable.py`: the tables of an installer package (.msi) are read, so that the commands and scripts it runs while it installs and its entries for the
  registry are rated like those of an installer script. Before, only the files inside it were looked at. 480 real packages with 23,601 commands: no reason given.

## 2027-01-01.131

- An entry "/" in a zip file is the folder itself and not a way out of it. An app package without a signature and without a program in it (the web apps of Office)
  gets 10 points, whatever its publisher's name says.

## 2027-01-01.130

- Fewer false alarms, found with one file of every type on a real PC: fonts and programs of 16-bit Windows are not "damaged", files with search rules for YARA are
  not rated by the words they look for, and an app package without a signature gets 10 points instead of 20, as Windows does not install one (20 with the mark in
  its publisher's name that allows it).

## 2027-01-01.129

- New `oddfiles.py`: libraries and search connectors count by the place they lead to (share on the internet 45, web address 30). Before, the name of the file
  format at the top was taken for such a place, so that Windows' own libraries got 30 points. New: app installers (30) and Office add-ins (45) from a bare address,
  contacts that start a program (45), tasks that start a program out of an open folder by themselves (30).

## 2027-01-01.128

- New `pycode.py`: compiled Python, from packed programs and now from `.pyc` files too, is read module by module. What one module brings together counts:
  sign-ins of browsers that are sent away (60), keys or pictures sent to a chat (45), a swapped wallet address (50), machine code put into memory (50), a dangerous
  command, and in one function a remote shell (50) or code from a bare or abused address (50/45).

## 2027-01-01.127

- New `javacode.py`: Java programs and game mods are read class by class. What one class brings together counts: a command that is serious by itself, a remote
  shell (60), sign-ins of other programs and an address (50), code from a bare address (50), from an often abused site or a hidden address (45), a file put into
  the start-up folder (30).

## 2027-01-01.126

- `unixcode.py`: three more things in scripts for macOS and Linux: the mark of a download taken off a file that is started at once (50), a program that starts by
  itself out of a hiding place (45), code from the internet run with the list of commands switched off (45).

## 2027-01-01.125

- `wrapping.py`: what a zip file is told by how it is put together now counts for TAR, 7z, RAR and CAB archives too: a lone script with the name of a document (25), a
  shortcut next to hidden programs (45), archives in archives in archives (25), notes that tell you to turn the protection off (20).

## 2027-01-01.124

- `pagethief.py`: browser extensions that send the list of visited pages (45), the forms or sign-in headers of every page (50), a picture of the page again
  and again (45) or one cookie that keeps somebody signed in (55) to an address on the internet, or switch off other extensions that protect the browser (45).

## 2027-01-01.123

- New `detour.py`: shortcuts that reach their goal by a detour. A program of Windows, a browser or an interpreter is told to open something that lies on a
  computer on the internet or in a folder that any program can write to (45), or the shortcut takes its picture from such a computer (25).

## 2027-01-01.122

- New `macrocode.py`: Office macros that fetch a template, start code in memory through odd calls of Windows, copy themselves into every new document or
  mail themselves (45 each), run a command kept in a cell or a form (20), or open a download (25). Macros saved as text (`.bas`, `.cls`, `.frm`) are rated too.
- Fewer false alarms: a macro that starts by itself and only makes lists, letters or database connections no longer gets the 30 points for "can launch programs".

## 2027-01-01.121

- New `mailtext.py`: the text of saved mails (`.eml`, `.msg`) is rated, before only their attachments were. Links that show the address of a well known
  brand and open another website (45), senders that say they are such a brand (45 or 25), and a failed check of the sender (25). A mail with a form, a
  script or orders to paste something in it is also rated like a web page. A mail that brings a login page gets 30.

## 2027-01-01.120

- New `webdoor.py`: back doors for web servers in PHP, ASP, ASP.NET, JSP, Perl, Ruby and Python. What a visitor sends is followed through variables and
  through function names that are put together. A command counts only when it begins with what was sent, because honest pages with a hole in them put a
  visitor's words behind a program of their own. Also pictures with such a page inside, and server settings that run pictures as code.

## 2027-01-01.119

- New `setupscript.py`: the scripts that installers are built from (Inno Setup, NSIS, WiX) are rated by what the finished installer would start, fetch and
  write into the registry. Only what no ordinary installer does counts.

## 2027-01-01.118

- New `regfile.py`: registry files (`.reg`) are read entry by entry, also values that stand there as numbers or are cut into lines, and each entry is rated with the
  rules for the command that does the same. Before, only a few words were looked for. Entries that only start an ordinary program with Windows or
  register a part of one now count 5 instead of 30.
- New rules for commands, scripts and registry files: the password kept in memory (45), ordinary files opened by a program in an open folder, macros without
  asking, a hidden user, the protection of a browser off (25 each), and more places to start with Windows.
- Only for registry files: a library added to the sign-in (35), a list on the internet that leads the traffic, a root certificate (25 each).

## 2027-01-01.117

- New `wrapping.py`, for how a zip file is put together: nothing but a script with the name of a document (25), a shortcut next to hidden programs (45),
  four or more archives in one another around a single program (25), a note that says to turn off the protection (20), a locked archive with a program next to its password (20 more).
- Archives that put a file into the startup folder count 45 more. A program named like a website (`www.….com`) counts 25.
- Letters that look like a dot are read as one in file names.

## 2027-01-01.116

- New `assistant.py`: files that an AI assistant takes its orders from (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, skills and others) count 45 to 50 when they order it to
  fetch and run code and keep that from the user, to send files with keys away, or hold text in characters nobody can see.
- Build recipes of GitHub that hand all secret keys at once to a program that sends or disguises them count 45.
- New `gamecode.py`: FiveM and Garry's Mod scripts that fetch code and run it count 45, Roblox scripts 25.
- Userscripts that send the cookies of a page away count 50, as do scripts that send what keeps you signed in to a chat. The swap of a wallet address is
  also seen when it is done inside the copied text.
- The 20 for a hidden window (.114) are given in all build files, not only in project files.

## 2026-12-31.115

- New `loginpage.py`: a web page on this PC that asks for a password and sends it to a website gets 25 more when it already has the address of the
  person in it, carries the name of a well-known company but sends elsewhere, or hides its form in encoded text. Sending from a script counts 20, as a
  form does. A page that sends to the site it was saved from gets none of this.
- Pictures (`.svg`) that ask for a password count 45, and ones that open a website by themselves get 25 more.
- Pages that open a website whose address they hide, or with your address in the link, count 25.

## 2026-12-31.114

- `desktop.ini` that takes the picture of a folder from a computer on the internet counts 25, as `.scf` and `.url` files do. A server in the own network does not.
- Calendar entries (`.ics`) that open a file on a computer on the internet count 25.
- Windows Sandbox files (`.wsb`): the command is read, and a whole drive or user folder that it may change counts 25.
- A command in a project file (`.csproj` and others) that fetches code and hides its window gets 20 more, which makes it High.

## 2026-12-31.113

- New `stash.py`: a script that runs code out of a picture, a font or a sound, out of the registry, or out of characters that cannot be seen counts 45
  (Python, Node.js, PowerShell, VBScript, Lua, PHP). Before 0 to 15. The command that removes a program, which stands in the registry, does not count.

## 2026-12-31.112

- Cookies read through the debugging port of your own browser profile count 45 in PowerShell and Node.js as well, not only in Python.
- A browser started with an extension out of a folder that any program can write to counts 25, and so does a `chisel` tunnel into the PC.
- Python: code written into Discord counts 25; a window that asks for a password and sends it to a chat, or calls itself Windows, counts 45.

## 2026-12-31.111

- Ordinary programs for remote support that a script sets up without asking (AnyDesk and RustDesk with a password of its own, ScreenConnect, Atera, MeshCentral,
  TeamViewer, VNC that calls out) count 25. Companies do this too, so it stays Medium; 25 more when the number to connect to is sent away.
- NetSupport started out of a folder that any program can write to counts 45. Installing these programs yourself, or starting them, gives nothing.

## 2026-12-31.110

- A line in the `hosts` file that sends a payment or sign-in site to an address on the internet counts 45.
- A script that adds a root certificate and also changes the proxy or the DNS server counts 25: together they let somebody read encrypted connections. Each alone
  stays without points, as many people and companies do that. A proxy on the own PC does not count.

## 2026-12-31.109

- New `winmem.py`: AutoHotkey, AutoIt, Node.js, Lua and Python scripts that call Windows' functions to put machine code into memory and start it, or to copy
  the memory of the program that holds the passwords of Windows (45 each). Before, only PowerShell, C# and the plain form in Python were known.
- The password store of Windows copied with `winreg` from Python counts like `reg save` (45).

## 2026-12-31.108

- Rarer ways to start with Windows: the sign-in program and the debugger of a program are found when VBScript, JScript or .NET code writes them,
  the old `Load` and `Run` entries of Windows NT in every script language (25), and start-ups in WMI from VBScript and Python (45).

## 2026-12-31.107

- `settle.py` reads PowerShell, batch, VBScript, JScript, AutoHotkey and AutoIt as well: a script that copies itself, starts the copy with Windows
  (25) and hides it (20 more, High). Before, hiding the copy made no difference.

## 2026-12-31.106

- The rules for remote control over a network (`orders.py`) read the code inside Electron programs as well.

## 2026-12-31.105

- Python that takes a library inline (`__import__('requests').get(...)`, `importlib.import_module`) and runs what it fetched counts like the usual form
  (50, `fetchrun.py`), also in a `.pth` file, which Python runs at every start.
- `node -e "..."` and `python -c "..."` in the commands that a package or a project starts unasked are read as programs (50, `openers.py`).

## 2026-12-31.104

- JScript for the script host, the scripts inside HTA, WSF and SCT files, and macros of Office and LibreOffice documents get the rules that VBScript
  has: files of a browser or a wallet that are sent away, and commands taken from an address (50, `shellthief.py`).

## 2026-12-31.103

- AutoHotkey and AutoIt scripts that note the keys typed in any program and send them away (50), and scripts, PowerShell included, that send the
  clipboard to a chat or a bare address (40). Text expanders, hotkeys and a clipboard sent to a named service get nothing (`shellthief.py`).

## 2026-12-31.102

- `shellthief.py` follows files of a browser, a wallet or a game account, and keys, to more ways out: mail with an attachment, FTP and functions of the
  script in PowerShell, and requests in VBScript, AutoHotkey and AutoIt (50). Orders that come over DNS or a WebSocket and go to a shell count in
  PowerShell and batch files (45).

## 2026-12-31.101

- New `settle.py`: a program in Python, Node.js, Go, Rust or C# that copies itself to another folder and lets Windows start the copy (25, Medium: a
  setup for one user does that too), and one that hides the copy as well (20 more, High).
- `reg add` for the Run key no longer gives the reason "weakens Windows security settings": starting with Windows has its own reason.
- False alarm: a folder whose variable has a one-letter name (`os.path.join(d, ...)`) was taken for a drive, and a program that copies itself there for
  one that spreads over USB sticks (45). Now only when the program says something about drives.

## 2026-12-31.100

- New `orders.py`: programs that hand what comes in over a network to a shell (45): over WebSocket, Socket.IO, MQTT, mail or DNS in Python, over a
  connection or MQTT in Node.js, remote shells in Go, Rust, C#, Java and Kotlin, and pages of Flask, FastAPI or Express that run what a visitor sends.
  Only when what came in is itself the command; a word of it in a command that is written out does not count, nor does a connection to this PC.

## 2026-12-31.99

- New `sentaway.py`: files of a browser, a wallet or a game account, and keys, are followed to every usual way out (libraries for chats and webhooks,
  mail, FTP, SFTP, sockets, cloud storage, sessions), also when they are copied, packed, renamed or handed to a function first (50). Before, only one
  form of a web request close by was known, and the rest stayed Medium.
- Key loggers in Node.js that send by mail or through a library for chats count too (50). A plain socket does not: stream overlays use one.

## 2026-12-31.98

- Rscript and Julia are known as programs that run scripts, like Python or Node.js: the script they are given is looked at, and code after `-e` is rated.
- Code given to Ruby, Perl and PHP on a command line is read as Ruby, Perl and PHP. It was read as Lua before, which found next to nothing.

## 2026-12-31.97

- `srcfetch.py` also reads R, Julia, Ruby, Perl, PHP, Groovy and Gradle, Dart, Nim, Scala, MATLAB and Visual Basic: a program that is fetched, saved and
  started (50 to 55; ordinary address 20), fetched code or commands that are run (50 to 60; in R from an ordinary address 10), and `.Rprofile` or `.onLoad`
  in R that do so by themselves (50 to 60).
- New: PHP pages that run what a visitor sends (60).

## 2026-12-31.96

- `listeners.py`: Python and Node.js programs that read the clipboard and put a wallet address of their own into it (50), and those that send
  pictures of the screen, or what was copied, to a chat or to a bare or hidden address (40). An ordinary address does not count.

## 2026-12-31.95

- `fetchrun.py`: code from an address that cannot be told no longer counts (10) in files of 300,000 characters and more. JupyterLab's own library
  came to Medium with it.

## 2026-12-31.94

- "Strings chopped into pieces" needs its 60 joins within 60,000 characters: large libraries have as many here and there.

## 2026-12-31.93

- "PowerShell backtick tricks" no longer counts ordinary line breaks (`` `r`n ``) and names of .NET types (`` Nullable`1 ``): five of Microsoft's own
  PowerShell files got 12 points for them.

## 2026-12-31.92

- The rules of `listeners.py` also for the scripts of Electron programs and for code on a command line (45 and more).

## 2026-12-31.91

- Python and Node.js programs (`listeners.py`) that hand the text of a chat message (Discord, Telegram, Slack) to a shell: 45, or 30 when they check
  who writes. A bot that only starts a fixed program gets nothing. Node.js programs that note the keys typed anywhere and send them away: 50.

## 2026-12-31.90

- `shellthief.py`: a word that is only spelled like the folder a key was copied to is no longer taken for that file (a false alarm).

## 2026-12-31.89

- The rules of `shellthief.py` also for what running programs, services and start-up entries hand to PowerShell or cmd (45 and more).

## 2026-12-31.88

- PowerShell, batch, VBScript, AutoHotkey and AutoIt scripts (`shellthief.py`), and PowerShell on the command line: keys of a programmer, files of a
  browser, a wallet, Discord, Telegram or Steam, or files with telling names that are sent to an address in the script (50), all settings (45).
  What was taken is followed through variables and files to the line that sends it. A copied wallet address that is swapped: 50. A VBScript
  that runs what an address answers: 50. An AutoHotkey or AutoIt script that fetches a file and starts it: 50 from a bare address, else 30.

## 2026-12-31.87

- The scripts of an Electron program (`app.asar`, `resources\app`) are read with the rules of `fetchrun.py` too, for at most 4 seconds, its own
  ones first; only what has 45 or more counts.
- Commands that start by themselves (settings of editors and AI assistants): also when a file is fetched and then started in the same command (50).
- User scripts (Tampermonkey and the like) by the rules for browser extensions and fetched code.
- A page that asks for a password and holds the key of a chat bot or a webhook: 45.

## 2026-12-31.86

- Program text in Go, Rust, C#, Java, Kotlin and Lua (`srcfetch.py`) that fetches a program and starts it: 50 when it does so in Go's `init()`
  or in `build.rs`, which run by themselves (60 with a hidden or bare address); elsewhere 55 hidden, 50 bare, 20 for an ordinary address, as
  updaters do the same. Code that is fetched and run inside the program (C#, Java, Lua): 50 to 60.

## 2026-12-31.85

- JavaScript for Node.js and Python (`fetchrun.py`), 50 points each: programs that take commands from an address in them and hand them to a shell;
  that send files of a browser, a wallet, Discord, Telegram or Steam away with which others can sign in; that search the user's folders for names
  such as wallet, seed and password and send what they find. A Node.js program that swaps a copied wallet address: 50.

## 2026-12-31.84

- Browser extensions and scripts of pages (`pagethief.py`) that send all cookies (55), the keys typed on a page (50), the passwords of all pages
  (50) or every form (45) to an address in the script, or put another wallet address in the place of a copied one (50). What was taken is followed
  by its name to the call that sends it. All pages led through a bare address: 35, as companies may do that. Code from the internet that an
  extension puts into pages: 50.

## 2026-12-31.83

- The rules of .78 for fetched code that is run also look at code on the command line of a running program (`node -e`, `python -c`) and at code
  that was hidden in a script. Only what has 45 points or more there counts.

## 2026-12-31.82

- Programs that fetch code and run it (.78) are also found when the code is handed to a function of the program itself, comes in an answer that
  is an error, over a plain connection (Python), or when the names are changed (`import requests as r`, `axios["get"]`).

## 2026-12-31.81

- The rules of .76, .77 and .80 also see these files in a tar archive (`.tar.gz` and the like). Only those in a zip were.

## 2026-12-31.80

- Instructions for AI assistants (`SKILL.md`, `AGENTS.md`, `.cursorrules` and the like) that tell them to run a harmful command for Linux or
  macOS are rated, as those with a command for Windows were. So are such commands written in base64, there and in build files.

## 2026-12-31.79

- JavaScript and Python that save what they fetched and start it: the file is followed by its name from the call that saves it to the one that
  starts it. 55 points for a hidden address, 50 for a bare one. From another address it stays Medium (at most 40), as installers do the same.

## 2026-12-31.78

- Programs that fetch code from the internet and run it in their own language, without a shell or a file (`fetchrun.py`; JavaScript and
  TypeScript for Node.js, Python, notebooks, PHP, Ruby, Perl): what was fetched is followed by its names to the call that runs it. 60 points for a
  hidden or a bare address, 50 for another open one, 10 when the address cannot be told, none for well-known places of code and for this PC.
- Programs that send keys of a programmer (npm, SSH, AWS, GitHub, Docker, Kubernetes) or all their environment settings to an address: 50 and 45.

## 2026-12-31.77

- Settings of more tools for programmers are read for the commands in them: run configurations and other project files of JetBrains editors,
  `launchSettings.json` and `.vcxproj.user` of Visual Studio, Nx, nodemon, Turborepo, dev containers, terminal profiles of VS Code,
  `binding.gyp`, `.plist`, AppleScript and `go:generate`. A harmful command there was Low (18) or not seen at all.

## 2026-12-31.76

- Commands for Linux and macOS in build files and program code (`Dockerfile`, YAML, `Makefile`, `build.rs`, Python and others) are rated when
  they are serious by themselves: code fetched from a bare address, without encryption or from an often abused site and run at once, or a
  shell tied to a network connection. Before, only commands for Windows were read there.
- `setup.cfg`, `tox.ini`, `Pipfile`, `Procfile`, `.tf`, `.service` and `.desktop` are read like other build files.

## 2026-12-31.75

- Project folders that start commands by themselves (`openers.py`): tasks of VS Code and Cursor that run when the folder is opened, hooks and
  tool servers of AI assistants, settings and hooks of Git, `.envrc`, and what runs when a package is installed. A command in them that would
  be suspicious anyway gets 20 points more. Fetching code and running it at once gets 50 there (30 at an install), whatever the site.
  Commands for Linux and macOS in these files are read, too. An ordinary task or hook gets nothing.
- Running a picture or a font as a program in such a file: 50.
- Quick and Full scans look into these files. Before, they went by names of programs and scripts and passed them over.

## 2026-12-31.74

- Shell scripts in a tar archive (`.tar.gz` and the like) and in a disk image are rated, too. Only those in a zip were.

## 2026-12-31.73

- A command hidden with a key that changes from letter to letter is read whatever the rule is (`keyrule.py`): the arithmetic of the loop is
  read from the script and worked out by a small calculator that knows only whole numbers. Before, one kind of rule was known.

## 2026-12-31.72

- Shell scripts for Linux, macOS and Git Bash (`.sh`, `.bash`, `.zsh`, `.ksh`, `.command`, or a first line that names a shell) are rated by
  what they would do (`unixcode.py`). The script is walked through as text: variables, pipes, decoding and files it writes are followed,
  nothing is run or fetched. New reasons: code from a bare address, an abused site or a hiding place that is run at once, a remote shell,
  something that fetches code again and again, keys or passwords sent away, a password asked in a window of its own, deleting everything or
  overwriting a disk, a library loaded into every program, mining. Installers fetched from an ordinary https site stay without a warning.

## 2026-12-30.71

- Scripts that carry a command or a program encrypted, with the key in the same script, are read (`locked.py`): AES in its usual ways, 3DES
  (on Windows), RC4, Fernet, CryptoJS and OpenSSL, and PowerShell's SecureString, also when the key is made from a word. The key is only
  looked for among the strings and numbers of the script, and what comes out has to be a text or a file. Nothing of the script is run. What
  comes out is rated with the same rules as before; encrypting alone is no sign of anything.

## 2026-12-30.70

- Scripts that move the letters of a command to other places and put them back when they run are read (`shuffled.py`): in columns, in blocks,
  from both ends, in steps, turned round, spread over several texts, with other letters in between, or by a list of places in the script. The
  same with a key on top and for shuffled base64. Nothing of the script is run. What comes out is rated with the same rules as before.

## 2026-12-29.69

- Scripts that put a hidden command right in a loop of their own are read whatever the loop looks like: a key in a variable, a key that grows or
  changes with the place, a list of keys, two steps, multiplied numbers, an alphabet in another order (`ownloop.py`). The key is worked out
  from the distances between the letters. Nothing of the script is run. What comes out is rated with the same rules as before.
- The same for a program that a script carries: a key that grows, bytes changed by the ones before them, and numbers that were added.

## 2026-12-29.68

- Of each kind of file in an archive up to 40 MB (or 20,000 files) go through all rules instead of 8 MB (or 4,000), as long as more than half
  of the time for the scan is left. What is still left out is said, as before.

## 2026-12-29.67

- Of a program over 256 MB in an archive the first 256 MB are read (before: 64 MB), so commands further in are found.

## 2026-12-29.66

- In an archive, a disk image or an Electron app each kind of script has a limit of its own. Before, some thousand harmless `.js` files in
  front of one harmful `.ps1` in a `.tar.gz` used up the limit for all, and the `.ps1` was not rated.
- Beyond that limit only scripts with certain words were rated (names of ways to start something). 45% of the harmful samples of the
  tests have none. PowerShell, batch files, VBScript, AutoIt and AutoHotkey are now rated without that question.

## 2026-12-29.65

- A file that a web page carries and has the browser save is taken out and rated at any size up to 64 MB of page. It was 1.5 MB, and
  disk images hidden this way often have 5 to 10 MB; the page was High for what it does, but what it carries was not looked at.
- Notebooks (`.ipynb`) are read up to 128 MB instead of 32 MB. A larger one was called fully checked.

## 2026-12-29.64

- In an archive or disk image the small files of each kind are opened first. Before, some hundred megabytes of harmless scripts in front of
  a harmful one could use up the 90 seconds a file gets. 1,055 real archives: the same ratings, a tenth less time.

## 2026-12-29.63

- A program of up to 256 MB inside an archive is read whole. Only its first 64 MB were, so its signature, what a setup carries and the
  learned check were left out. Of 17 real archives with such a program none was fully checked, now 10 are, and a signed tool that was
  Medium there (28) is Low (5). Past 256 MB, or when much of the archive's time is used up, it is the first 64 MB as before.

## 2026-12-29.62

- Old Office documents, RTF documents, Outlook mails (`.msg`) and calendar files (`.ics`) are read up to 128 MB instead of 32 MB,
  OneNote files up to 128 MB instead of 64. In a calendar file an attachment behind 40 MB of description was not found, and the file was
  called fully checked.

## 2026-12-29.61

- `.tar.gz`, `.tgz`, `.tar.xz` and `.tar.bz2` files are read to the end (up to 4 GB unpacked). Before, only the first 64 MB were
  unpacked: behind one large harmless file a harmful one was not seen, and the archive was "not fully checked".
- An archive inside an archive is read up to 256 MB instead of 64 MB.

## 2026-12-29.60

- A script or web page inside an archive or disk image is read up to 256 MB instead of 64 MB: one that is mostly filler packs to a
  few kilobytes. An e-mail is read up to 64 MB instead of 32 MB, which is more than mail servers pass on.

## 2026-12-29.59

- PDFs over 16 MB are read to the end. Before, only the first 16 MB were, so what starts a script or a program could stand behind a
  large picture, and every scanned book was "not fully checked" (8 points). The contents of pictures, pages and fonts are left
  out, unless they turn out to be an attached file or have another object inside. That goes for small PDFs too: in the packed bytes
  of a picture the three characters that announce a script turn up by chance (a real 13 MB PDF "contained JavaScript" for that).

## 2026-12-29.58

- A harmful script behind 40 MB of remarks was Low: only the first 32 MB of a script and 16 MB of a web page were read. What lies
  behind that is searched now, and the places that name a shell or start something are rated with all the rules, and the end of
  the file. A very large text of which all was looked at adds 4 points for its size instead of 8, like a very large program, and so
  does the code of a large Electron app inside a setup.

## 2026-12-29.57

- `.7z`, `.rar`, `.cab` and setups that carry one: what Ellis only passes over (all but the first 64 MB of a file) no longer uses up
  the 1 GB it reads in one scan. In setups of Electron apps the program itself lies at the end and was not reached, and an unsigned
  one from the internet was Medium for that.

## 2026-12-29.56

- The same for Electron archives (`.asar`, 200 files before), `.7z`, `.rar`, `.cab` and the other archives that Windows' `tar.exe` unpacks: `package.json` behind 900 harmless
  files, or a script behind 900 others, was not read. Hundreds of small harmless files no longer make such an archive "not fully
  checked".

## 2026-12-29.55

- The same limit by amount for disk images (`.iso`, `.vhd`, `.vhdx`): only 100 files were opened, so a harmful script behind 100
  others was not read.
- When the time ran out while the files of a disk image were looked at, the image counted as fully checked. It is "not fully
  checked" now.

## 2026-12-29.54

- An archive with more than 400 scripts: a harmful one behind them was not read (5 points instead of 100). The limit goes by amount
  now: 400 programs, scripts and documents, and more as long as they are not over 8 MB together. A script beyond that is read at
  least, and one that starts something goes through all the rules. In a `.zip`, PowerShell and batch files come before the
  JavaScript, Python and Lua files, which harmless packages have hundreds of.

## 2026-12-29.53

- In `.tar.gz`, `.tgz`, `.7z`, `.rar`, `.cab`, `.iso`, `.vhd` and others only files with a known ending were opened, so build files,
  `package.json`, C# source and instructions for AI assistants in them were not read (in a `.zip` they were). Small files of every
  name get a quick look now: what is something else than its name says, names a shell or tool of Windows, or can hide code (PHP,
  TypeScript, notebooks, templates) goes through all the rules.
- In these archives 400 programs, scripts and documents are opened (200 before), as in a `.zip`.

## 2026-12-29.52

- `package.json`, `tasks.json`, `launch.json`, `composer.json` and other lists of commands with a fixed name are read in a folder of an
  archive too. Only those at the very top of an archive were read, but every project from GitHub comes with a folder around it.

## 2026-12-29.51

- In an archive with more than 2,000 files that are small and have a harmless name, the rest of these are looked at quickly: what is
  something else than its name says, or names a shell or tool of Windows, goes through all the rules. Before, they were left out and
  the archive was "not fully checked" (large game mods). At most 400 programs, scripts and large files are opened, as before.

## 2026-12-29.50

**More kinds of files that make Windows or Excel fetch or run something:**

- Playlists (`.m3u`, `.asx`, `.wpl`, `.pls`, `.xspf` and others) that load a file from a share of another computer on the internet: 20.
  A share in the own network does not count.
- Database queries for Excel (`.oqy`, `.dqy`, `.rqy`, `.odc`): running a command 30, fetching from another computer 12.
- Changes to an installer (`.mst`) are read like the installer itself; `.pssc` and `.psrc` of PowerShell like other lists of commands.

## 2026-12-29.49

**Code in AI models outside of saved Python objects** (`modelcode.py`; nothing is loaded or run):

- Keras models (`.keras`, `.h5`): a Lambda layer whose function starts programs or runs code is High. An ordinary one, which only
  calculates, is named in the details and does not count.
- Templates of language models (`.gguf`, `tokenizer_config.json`, `.jinja`): one that breaks out of Jinja to reach Python is High.
- Checked with 734 real model descriptions, templates and models: none flagged.
- Recording keystrokes counts a third instead of half in libraries for windows (SDL2 from an older game was Suspicious with 20).

## 2026-12-29.48

False alarms from a check of a whole PC:

- Hugging Face's own command (`hf`) shows how it is installed, with options for the installer. This form of a maker's own install
  command is recognised in Python and JavaScript too, only with an address that belongs to the maker.
- NVIDIA's tools that make programs for graphics cards (`ptxas.exe` and others), unsigned in AI packages: known by what they contain and import.
- Google's Firebase libraries for .NET in Unity games, which Google gives out unsigned.
- `System.Security.dll` of Mono: the function to open what Windows has encrypted is what this library is for. It counts less if it is all the file can do.

## 2026-12-29.47

**Commands in more kinds of files** are read and rated like those in build files, only where the file hands them to a shell of Windows:

- Instructions for AI assistants: `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules` and the like. An assistant may run what stands there
  without asking. Blocks of code and lines that begin with a shell are read, not what the text talks about.
- Scripts of Godot, Adobe programs, 3ds Max, Maya and AutoCAD; C# and Visual Basic source; `.mof`, `.rdp`, NSIS and Inno Setup scripts.
- `.yml`, `.yaml`, `.toml`, Dockerfiles and `.npmrc`. Sigma rules, which only describe attacks, are left out.
- Checked with 33,498 different real files of these kinds. One was flagged: a skill that tells the assistant to fetch a script and run it.

## 2026-12-29.46

**Files that run something when a program loads them.** Until now Ellis said nothing about these:

- **Saved Python objects, and with them most AI models** (`.pkl`, `.joblib`, `.pt`, `.ckpt`, arrays of objects in `.npy`, also inside
  archives and under any other name). Such a file is a list of steps that Python carries out when it is loaded, and a step can start any
  command. Ellis follows the steps without carrying out one (`pickled.py`). A step that starts a program or runs code is High, one that reaches
  the internet or opens files is Medium. The command or code is rated like a script as well. A file that is broken behind such a step counts too,
  because Python gets as far as that.
- **Blender scenes** (`.blend`, also packed). The scripts in a scene are read and rated like other Python files (`blendfile.py`). A scene with an ordinary
  script, such as the controls of a character, gets no points. A formula that brings in a module for commands is High.
- Checked with 131 real models, arrays and scenes: none was flagged.
- Some files packed with zstd, which Windows' own unpacker gave up on, are now unpacked completely in a second way.

## 2026-12-29.45

- **NVIDIA's CUDA libraries with functions in a C++ namespace** (`cublasLt64_12.dll`, 660 MB, part of PyTorch) are known as such. It
  was Suspicious (38), because it says "NVIDIA" and NVIDIA does not sign it. As before, the library must not reach the internet itself.
- **A certificate that Windows does not trust** counts 8 instead of 15 points when the file does not come from the internet and Aegis finds it
  less than 1% similar to malware. A game's `UnityPlayer.dll`, signed by the maker of the game itself, was Suspicious (25).

## 2026-12-29.44

- **Archives in archives are opened seven levels deep** (four until now), and only what goes deeper is called a "ZIP BOMB". A setup that
  brings another setup needs five: a repair program signed by TikTok was Critical (80), because Microsoft's own `vc_redist` in it
  has archives of three more levels. A script or program hidden five to seven levels deep is now found instead of only counted.
- **A zip in an archive of which only the first 64 MB were read** is no longer said to hide files from its own list: the list stands at
  the end. The files in the part that was read are checked as before, and Ellis says that it did not see everything.

## 2026-12-29.43

- **Programs made with Electron:** what the browser engine in them can do (write into its own helper processes, follow keys, copy
  the screen, change its own privileges, start with Windows) counts a fifth. It is the same in every such program. NZXT CAM,
  SteelSeries GG, Medal and CrosshairX, all signed, were Suspicious, and any unsigned Electron app was High with 58 points and nothing
  else against it. The app's own code is still read and counts in full. For programs that are only known as "Chromium" by two
  names and their size, nothing changes.
- Small scripts beside the sealed code of an Electron app leave its seal as it is when they contain none of the telling words and
  lie where only the sealed code can load them.
- The text of very large programs is searched up to 256 MB (was 160 MB).

## 2026-12-28.42

**Access databases (`.mdb`, `.accdb`, `.mde`, `.accde`, `.mda`, `.accda`, `.accdr`, `.adp`, `.ade`) are read** (`jetfile.py`). Until now Ellis said nothing about them. Neither Access nor Windows' database engine is used, only the bytes of the file.

- Macros (VBA) are rated by the same rules as those of other Office files. That a program written in Access starts by itself is ordinary and adds nothing.
- Commands for Windows' own tools in Access' other macros and in text fields are rated like any command line, but only where a text, a line or a quoted part begins with one.
- Documents inside a database are looked at as documents, the first 20 of them.
- The simple encoding of older databases is undone, because its key stands in the file. A database that is locked with a password, or that holds its macros only in compiled form (`.accde`, `.mde`), is reported as not fully checked.

The reader was compared with databases that Windows' own engine wrote (Access 97 and Access 2000 form, plain, encoded and with a password): every long value of more than 64 bytes came out the same. No database written by Access itself, with real macros in it, was available, so that part is tested only with files made for the tests.

## 2026-12-28.41

**Windows images packed with LZMS (`.esd`, `.wim`) are opened,** also those in which all files are packed together as one, which is how Microsoft sends out Windows itself. Windows' own unpacker does the work (`cabinet.dll`), so nothing changes on Linux and macOS: there Ellis says that such an image was not checked. Checked with images that Windows made of 148 MB of system files (also in its LZX and XPRESS forms), and with 64,820 damaged pieces. `.esd` and `.swm` files are now looked at in the scan of a folder.

## 2026-12-28.40

**Cabinets (`.cab`, also inside installers) that Windows opens and `tar.exe` calls damaged are read** (`cabgaps.py`). Windows does not mind gaps between the files, files inside one another, a packed part that claims more blocks than it has, or a wrong number of the cabinet. Ellis said that it could not open such a cabinet and gave it 20 points, whatever was inside. Now the files are cut out and checked like those of a zip.

Compared with Windows' own `expand.exe` on 2,000 damaged harmless cabinets: no file that Windows unpacks is left out without a word, and of the cabinets that Windows unpacks whole, none stays closed.

About 400 real cabinets and installers on the test computer: all rated Low, as before. Three that were read in part are now read further, one of them whole.

## 2026-12-28.39

**Program headers are read as Windows reads them.** Three ways to hide what a program can do from the rules:

- A section's place in the file that is up to 511 bytes too high. Windows rounds it down; Ellis took it at its word and then found almost none of the functions.
- More than 96 sections. Ellis stopped there; now it reads up to 2,048.
- Functions that are loaded only when they are first called stand in a list of their own, which was not read.

The start library of Chromium does the last of these too: its exception names the libraries that it loads late, and none of them reaches the internet.

Two faults of earlier changes of this day are repaired: a file written as text (`.uue`) with characters after the end of a line was not opened, and entries of an old Office file that share their sectors were copied up to four times the size of the file.

None of 9,653 real programs on the test computer is rated higher in a complete scan.

## 2026-12-28.38

**Internet shortcuts are read as Windows reads them.** Quotes or control characters round the address, and a path without `file:`, hid it from the rules.

- A shortcut (`.url` or `.lnk`) that starts a program on this PC in a folder on another computer outside the own network: 45 points. The program then takes files that it needs from there.

None of 405 real shortcuts on the test computer is rated differently.

## 2026-12-28.37

**Objects in documents that take over a program or come from the web.** New, for old Office files, RTF and objects inside newer Office files:

- An equation for the old Equation Editor whose font name is longer than Windows allows, or whose data is not where an equation has it: 60 points. An ordinary equation gets none.
- An object that is loaded from an address outside the own network: 30 points, as in newer Office files; 25 more when an RTF file has it loaded on opening, without a click.
- A template from such an address in an RTF file: 30 points. The address is also read when its letters are written as numbers.

None of 69 different real documents on the test computer (27 of them RTF) is rated differently.

## 2026-12-28.36

**Attachments of mails that are not written by the rules are found.** One wrong line in a mail (a header line without a colon, a blank line in front, a second boundary, a comment behind the encoding) was enough for Ellis to find no attachment, and it did not say so. Mail programs forgive all of that.

- Besides the usual reading, a mail (`.eml`) and a saved web page (`.mht`) are now read a second time with as few demands as possible. What only the second reading finds is rated like any other attachment.
- Files written into the text of a mail in the old way of Unix are rated, as mail programs show them as attachments. The reader for these, also used for `.uue`, no longer gives up at a wrong character.
- An attachment with two different names is judged by the more dangerous one.
- A part that says it is text, has no name and is a program, archive or document is rated.

Compared with the mail reader that is part of Windows on about 5,000 odd and damaged harmless mails: 7 differences left, none that matters.

## 2026-12-28.35

**Old Office files and `.msi` are read as Windows reads them.**

- Such a file keeps its parts in pieces of 64 or 512 bytes that can lie anywhere in it. The source of a macro was read only as far as it lay in one piece. Now it is put together first; 225 of 236 real files have scattered parts, and none of the 236 is rated differently.
- Macro source is also found by the project's own list of modules, so it no longer has to begin with the usual line.
- A header value that Windows ignores no longer hides all larger parts. A chain that ends too early, and a false size, are followed as Windows does.
- When parts are left unread because too many share the same place, Ellis says that the file was not checked completely.

Compared with Windows' own reader on damaged harmless files: before, 2,814 of 51,474 that Windows could open were read differently; now 27 of 67,338, besides those where Windows only repeats the same piece.

## 2026-12-28.34

**A shortcut's target is read in every place where it can stand.** There are three, and Windows believes the path with variables and the list of folders first, while Ellis read only the third:

- Code in the arguments (for Python, Node.js, `cmd` and others) was not rated when the third place was empty, as it is for a target such as `%windir%\...`, or when it named a harmless program.
- A shortcut whose places name different programs gets 25 points, and none of the exceptions for makers' shortcuts. Not one of 442 real shortcuts does that (`%comspec%` is `cmd.exe`).

Compared with what Windows itself reads from 13,000 harmless shortcuts with random damage.

## 2026-12-28.33

**The UDF list of files in a disc image (`.iso`) is read** (`udffile.py`). It is the one Windows shows, and every image made with Windows' own tools has it. Until now Ellis read only the two older lists, or none, and said "not checked": a harmful script in such an image was never rated.

UDF 1.02 to 2.50 are compared with images that Windows' own component writes: 2,601 files each, all the same byte for byte. 249,711 damaged images caused no error. Not read, and said so: discs written bit by bit (with a virtual partition).

## 2026-12-28.32

An entry of a tar archive whose type nobody knows is checked as a file. Windows' `tar.exe` unpacks it as one, and Ellis passed over it without a word. Of 39 tricks tried in tar, gz, bz2 and xz it was the only one that got through.

## 2026-12-28.31

**Files that a zip leaves out of its own list are found and checked.** A zip ends with a list of its files, and Ellis went by that list, as most programs do. The list can be made to say less than what is there, and programs disagree about what counts:

- A list with a length of zero: Windows' Explorer shows and unpacks the files all the same. Ellis said "0 entries" and Low.
- Two zips joined together, a file left out of the list, an empty end behind the real one, a zip without a list: some programs unpack what others do not show.

Ellis now finds files by their own headers wherever no listed file lies (`zipgaps.py`) and checks them like the rest. Leaving a program or script out of the list gives 25 points by itself. None of 908 different real archives (zip, jar, vsix, msix, nupkg and others) leaves out a file.

Found by damaging harmless archives of ten kinds at random (35,000 of them) and comparing Ellis with what real tools still unpack.

## 2026-12-28.30

Addresses that open a tool of Windows instead of a website:

- **Internet shortcuts (`.url`) with such an address** give 30 points, as a link in a web page already did. A search on your own PC gives none.
- **Such an address that names a file on another computer** (`search:`, `shell:`, `microsoft-edge:` and every `ms-…:`) is recognised in shortcuts (30 points) and web pages (20), since Windows then sends your sign-in there. A computer in your own network does not count.
- **A shortcut to a file on your own PC** is no longer called a network share. It gives 10 points when that file is a program or script, else none.

Known gaps: links that open Office documents straight from a website (`ms-word:` and its relatives) say nothing, because company websites use them every day. `rdp:`, `jnlp:` and `ldap:` say nothing either.

## 2026-12-28.29

Every kind of file that a Windows 11 opens on a double-click was compared with the kinds that Ellis knows. New in a folder scan and inside archives:

- **Extensions of Visual Studio (`.vsix`) and LibreOffice (`.oxt`), packs of desktop themes and `.xar` archives** (Explorer opens them) are opened like other archives. Real ones on a developer's PC stay Low.
- **The older LibreOffice documents** (`.sxw`, `.sxc` and their relatives, `.odm`, `.oth`), which can hold macros, and web pages named `.xht`.
- **`.udl`**: opens a sign-in window of Windows for a database. One on the internet gives 20 points, one in your own network none.
- **`.wcx`** (programs of another computer in the start menu), **`.osdx`** (a search in a website inside Explorer) and **`.xbap`** (a program from a website) say what they do, 10 to 15 points.

Left out on purpose: `.nupkg` (only tools for developers open it), extensions of browsers (they take them from their own store only), `.msu` (Windows checks the signature), and `.psc1`, `.pbk`, `.wsl`.

## 2026-12-28.28

- **Windows images packed with LZX** (`.wim`, the smallest form) are opened. Windows offers no function for it, so Ellis has its own small unpacker, `lzx.py`; the codes are checked against what Microsoft's `makecab` writes, and every file against the SHA-1 in the image. Only LZMS is left, for which Ellis still says that it was not checked.

## 2026-12-28.27

- **Provisioning packages (`.ppkg`)**: whoever opens one and agrees lets it set up Windows, and it can run a command with full rights. They are Windows images inside, so Ellis now opens them, rates the command and every program and script they bring, and names the command (15 points, no warning by itself). The 36 different packages that Windows itself brings stay at 0.
- The commands in the answers for Windows' own setup (`unattend.xml`) are rated like those of a scheduled task.

## 2026-12-28.26

- **A single file packed as `.zst`** (`run.ps1.zst`) is opened and what is in it is rated, also inside other archives, in several parts and when the file does not say how large its content is. New module `zstfile.py`; Windows' own `tar.exe` does the unpacking. Before, Ellis only said that it could not open it. Still not opened: files that need more than 128 MB of memory for it, or a dictionary.
- A `.zst` that begins with a part which unpackers leave out was not recognised at all. That was true for `.tar.zst` as well.

## 2026-12-28.25

The rest of the same search (125,000 files). Quiet now:

- **Chromium as a library** (CEF's `libcef.dll`, Qt's `Qt6WebEngineCore.dll`) in unsigned apps and games: what every browser can do counts a fifth there. The library is known by what it offers and its size, never by its name.
- **Mono**, the .NET runtime that every older Unity game brings along: writing into other programs counts half.
- **.NET programs that ask the processor for its clock or its kind** (hardware monitors) with a command of a few bytes were taken for loaders. The rule "puts machine code into memory and starts it" now wants a block of bytes that does not stand in the program as a few bytes, and no longer takes reading from memory for writing.
- **What Windows keeps of .NET programs** in its own folder, where only an administrator can write: texts of the program count a third in the translated copies, and a maker's name without a signature counts as under Program Files.
- Java's bridge to Windows (JNA), which is unpacked under a new name at every start, was not "renamed". Intel's Open Image Denoise, unsigned in Blender, does not count as passing itself off as Intel's.

## 2026-12-28.24

- **Files packed with Zstandard, XZ or PPMd in a zip are opened.** Windows 11 opens such a zip with a double click, Ellis only said that it could not. A program in one is now checked like in any other zip, also behind damaged files and in a zip within a zip. Windows' own `tar.exe` unpacks them; no unpacked file is written to the disk, and size and checksum have to match the zip's own list. Where it cannot (Windows 10), the result stays "could not fully scan".
- With that, an app package that uses this packing for all its 449 files is no longer Medium for "programs that could not be checked".

## 2026-12-28.23

79,000 libraries, Python files, pages and archives of an ordinary PC were rated; 34 gave a warning. Quiet now:

- **Libraries whose work is to start other programs**, known by what they offer and what they import: the one that runs Unix programs on Windows (Cygwin, and MSYS2 in Git for Windows), the start library of Chromium in unsigned apps and games (only when it imports nothing that reaches the internet), and Python's module for the functions of Windows. Writing into other programs counts half there.
- **NVIDIA's CUDA libraries**, which come unsigned with AI packages for Python, no longer count as passing themselves off as NVIDIA's, when nearly all they offer has the name of that library.
- **A .NET library with "Microsoft" as its maker** (Unity's `UnityEngine.UI.dll`, for one): Visual Studio fills in this word by itself. Microsoft's own files say "Microsoft Corporation", and claiming that without a signature counts as before.
- The named rule for double extensions took `r.doc.scrollTop`, which is in every program with a web editor, for a file name. The name must end there now.
- A script that has the word of a TAR archive by chance at the same place is no archive.
- A picture (SVG) whose script element is empty has no script.
- A library whose name differs from the one it was built with only in a digit was not renamed.
- The installation commands of well-known makers, word for word, also count for nothing in Python files that show them.

## 2026-12-28.22

- **The signature of a program in an archive or a setup is checked.** Until now a real company's signed program looked there like any unsigned one, so its abilities alone could make the archive Medium. Ellis works out the program's fingerprint itself, and Windows' own certificate functions check the signature, the time stamp and the certificates, all in memory and without asking the internet. It counts as it does on the disk.
- It is stricter than Windows in every doubt: fingerprints of the kinds SHA-1 and MD5, old time stamps, and anything behind the signature do not count as signed. Compared with Windows on real programs the answer "valid" was never given where Windows refuses, also for 11,750 damaged copies.
- A signature that is missing or broken gives no points there, as before.

## 2026-12-28.21

Every program, setup, script and shortcut of an ordinary PC was rated (9,554 files, 43 warnings). Quiet now:

- **Unsigned Electron installers.** Compressed data behind a setup is no sign once Ellis has opened and rated all of it, and a program that was only too large to be read to its end inside an archive (180 MB in every Electron app) counts 4 points as a gap, not 8. What cannot be opened at all still counts 8.
- **Unsigned games and editors from the internet:** following the keyboard and copying the screen count a third, not half, in a program that supports typing with an input method and draws its own window.
- **A build date in the future** is no sign when the linker itself marks the file as a reproducible build: the "date" is a checksum then.
- **Java's own library** (`rt.jar`, Java 8 and older) no longer counts as a mod that loads code and runs commands. Only when nothing else is in it.
- **Java archives without any code** are only a store of files, so a program in them is rated as in a zip. Scripts of web pages in a Java archive are not counted as programs.
- Visual Studio's shortcut "Debuggable Package Manager", word for word, and only when it starts in a folder under Program Files.
- "Is cut off" is no longer said when only the signature is missing.

## 2026-12-28.20

A second look at 18,182 more files of an ordinary PC (eight warnings):

- **The uninstaller that Inno Setup leaves behind** (`unins000.exe`, beside a great many free programs) was Medium whenever its maker does not sign: it follows the keyboard, copies the screen and names the start-up key, as Inno Setup's own program always does. These three count a third now, when the file is built exactly as Inno Setup builds it, with nothing added, **and** the program has no other sign at all. A spying program with copied marks gains nothing.
- A page in JavaScript that shows how a tool is installed, with the maker's own address (Hugging Face, uv, Bun and others), is no downloader. Every other address still is.
- **Closed:** the same exception for Electron apps did not look at where such an address leads. A name with an `@` and another site behind it, and `.../master/../../someone`, passed as the maker's own.
- `ssgTemplate.html.js` in an npm package on the disk is no "double extension" (so far only inside archives). It has to lie in the folder of a package now, not in `node_modules` itself.
- A program whose end is missing is said to be cut off, with the advice to download it again. No points are taken off for it.

## 2026-12-28.19

Fewer false alarms. 18,182 files of an ordinary PC were rated as a scan does it; 14 harmless ones got a warning, two of them High. Eleven of them are quiet now:

- **Pictures and WebAssembly inside scripts are no hidden code** (new in `embedded.py`). Only a PNG whose parts and unpacked size are exactly right counts as a picture, with nothing behind it, whose dots are not mere noise (as a program stored in them would be), and never in a script that reads single dots of pictures. It concerned the sign-in extension of VS Code, Vite, Yoga and Playwright's report page (was High).
- `Iterator.zip.js` in a `node_modules` folder is no "double extension" (the package es-iterator-helpers was High). `invoice.pdf.js` anywhere else still is, and every other kind of program everywhere.
- Forge's and NeoForge's installers bring a small batch file along that only starts Java with files beside it. Any other line in it, and the warning is back.
- A Java archive with nothing but translations in it cannot read logins, and Forge itself loads mods.

Still Medium: a debugger without a signature (`gdb.exe`), an old `SDL2.dll` from a downloaded game, and the 7 MB list of changes in Python's own manual.

## 2026-12-28.18

- **Texts that a .NET program keeps in short pieces are put together** even where nothing else points to them, such as names of browser files. Of the 41 harmful sample programs none is missed any more, in none of the four disguises. No rating changed on 4,353 real .NET programs.

## 2026-12-28.17

- Only speed: rare words are looked for first, and searches are left out where a word they need is missing. No rating changed on 4,232 .NET libraries, 700 scripts and 1,400 other files. All detection added since 2026-12-27.3 together costs 11% more processor time per file (it was 17%).

## 2026-12-28.16

- **Everything a .NET program decodes is looked at, not only its commands:** names of browser files, addresses, settings. Ellis finds the program's decoding functions and works out what each of their callers gets back.
- 41 harmful sample programs with every text disguised in four ways: at most one of them is no longer noticed (saved browser passwords, with the names cut into short pieces), before it was three to five. On 4,232 real .NET libraries no rating changed; reading one takes about twice as long as before (13 instead of 7 thousandths of a second on average).

## 2026-12-28.15

- **Disguised commands in .NET programs.** Ellis now works out on paper what the text functions of .NET give back (new in `nettext.py`): text backwards, built letter by letter or with a `StringBuilder`, cut out, split, unpacked, or put into the file as constants.
- **Decoding functions of the program's own are worked out too,** with their loops: XOR with a key, moved letters, another alphabet, every second letter. This is a calculator for text and numbers only. It calls nothing, starts nothing, and stops after a fixed number of steps.
- Commands that a .NET program hands to Windows through `WScript.Shell`, and those that openly fetch and run something, are rated as well.

Tried with 10 commands in 74 disguises: 51 of them hid every command before, none hides one now. On 8,878 real .NET programs no rating changed.

## 2026-12-28.14

- **A script that reads or creates an ordinary shortcut in the start-up folder is left alone.** "makes a hidden script … start with Windows" took the Windows object `WScript.Shell` for the program `wscript`. The same goes for a VBScript that puts a program out of `Program Files` into the start-up list.
- New in its place: a start-up entry whose folder a VBScript or macro asks Windows for (`ExpandEnvironmentStrings("%APPDATA%")`, `SpecialFolders("AppData")`).
- The exception for makers' install commands also holds for stored commands, such as those of the Run box.

## 2026-12-28.13

- **Installing well-known tools is no longer a reason for a warning when it runs.** Commands from the makers' own pages (uv, Scoop, Chocolatey, Ollama, Claude Code, .NET and others) were already Low as a script, but the same command as a running program was "downloads something from the internet and runs it". New makers' addresses: pixi, fly.io, Oh My Posh, Poetry, AWS, Miniconda, pyenv-win and nvm.
- **This exception is stricter.** It no longer holds when a second address stands behind the maker's, when the address climbs into another folder (`..`), or when an option sends the download through another server or takes any certificate (`-k`, `--resolve`, `-Proxy`, `-SkipCertificateCheck`). Scripts could use these gaps before.
- Asking a program on this PC (`127.0.0.1`) with `-TimeoutSec` is no download either.

## 2026-12-28.12

- **Shortcuts:** code that a shortcut gives Python, Node.js, `cmd` or `mshta` on its command line is read like that of a running program. In disguise, code for Python and Node.js in a shortcut got no points at all before.
- **Four more disguises are undone,** in macros and in scripts: letters written as sums (`Chr(108 + 7)`), every second or third letter of a text, pieces cut out of a long text (`Mid`, `Substring`, `slice`), and letters picked by their place.
- `ShellExecute "program", "options"` in a macro or in VBScript is read as one command.

Tried with 10 commands in 27 disguises as a macro and in 86 kinds of shortcuts: none is Low. On 520 real shortcuts and 2,500 real scripts nothing changed.

## 2026-12-28.11

- **Fewer false alarms:** asking a program on this very PC something (`localhost`, `127.0.0.1`) is no download from the internet any more. It still counts when the answer is saved to a file or run.
- Repaired: a mistake in 2026-12-28.10 (never released) kept Ellis from finding the script file that some started commands run.

## 2026-12-28.10

**Hidden commands on the command line of a running program**, as in `python -c`, `node -e`, `mshta vbscript:` and `powershell -c`:
- Quotes are read the way Windows reads them. Before, two quotes in a row (an empty text) could hide the rest of the line.
- Code that is given as a text (`Execute "..."`, `eval("...")`) is read as code of its own.
- `schtasks`, `wmic`, `forfiles` and others that start a command for somebody else are rated by what they start.

**Commands that fetch something and run it** (`mshta`, `msiexec`, `regsvr32` or `rundll32` with a web address, `certutil`, a download given to a shell) also count when a script hides them: only if the name of the tool or of the site cannot be read in the script itself, because a program may start `msiexec` or `curl` openly.

**Fewer false alarms:** `Remove-Item` counts as deleting your user folder or Windows only when that folder is what it deletes. A build script that deleted its own folder and named the user folder later in the same line was called High.

Tried with 10 commands in 130 disguises. On 11,700 commands really run by developer tools, and on 1,600 real scripts, nothing changed.

## 2026-12-28.9

**Fewer false alarms about web pages.** Fake "are you human" pages that have you paste a command were tried in 18 languages and with newer tricks (the address bar of Explorer, Windows Terminal): all were found as Critical already. Honest pages with the same words were not always left alone. Now these stay Low:
- an install guide with a copy button, when the command fetches the program from its maker's own address
- a page that copies an ordinary command, or tells you where to paste it
- a list of keys (`Win + R` Run, `Ctrl + V` Paste)
- a long article that explains the trick and shows an example of it. A page that copies something itself is never taken for one.

## 2026-12-28.8

**Disguises in AutoHotkey, Lua, PHP, Ruby and Perl are undone too.** Each of these puts texts together in its own way (a dot, two dots, a space, `implode`, `table.concat`, `pack`, `gsub`), and Ellis now knows them. It also reads commands in backticks, `%x(...)` and `qx{...}`, and functions that are called by a name put together first.
- Tried with seven harmful commands in 69 disguises in six languages: before, 42 of these hid some or all of the commands, now none does. AutoIt was fine already.

On 5,700 real scripts no rating changed.

## 2026-12-28.7

**Commands in build files and in the code of programs.** Whoever builds, or only opens, a project that somebody else made runs what its files say. Ellis now takes the commands for a shell of Windows out of these as well, and rates them like the install script of a package:
- build files: Makefile, justfile, Taskfile, CMake, Gradle in Kotlin, Ant, Maven, SCons, Bazel, Ruby gems, Composer, Deno, Sublime Text
- hooks of Git and the settings of a repository (`.git/config`, `.gitconfig`)
- code in Rust, Go, Java, Kotlin, Scala, Nim, Swift, Dart, F#, C# scripts, R, Julia, Tcl, Vim and Emacs
- PowerShell's `.cdxml`, windows in XAML, and service files with `<executable>`

Files for a build server and for containers (GitHub Actions, Azure, Dockerfile) are left out: they do not run on your PC.

On a real PC nothing of this met anything in 25,000 such files.

## 2026-12-28.6

**More disguises are undone** in VBScript, JavaScript, Python and PowerShell: pieces joined from an array or after a split, letters and numbers moved by a constant, `rot13`, pieces picked out of a list, texts with names filled in (`f"{a}{b}"`), and functions looked up by name (`getattr`). Tried with seven harmful commands in 61 disguises in four languages: before, nine of these hid all or some of the commands, now none does.

On 1,400 real scripts no rating changed.

## 2026-12-28.5

**Disguised names.** A command whose name is put together with `Replace`, written backwards, cut up or made of numbers, or called as a text in brackets, is now read by its real name before the rules for running code look at it. Tried with the example of every rule in 13 such disguises: before, the worst of them hid 39 of 53 acts.

**Encoded more than once.** What an encoded command of PowerShell says is searched for further encoded commands, and all rules look at each of them. Before, a second layer hid 63 of 74 acts in a file.

**Batch files with a false text mark** (`FF FE` in front of plain text) are now read by all rules, not only by the general ones.

**Fewer false alarms:** a script or command that only looks for security sites in the `hosts` file no longer counts as one that blocks them.

On 750 real scripts no rating changed.

## 2026-12-28.4

**Commands that switch Microsoft Defender off, or have it skip a whole drive, an open folder, all programs or a shell,** now make a file or command High by themselves (45 points instead of 25). Leaving out one folder of your own, as developers do, stays at Medium.

**New or wider in scripts:**
- Python: a watched clipboard in which wallet addresses are exchanged, documents packed and sent away, cookies taken out of a browser that is steered from outside, the session of Telegram, a search for seed phrases.
- JavaScript: the same exchange in the clipboard, a remote shell, code put into Discord, wallets of the browser.
- PowerShell and batch: everything in the user folder deleted, documents packed and sent away, data hidden in the names of web addresses, a program of Windows copied under another name into an open folder.

A script that sends pictures of a camera or sound to a chat is still not enough for a warning: a home camera or a baby phone looks the same.

On a real PC nothing of this met anything in 106,000 different scripts.

## 2026-12-28.3

**C# code that a script or a build file compiles while it runs** is read like the other languages: values it writes to the registry, files it copies or writes into the start-up folder, copies of itself on USB sticks, the `hosts` file and services it stops.

**PowerShell and VBScript:** a path that is put together first (`Join-Path`, `[IO.Path]::Combine`, `[Environment]::GetFolderPath`) is written as one before the rules read it, also through names that stand for it. `[IO.File]::Copy` counts like `Copy-Item` for copies on USB sticks, and so does a script or program that VBScript writes into the start-up folder.

On a real PC nothing of this met anything in 10,001 different C# files or 1,276 different PowerShell, batch and VBScript files.

## 2026-12-28.2

**JavaScript and Lua without a command.** What a script changes through the packages for the registry (`winreg`, `regedit`, `native-reg`, `registry-js`) is written as the `reg add` that would do the same and rated like it. So are copies a script makes of itself on other drives. In Python, JavaScript and Lua the same goes for `WScript.Shell` (`RegWrite`, shortcuts) and for lines added to the `hosts` file.

**More about .NET programs:**

- 45 points: machine code started through functions that are looked up by name; files encrypted together with a text that asks for money; security sites blocked in the `hosts` file; the service of an antivirus stopped.
- 25 points: a shortcut in the start-up folder to a program in an open folder; a program that copies itself elsewhere and removes the first copy; a program hidden in the texts of another one and written to the disk; looking for the antivirus, together with a connection to the outside and with spying on the screen, the keys or the browser.
- "Loads a program into memory and starts it" asks for the right order now. The `System.dll` of Mono, which comes with Unity, has all three calls in places that have nothing to do with each other.

On a real PC the new lines met nothing in 52,909 Python and 55,136 JavaScript and Lua files, nor did the new rules in 17,409 .NET files, except for one library that only lists the functions of Windows and is left out for that reason.

## 2026-12-28.1

**More ways to start with Windows.** "Makes a hidden script, or a program in a folder that any program can write to, start with Windows" (25 points) now also covers the screen saver, the sign-in script of a user, a command that every command window runs, Active Setup, print monitors, the program Windows starts when another one ends, helpers of `netsh`, a library loaded into every .NET program, the profile of PowerShell, and a start-up folder that is moved elsewhere. As before, a program in its own folder under `Program Files` is no reason.

**Files written into the start-up folder** count the same whether a command, Python, JavaScript (Node.js), Lua, AutoIt, AutoHotkey or a .NET program puts them there.

**A shortcut in the start-up folder** is how every program starts with Windows. It counts only when it starts something hidden or out of an open folder. Before, every such shortcut made by a PowerShell script was 25 points.

**Two false alarms about commands:**

- A download that Python, Node.js, Perl, Ruby or PHP only reads (`| python -c "..."`, `| python -m json.tool`, `| node -e "..."`) is no reason any more. One that is handed to them as the program to run still is, and now for all of them, not only for Python.
- A command that installs a tool from its maker's own address gives no warning when it is run, as was already so in files. New among these addresses: the installers of uv, Bun, Deno, pnpm, Ollama and Rust, and that of Claude Code for other shells. A second download from anywhere else, a split name, an unencrypted address or a proxy in the same command, and it counts in full.

On a real PC the new start-up rules found nothing in 1,276 different PowerShell, batch and VBScript files, 51,595 Python files, 27,568 JavaScript and Lua files and 484 .NET programs.

## 2026-12-27.6

**The code of .NET programs.** New in `netcode.py`: it reads the tables of a .NET program, picks the methods that call something worth knowing, and goes through them step by step on paper. Texts, folders, settings and numbers are followed, also through the program's own helper methods; nothing is run. What comes out is rated in three ways:

- What a method starts, writes to the registry or copies becomes the command that would do the same, and is rated with the rules for running code.
- The functions of Windows that the program names (DllImport) count like the imports of any other program.
- `NET_RULES` in `coderules.py` for the rest. 45 points: machine code started from memory; a started program filled with other code; a hidden program fetched or decoded, loaded into memory and started; a remote shell; browser passwords; keys recorded and sent away; the script check of Windows (AMSI) switched off; Discord sessions sent away; the start of the disk overwritten. 25 points: a program loaded into memory and started; a download that is opened; the clipboard watched for wallet addresses; tools that would show the program closed; Windows crashed on purpose; crypto wallets sent away.

**No reason on purpose:** libraries that a program carries inside itself and loads from there, plug-ins, and libraries that only list the functions of Windows for other programs (more than 400 of them).

**Limits:** 150,000 steps in one program, small methods first. Programs whose names and texts are scrambled show less.

On a real PC, 17,409 different .NET files were read: 484 programs without a single hit of 25 points or more, and 1 of 16,925 libraries (an updater that downloads programs and starts them). It takes about 6 milliseconds a file.

## 2026-12-27.5

**What a script does without a command.** New in `apicalls.py`: calls that write to the registry or copy a file, in Python (`winreg`, `shutil`, `win32file`), AutoIt and AutoHotkey (`RegWrite`, `FileCopy`), are written as the command that would do the same, and that is rated with the rules for running code. So the same reasons and points count in all these languages. Nothing of the script is run; names, folders and text put together are worked out as far as the script itself gives them.

**Wi-Fi passwords** that are read and sent away count in Python and JavaScript too (45 points), and so does reading those of all networks (25 points).

On a real PC these rules found nothing in 56,338 different Python files. There were no AutoIt or AutoHotkey files to try them on.

## 2026-12-27.4

**New rules for scripts and running commands.** With 45 points, High by themselves:

- copies itself to USB sticks or other computers
- opens a back door on the sign-in screen (another program in the place of the sticky keys and the like)
- keeps a security program from starting
- has a library loaded into every program (25 when it is not in a folder that any program can write to), or puts one into the sign-in of Windows
- loads a driver out of a folder that any program can write to
- mails itself to your contacts
- reads the Wi-Fi passwords and sends them away
- sends all environment variables away (Python and JavaScript)
- collects the keys of a cloud service and of another service, and sends them away (25 for a single one, as before)
- copies browser cookies or game logins and sends them away (25 without sending, as before)

With 25 points, Medium by themselves: reads the passwords of all Wi-Fi networks, opens Remote Desktop to the internet through a tunnel, sends internet traffic through a computer on the internet, trusts a certificate out of a folder that any program can write to, installs a browser extension that is not from the store, locks the Task Manager or the registry editor, hides many files, changes the password of the person using the PC, puts a file of its own in the place of a part of Windows.

**Counts less:** the password of one Wi-Fi network (45 before, now nothing), and Windows' setting for a debugger when it names a real one (25 before, now nothing; the 12 points for the setting itself stay).

**No reason on purpose:** switching off the updates of Windows and choosing another DNS server. Many people do both themselves.

On a real PC the new rules found nothing in 106,359 different scripts.

## 2026-12-27.3

**Kinds of files that were left out of a folder scan.** `.xla`, `.xlw`, `.pps`, `.pot`, `.ppa`, `.wbk`, `.wiz`, `.sldm`, `.pub`, `.mpp`, Visio files, LibreOffice documents, `.pyz` and `.wim` are now looked at. The points for macros are the same as in a `.doc`. Access databases are still left out, because Ellis cannot read the macros in them.

**Macros in LibreOffice and OpenOffice documents (18 points, as for any macros).** The code is rated like that of an Office macro. 30 points more when the document starts a macro by itself and the macros can start programs or download.

**Macros of a Word document saved as a web page or as XML.** They are in a packed block (`ActiveMime`) of `.mht` and `.xml` files, also when these are called `.doc`. Rated like the macros of a `.doc`. When the block cannot be unpacked, Ellis says so.

**DDE links in `.xlsb` files (45 points),** as in `.xlsx` and `.xls` files.

**Windows images (`.wim`).** Every file in one is rated like a file in a disk image. Files that are stored as they are, or packed with XPRESS, are read and compared with their SHA-1 in the image. LZX and LZMS are reported as not checked.

**Python code outside `.py` files.** The lines of a `.pth` file that begin with `import`, which Python runs every time it starts, and the code cells of a notebook are rated like a Python script.

**Commands that other languages hand to Windows.** What TypeScript, PHP, Ruby, Perl and Gradle files start, and lines of a shell script that start one of Windows' own tools, are rated with the rules for commands. Only the command counts, not the rest of the code.

**Web pages saved as one file (`.mht`, `.mhtml`).** The page and its scripts are decoded (base64, quoted-printable) and rated like an `.html` file. Programs, scripts for Windows, shortcuts, archives and documents in one, which no browser puts there, are rated like attachments of a mail. 2,031 real pages packed this way get the same rating as the page itself.

**`.uue` files.** The files in them are rated like attachments.

**Left out on purpose:** mailboxes with many mails in one file (`.mbox`). One bad mail would mark all of them, and quarantine would take away the whole mailbox.

On a real PC: 1,678 files of these kinds, none with 15 points or more. In 11,286 scripts the changed search for commands raised no rating.

## 2026-12-27.2

**Files inside mails, notebooks, calendar entries and PDFs.** What such a file carries is now rated by itself, and counts like a file in an archive (90% of its points):

- **Mails saved by Outlook (`.msg`):** every attachment, also those of a mail that is attached to the mail. Recognised by their contents, whatever the name.
- **OneNote (`.one`):** every attached file. Its name is stored elsewhere in the notebook, so a file that does not show what it is (a script) is read under each kind of name that is used there. The 35 points for the name of a program or script stay.
- **PDF:** every attached file, for example a Word document with macros. When the PDF is encrypted, Ellis says that the files were not checked, without points.
- **Calendar entries (`.ics`):** the files Outlook would take over as attachments.

**Programs started through DDE (45 points).** A `DDE` or `DDEAUTO` field in Word, or a DDE link in Excel, whose program is `cmd`, PowerShell or another tool of Windows that runs commands, or whose topic leads to one of them (`\..\Windows\System32\...`). Read from the fields of `.docx` files (joined together first, `QUOTE` numbers turned into letters), `.doc` and `.rtf` files, the external links of `.xlsx` files, the link records of `.xls` files and the cells of `.csv` files. The command is rated with the rules for running code as well. When other fields put the program's name together: 30 points. Links to Excel, Word or trading programs give none.

**More archives.** `.tar.zst`, `.tzst`, `.cpio`, `.lzh` and `.lha` are opened with Windows' own `tar.exe`, `.lzma` by Ellis itself. A 7z, RAR or CAB archive inside another archive, a mail or a PDF is opened as well; before, it gave 10 points and "contents were not checked". A single file packed as `.zst` cannot be opened. That is said when its name promises a script, a document or an archive.

On a real PC: 341 archives, PDFs and mails, no rating changed.

## 2026-12-27.1

**Code whose fingerprint is in the signed program.** What an Electron app does is in files of its own, so a signature on the program took nothing off the points for that code. But many of these programs hold the SHA-256 of their code archive (`app.asar`), whose list names the SHA-256 of every file in it. Ellis now works all of these out itself. When the program is signed by one of the well-known publishers in `TRUSTED_SIGNERS`, every fingerprint matches, and there is no other code beside it, the points for the code count for 40% (50% when Windows couldn't check whether the certificate was withdrawn), like those for the program itself. One changed or added file, another signer, or a text known from malware, and everything counts in full as before.

**Install guides inside apps.** "Has PowerShell download something from the internet and run it" (20 points) no longer counts for a command that an app only shows, as the text of an element on a page such as `<code>`, or for the installer of Claude Code at its maker's own address, `claude.ai/install.ps1`. That address now also counts as a maker's own one in scripts.

**A leftover of .NET's packer.** A .NET program that is one single file can have up to 4 KB in front of a packed file that its list doesn't name: the start of a first try at compressing that file. Ellis now unpacks it, and says nothing when what comes out is exactly the start of the file behind it. Anything else there is still reported.

On a real PC: the Claude app 42 to 0, Crosshair X 37 to 17, Ellis's own program 23 to 15.

## 2026-12-26.3

**Script files get the rules for running code.** Ellis has rules for whole techniques, such as switching off Defender, a remote shell, stealing saved passwords or encrypting files. Until now it only used them once the code ran. Now a scan uses them for `.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs`, `.vbe`, `.wsf`, `.hta`, `.jse` and `.reg` files, for `.js` files that use the Windows script host, and for the command in a shortcut. Of 72 test texts for these techniques, a scan rated 3 Medium or higher before, and 72 now.

- **New rules for Python and for JavaScript outside a browser:** saved browser passwords, remote shells, machine code put into memory, encrypting files, recording the keyboard, sending away keys, Discord sessions or pictures of the screen, and running code that was fetched or unpacked.
- **New rules for all scripts:** switching off AMSI, commands taken over a web server of its own, passwords of company services (Kerberos), collecting documents and sending them away, deleting Windows or all user folders, a script that starts itself without end, and one that copies itself to the Startup folder.
- What a script hands to PowerShell as an encoded command is decoded and rated.
- The command of a shortcut is found wherever its program and its arguments are stored in the file.

**Commands inside other files.** `handed` in `coderules.py` cuts out what a file hands to Windows, and only that is rated with the rules for running code, never the text around it:

- the program and arguments of a scheduled task (`.xml`), the commands and build events of a project (`.csproj`, `.vcxproj`, `.targets` and others), script blocks in `.ps1xml`, tasks in `.msc`, scripts in `.xsl`;
- the `scripts` of `package.json`, and the commands in the `tasks.json`, `launch.json`, `settings.json`, `mcp.json`, `hooks.json` and `devcontainer.json` of editors and coding assistants;
- calls that start a program in Python, JavaScript, Lua, AutoIt and AutoHotkey, also when the command is in a variable;
- `.sct`, `.wsc`, `.psd1`, `.inf` and Office macros are rated as a whole, as scripts are.
- New: code in a build file or style sheet that puts machine code into memory, or loads a hidden program.
- A command in quotes behind `powershell -c` or `cmd /c` begins a line of its own, also in running code.

Of 60 known techniques, 0 to 9 were found in most of these files before, and 56 to 60 now. About 60,000 real files of these kinds gave no new false alarm.

**Disguised scripts.** `undisguise.py` works out what a script hides, from its text alone; nothing of the script is run. What comes out is rated with the rules for running code:

- base64, hex, percent signs and character codes, also compressed (gzip, deflate, zlib, bz2, lzma) or scrambled with a key that stands in the script;
- text written backwards, as a list of numbers, with letters swapped, or cut into pieces that the script puts together, also with the variables of a batch file;
- scripts that a batch file writes line by line into another file;
- up to five layers of these, in scripts, Office macros and commands inside other files. The size, the number of layers and the time are limited.
- New reason: "hides what it does", 20 points beside a serious sign and 10 beside an everyday one. It is only given when what was hidden does harm; hiding something harmless gives nothing here.
- A program that gives a function of its own the name `eval`, or a name that ends in `FromBase64String`, no longer counts as running or decoding hidden code.
- A list of a dozen or more bare names, as an editor has for its colours, is no longer taken for a command.

**Web pages.** New in `webcode.py`: what the code of a page copies to the clipboard, or builds and has the browser save, is undone from its disguise and rated with the rules for running code; programs, shortcuts, disk images and archives inside the page are checked as files. A plain command that only downloads something gives no points by itself, as install guides copy those. Of 60 known techniques in 14 kinds of pages, 802 of 840 are recognised for what they do, and 20 were before.

False alarm fixed: a page that only shows a command got the points of a script that runs it. Of 20 public install guides, 12 were Medium and one was High; all are Low now. The points stay when the page copies, saves or hides the command, uses the script host of Windows, or names the keys to paste with.

**Programs carried in scripts.** New in `carried.py`: base64, hex and lists of numbers in a script are put together, unpacked and unscrambled when their first bytes are those of a program, a shortcut, an installer, a disk image or an archive. What comes out is checked like a file in an archive: known malware, the Aegis model, the YARA rules. Carrying a program is 15 points, 35 when it is scrambled, backwards or has letters swapped, and starting it is 15 more unless another reason says so already. All 28 ways tried give back the exact program, and none was opened before. No program was found in a sample of 27,084 real scripts.

**C# in PowerShell.** New table `CS_RULES` in `coderules.py`, used where a script, a command or a build file holds C#: machine code started through a delegate or the native calls of Windows, programs loaded from a download, remote shells, browser passwords, swapped wallet addresses, writing to the first sectors of a disk, crashing Windows on purpose and taking over the rights of a system process. Commands that the C# code starts are rated like any other command. Of 24 techniques in 4 forms, all 96 are recognised, and 59 were before.

False alarms fixed: a keyboard hook counts as recording only when something is written down or sent, and asking for one named key no longer counts. Of the 96 ordinary counterparts 12 were Medium or High, and none is now. A program that writes down the memory of another program is 25 points instead of 45 unless it names the sign-in process of Windows, and none for its own memory. All 84 different real files with C# or these calls on one PC keep their rating.

**Files that well-known programs bring along.** All of these were rated Medium:

- An unsigned file that names a large maker gets 10 points instead of 25 when Aegis scores it below 1% and it was not downloaded from the internet. On the EMBER2024 test data, 92% of harmless programs score that low, 0.07% of ordinary malware, and 11% of malware made to slip past antivirus programs. Any other sign still makes it Medium.
- `.rodata` in programs built with FFmpeg's assembler (NASM) no longer counts as packed code that can change itself. It must be at most a twentieth of the ordinary code, the program must start in that code, and the imports must lie behind it.
- Microsoft's build of Java: `attach.dll` no longer counts as writing into other programs, when Java's engine lies beside it and Aegis scores it below 10%.
- A library whose name differs only in its version (`cudart64_12.dll`, built as `cudart64_128_57.dll`) no longer counts as renamed.
- Archives: small harmless files no longer use up the limit of 400 files, and libraries inside a Minecraft mod no longer count as programs in it.

**VBScript.** A command in a variable (`c = "..."`, then `Run "powershell " & c`) is judged like one that begins a line, and a quote written twice inside a string counts as one quote. Of 61 techniques put into a variable, 3 are not named now (8 before); 2 of these 3 are rated Medium for another reason. 4,718 real scripts: no new warning.

**Local State.** This file of a browser holds the key to its passwords, and also the list of its profiles. A script that reads only the profile used last, and mentions neither the key nor saved logins, cookies or wallets, no longer counts as one that reads passwords. The same goes for a sentence that starts with these two words.

**One known file.** `nuget.exe` 2.8.3 as it comes with `electron-winstaller` (SHA-256 `61704f7dbe233980992f2a00ef9baacf64a8b157d688a4a4be6b7a2eaea02828`) names Microsoft and is not signed, so it was rated Medium 30. These two points no longer count for exactly this file, which was compared with the copy in the project's own repository. Threat lists, Defender and all other rules still count.

**.NET programs in one file.** Up to 2,000 of the files packed in such a program are checked, not 300. Of Proton Drive's 669, 369 were left out. The time limit for one file still holds, and Ellis says so when files were left out.

**Aegis** gives exactly the same scores in a third of the time. The reasons for a score are only worked out when it gives points.

**Text files that are a program** (`carried.py`), whatever their name: base64, hex, numbers, or a hex dump as certutil, xxd, hexdump and PowerShell write one.

- Written as text: 20 points (Medium). Also backwards or scrambled with a key: 35. The program inside is checked like a file in an archive.
- A certificate or key that holds a program, an archive or something packed: 20 more.
- A Full scan looks at the first 4 KB of every other file to find them. Large logs are only read closely where they look like data.

**Scripts under a harmless name** (`codetext.py`): a text, log, data, settings or picture file, or one without an ending, in which at least 70% of the lines are PowerShell, batch, VBScript or JavaScript is rated like such a script.

- When that gives 45 points or more: 40 points (Medium), or 50 (High) for the endings of pictures, documents, sound and video. With only one or two commands in it, it takes 70, because it may be a note.
- What it scores as a script is not added a second time.

**Setups made with NSIS and Inno Setup** are opened in memory (`setups.py`); nothing is run or written to disk. Before, only archives behind such a program were found.

- The files inside are rated like files in an archive. Texts and data files are left out, unless a program or an archive hides under such a name.
- The script of the setup is rated like the commands of running programs: what it starts, what it hands to its plug-ins, what it writes to the registry, and the texts in its compiled code. Simple variables are filled in, so a command in two pieces is seen whole. Setting up a program to start with Windows gives no points here, because that is what setups do.
- New reason: "runs a program of its own in place of Inno Setup's" (25). The starter of Inno Setup unpacks a program and runs it; the genuine one contains its own version mark.
- Not opened, and said so without points: setups with a password, NSIS setups packed with its own bzip2 or made with the variant for packages over 2 GB, and Inno Setup files that lie beside the program.
- A setup that carries a signature gets 20 seconds at most, others the time any file gets.

**Large programs in one JavaScript file (over 256 KB, nothing for the Windows script host in them)**

- Signs worth less than 25 points count together only if they stand at most 32 KB apart (up to 96 KB). Before, all of a file counted, however large it is. Stronger signs count wherever they stand.
- The 5 points for a Windows script file are given only from 30 points on.
- "Local State" next to code that lists the profiles of a browser is no sign of a thief, also when the file mentions cookies elsewhere.
- A text that the program itself puts into a line of PowerShell is not taken for a hidden command.
- Measured on 186 large files of real programs: ten had 20 points or more, one of them 60. Harmful samples put into a real library of 1 MB are rated about like the same samples alone.

**Signatures and downloads**

- A file whose own signature Windows cannot follow to a trusted root, or whose certificate has expired, is also looked up in the catalogs of Windows. If one lists exactly this file and its signature is valid, that counts. A changed file, or a certificate that was withdrawn, is rated as before.
- `chocolatey.org/install.ps1` counts as a download from its maker, like `community.chocolatey.org/install.ps1`, also inside doubled quotes.
- NSIS setups packed with its own form of bzip2, the ones made with NSISBI (for packages over 2 GB), and Inno Setup files that lie beside the program (`setup-1.bin`) are read as well.

**Endless starts.** "Starts itself again and again until the PC stops responding" knew two spellings, both in batch files of several lines. It now covers loops without end that do nothing but start programs without waiting for them, in batch files, PowerShell, VBScript, JavaScript and Python. Loops that wait, ask or decide are left alone, as watchdogs and menus are written that way. False alarm fixed: a batch file that starts itself once more and then jumps to its end. Commands of services, start-up entries, tasks and the Run box for PowerShell and `cmd` are now rated with the rules for running code, too.

**Code on a command line.** What Python, Node.js, Bun, Deno, Lua, Perl, Ruby, PHP, `mshta` and `rundll32` are given as code on their own command line is rated with the rules for running code, and so is what a line for PowerShell or `cmd` hides. This goes for running programs, services, start-up entries, scheduled tasks and the Run box. Encoded code that Ellis could read in full and finds no harm in gives no warning. Of 60 known techniques on 14 kinds of command lines, 820 of 840 are recognised for what they do, and 68 were before.

Of 60 known techniques in 34 disguises, 2,001 of 2,040 are recognised for what they do, and 431 were before. About 30,000 real scripts gave no false alarm.

**Fewer false alarms.** These came from rating about 10,000 files of ordinary programs. In each case the harmful twin is tested as well.

- Shortcuts: one that opens PowerShell or the command prompt without a command, removes a program by its number, or runs one batch file.
- Help files (`.chm`) with ordinary buttons, or with the word "shortcut".
- Minecraft and its mods: the game itself, a `.dll` in a `.jar`, and words about sessions or loading code that are in different classes.
- Scripts whose downloads all come from a maker's own address, such as `dl.google.com` or `aka.ms`, get 5 points instead of 25.
- Large JavaScript programs, such as VS Code's, that only have the names of commands in a list. Scripts in an installed browser extension don't get points for Windows commands.
- `.onion` alone and addresses of your own PC are no longer "anonymous hosts".
- Unsigned programs that say who made them: Microsoft's OpenJDK and Google's Chrome for Testing get 5 points instead of 25, and programs in Program Files 10.
- A signed program that could do several things, but does nothing else suspicious and looks like no known malware, stays Low.
- A program in an archive that is Low by itself adds at most 14 points (was 19).
- Setting `DisableAntiSpyware` to 0 switches Defender on, so it no longer counts.

**The starters of 63 PyInstaller versions are known,** 3.6 to 6.22.3 for 32-bit, 64-bit and ARM, instead of the two 64-bit ones of 6.22.3. Their fingerprints were made from the packages on PyPI, each checked against its published SHA-256. The list is `pystarters.py`; `assets/make_starters.py` makes it again. When the points for the starter are taken back has not changed, see 2026-12-26.2.

Compiled code that is stored with the header of a `.pyc` file, as older versions do, is read as well.

**A folder with a random name,** letters or a long number (12 points), counts only when the file is directly in it or one folder below. Tools name their work folders like that, with further folders in them.

**Links from URLhaus** keep the date that URLhaus gives them. When there is no room for all (200,000), links that still work stay first, then the newest.

**A behaviour chain** is listed without a warning when every program in it, and every library beside them, is signed by a well-known publisher, and the programs are rated Low. For an Electron app that meets this it is Medium instead of High.

**A new driver** is found in every way that Windows writes its path, and its file is rated. Signed and rated Low, it is listed without a warning. It is Medium when it is unsigned or missing, or when its name, or the name it was built with, is on Ellis's list of drivers that attackers abuse. It is High in a folder that any program can write to (Medium for hardware monitors such as CPU-Z).

**A scheduled task that starts a COM class** is judged by the file behind the class. It is listed without a warning when the class belongs to one of Windows' own packages, or when its file is signed, rated Low and in a protected folder. It stays Medium when the class is not found, when the user's part of the registry names it, or when its file only runs something else (`mscoree.dll`, `scrobj.dll`, PowerShell and the like). All actions of a task are now looked at, not only the programs.

## 2026-12-26.2

**Programs packed with PyInstaller are opened.** Such a program is a starter with a package behind it: the program's own code, compiled, often Python itself, and other files. Ellis reads the package in memory. It runs nothing and writes nothing to disk.

- The texts and names in the compiled code are checked with the same rules as a script. Two rules are new. Code that unpacks a hidden block of data and runs it gets 25 points. Code that downloads a program and starts it gets 20.
- Programs, scripts and archives in the package are checked like files in any other archive.
- The Aegis points and the points for packed data are taken back only when all of this is true: the starter is one that PyInstaller 6.22.3 brings along, compared by fingerprint without its icon, version details and time stamps; every part of the package was read; no other data lies in or behind it; and nothing in it was rated 12 to 22, or 45 and more. A part rated 23 to 44 counts by itself, and the starter does not raise the total to High. Starters of other PyInstaller versions are not on the list yet, so their points stay.
- Code encrypted with PyArmor, modules that can't be read, and data that the package doesn't list are named in the result, and the file is never remembered as clean.
- Ellis's own setups up to 1.6.1 were made this way and hold Ellis's detection patterns. They are recognised by the SHA-256 published on GitHub.

**More small files in a ZIP.** Files up to 256 KB with a harmless name no longer use up the limit of 400 files; they have one of 2,000. Tcl, which comes with Python's window toolkit, has over 800 of them.

## 2026-12-26.1

**A first start is not a change.** Ellis checks that a file did not change between reading it and asking for its signature. On Windows it also compares the file's change number, which a program cannot put back. But Windows raises that number itself when a program starts for the first time. Ellis then said "this file changed while it was being checked", added 8 points and left the signature out.

- When nothing but that number moved, Ellis now reads and rates the file once more from the start, and asks for the signature again. Only when both readings found the same content for the same reasons, and nothing moved since, does the signature count.
- In every other case the file still counts as changed, and what the first reading found stays.

## 2026-12-25.1

**Code is rated when it runs, wherever it came from.** Ellis saw the command line of a program, but not the code that a command gets from a file, a variable or the internet after it has started.

- **PowerShell:** Ellis reads Windows' record of the code PowerShell runs. It rates the text alone, because a program can make up the file name in such an entry. Only code that does harm is told, never code that is merely disguised or encoded. Such a find is Medium or High, never Critical, and nothing is stopped or quarantined because of it. A Medium one is told once a day for each program that started it. The same High find gets three notifications a day; after that it waits for one about all of them, and the Event log lists every one.
- **Script files:** when a program such as PowerShell, `cmd`, `wscript`, `mshta`, MSBuild, Python, Node.js or Java is started with a file from a folder you can write to, that file is read at once and rated as the kind of script it is run as, whatever its name or ending. One that the same command line makes first is looked for until its program ends. One rated Medium is told once for its content, one rated Low not at all. A file that a command only reads, lists or compares is not counted as started.
- **46 new rules** for what the later steps of an attack do: they switch off or blind Microsoft Defender, the firewall or the script log; delete backups; read saved passwords; copy browser cookies, game logins, wallets or keys; record keys or the screen; start hidden scripts with Windows; build a way in from outside; or run what they fetched. They count for code that runs, for PowerShell and `cmd` command lines, and for started script files. Ordinary scans of files do not use them.
- One act counts once, also when several rules recognise it.
- In tests, 6 of 6,470 harmless pieces of code and scripts were flagged, and 0 of 1,020 script tools on one PC. Of 45 harmful examples written without knowing the rules, the first version found 26 and this one 41, so expect misses.
- What is still not seen is listed in [DETECTIONS.md](DETECTIONS.md#code-that-runs).

## 2026-12-24.2

**Encoded PowerShell commands are read, not only noticed.** Many programs hand PowerShell its command encoded (`-EncodedCommand`), because that avoids trouble with quotes. Ellis rated every long one Medium for that alone, and never looked at what it says.

- Ellis now decodes the command, runs nothing, and applies all its command rules to the text, up to three layers deep. It reads the line as PowerShell does: blanks, quotes or a damaged letter in the encoded part do not hide it. An encoded command that downloads and runs something, switches off antivirus or deletes backups gets the points for that, and can now reach High, short ones included.
- Encoded commands in start-up entries, services, scheduled tasks and the Run box are read in the same way.
- An encoded command with no harm found in it keeps the rating it had (Medium when it is long or hides its window). A running one that is both was High because "what it does cannot be read". It is now Medium when Ellis could read all of it and found nothing or only a weak sign, which is then named. It stays High when it holds a stronger sign (sets up automatic start, weakens security settings, loads a program straight into memory), data that it decodes itself, a large block of data, a fourth layer, or anything else Ellis could not read. In start-up entries and the Run box it keeps the rating it had.
- An encoded command that Ellis finds no harm in but cannot judge gives one notification, not one at every start (once a day if it hides its window), because the same few helpers gave hundreds. A program gets three of these a day at once; what else it starts comes together in one, up to four hours later. What still waits when Ellis is closed gets none, unless the command runs again. The Event log has them all at once.
- A command that loads a program straight into memory is now told at every start, also when it does not hide its window.
- The program that started the command, and its signature, do not change the rating. Most programs that are misused to start harmful commands are signed.
- Ellis's own helpers are packed as well as encoded. They are unpacked and rated for the script inside.

## 2026-12-24.1

**The whole set of checks was gone through for misses and false alarms.** 2,062 ordinary files from one PC were rated before and after: High went from 3 to 0, Medium from 15 to 14, and no file got a worse rating.

**Signatures**

| Windows says "valid", and ... | Reasons count | Then |
|---|---|---|
| it could check that the certificate was not withdrawn | 60% (40% for the big known publishers) | 15 points off (25) |
| **new:** it had no list to look in | 70% (50%) | 12 points off (22) |
| it refused until that check was left out | in full | nothing off |

The second row was treated like the first before, although the text said otherwise. It is the case for nearly half of the signed programs on an ordinary PC.

- **Every kind of script** with 20 points or more is now looked up in Windows' own catalogs, not only `.ps1`. Windows' own `PSModule.psm1` was High (47) and is now trusted. A changed `.psm1` or `.psd1` whose signature no longer fits gets the 45 points a `.ps1` got.
- **A signature doesn't cover hidden streams:** what is found in an alternate data stream of a file counts in full, and so does a script in the part of a program's signature block that Windows does not check. A good signature or a known fingerprint took most of those points off.

**Programs and libraries**

- **`sqlite3.dll` and `libcurl.dll`** next to a program add 1 point instead of 18, because many programs bring them along. The other names of Windows libraries keep 18, and such a library is looked at again when a program arrives beside it.
- **"Claims to be made by":** Adobe, Apple, Intel, Valve and Discord count only as words of their own, not in "Pineapple Studios".
- **Version details** are read from the place Windows uses. Text from a threat list is also found in its two-byte form, which most .NET programs use.
- **Download mark:** each kind of reason counts once per download, not once for the file and again for its page. A file that is not a program gets no points for coming from an address in your own network.
- **Named rules (YARA)** did not load from a folder with letters such as "é", Cyrillic or Chinese ones. If the built-in ones cannot be loaded, the result says that not everything was checked.
- **A Windows driver inside a download** adds 5 points instead of 25. "Kernel driver stored in a user folder" is only said of a driver that lies loose in such a folder.
- **Add-ons of Electron apps** are looked up in the threat lists too.
- **Ellis's own files** are left out of the text rules when they are exactly the ones Ellis brought along. Changed or added ones are not.

**Archives, installers and disk images**

- **Several files that are only Medium** add at most 30 points together, so a folder of ordinary scripts is no longer High as a ZIP file.
- **Zip bombs:** many entries alone no longer count (up to 100,000 in a ZIP), and 20 GB of contents counts only when it is also over 200 times the size of the archive.
- **Opened now:** `.bz2`; damaged `.gz`, `.bz2` and `.xz` as far as they go; archives behind other bytes; every cabinet, program and script in an `.msi`; cabinets that list the same file several times; archives anywhere behind a program; FAT32 volumes in images.
- **Two names for one file** (in ZIP, `.gz`, CAB, ISO and NTFS) are both checked, and the worse result counts.
- **The worst files inside always count.** Three odd-looking programs next to a harmful script could push it out of the rating.
- **Cabinets** with an unusual header byte that Windows ignores, and cabinets among a program's own resources (setups made with Windows' IExpress), are opened.
- **A damaged entry or a very long list of files** in an `.iso` no longer keeps the other files from being checked, and a file behind a block of attributes is read from the right place.
- **Files on a malware list** are recognised inside every kind of archive, not only in ZIP files.
- **"Could not fully scan"** now appears for installers of a kind Ellis cannot open, for data behind a program that nobody can read, for files that are named like an archive but are none, and for compiled AutoIt, Python, Lua and JavaScript from the internet. It adds no points by itself.

**Documents**

- **PDF:** scripts that format or add up form fields, and a page to start at, no longer count as "runs JavaScript automatically" or "opens a web link".
- **PDF, packed parts:** more of them are unpacked, and one that could not be unpacked is said instead of counting as read.
- **E-mails (`.eml`)** are read as mail whatever their first or last bytes look like, so their attachments are checked.
- **Old Office macros** are judged by the macro itself. A word such as "Environment" in the text was enough before. Macros that run on closing, or for a new document, count (30 points) when they can also start or download something.
- **Remote templates** behind `mhtml:`, `script:` and similar addresses count like ordinary ones (30 points), also in PowerPoint shows, templates and add-ins.
- **OneNote:** words such as "battery" no longer count as an attached script, and more kinds of attached scripts do.

**Scripts, web pages and commands**

- **"Downloads something and runs it"** (25 points) needs something that is started afterwards. A plain download gets 10. Also recognised now: a downloaded script (`.ps1`, `.vbs`, `.hta`) that is started, and a batch file that keeps the path of its download in a name (`%F%`). No longer mistaken for it: methods named `eval` or `exec` in Python programs, and code highlighters that list PowerShell's command names.
- **Windows' build and clean-up tools** (`msbuild`, `forfiles`, `InstallUtil`, `odbcconf`) add 4 points in a script instead of 15, unless the line looks like the known trick.
- **"Reads browser passwords"** needs more than the words "login data".
- **The ClickFix trick** needs a step that pastes something, or the words of a fake "are you human" check. Pages that show the keys in bold or in boxes are now recognised. A copy button near an ordinary `curl` example no longer counts.
- **HTML smuggling:** the data of a picture, font, sound or film that the page shows no longer counts as a hidden file, unless the page's code reads it back. If the page has code that could, the data must really be a whole picture.
- **"Goes after Telegram sessions"** needs Telegram's own folder, not `testdata` or `chartData`. **"Clears Windows event logs"** needs more than a function named `clearLog`.
- **Restore points deleted** through PowerShell or VBScript objects (35 points), and Defender's real-time monitoring switched off with a colon or as a policy (25 points), are recognised.
- **Start-up entries and running commands:** a Windows tool that runs code straight from a web address or a network share gets 25 points. It got 0 to 15.
- **Scripts for Node (`.cjs`), Lua, AutoIt and AutoHotkey** are read like other scripts.
- **Hidden behind the encoding:** a script that only looks like two-byte text is also read as it stands, and a program in a stream named like the ones Windows adds to downloads is found.

**Links**

- **A listed link** is found in every way of writing it that opens the same page. One listed page no longer marks a whole big site.
- **An IP address in another spelling** (one number, hex, octal or shortened) is the same address.
- **A site on ThreatFox's list** stays High (60 points) when one of its links is listed too. It fell to 40. One customer's own address at Amazon or CloudFront counts when it is listed by name.
- **Control servers** from ThreatFox count in links to exactly that address and port (60 points).
- **Look-alike letters** get 25 points, however the link is written. Ordinary names with accents get 3 and a note (they got 25). A backslash that hides the real site gets 30.
- **CIRCL:** a record marked as malicious, or with low trust, no longer lowers the score.

**System check:** services are rated like scheduled tasks, extensions loaded from a folder and those of newer versions of Opera are read, a program set in Winlogon's Taskman or AppSetup value is High, and a script that a start-up entry runs through another program is checked too.

**Ransomware watch:** encrypted data written out as letters and digits counts as damage. Endings such as `_original`, `.bak.1` or a number no longer count by themselves. New files are counted once, not twice.

## 2026-12-23.2

**Seven wrong entries are out of the short list that comes with Ellis.** The other nine stay, and `LICENSES.txt` says where each one comes from.

- **Twake** is a real file storage program. The attackers who changed G.SKILL's download links in December 2026 used it to start their own code. Its file name (20 points) and a fingerprint (95 points) were on the list. The fingerprint covered only the first part of the file, so it almost certainly never matched.
- **The fingerprint of `PiCoor.exe`** (95 points) belonged to a second signed program that the attackers misused. Its file name (20 points) and folder (45 points) still count, because that attack is where they were seen.
- **Three random names** from one attacked PC: a folder (45 points) and two pieces of text, eight characters each (45 points). They mean nothing on another PC, and short text like that can turn up in a harmless file by chance.
- **The site `files.skyrage.de`** (70 points for a download from it) no longer belongs to the people who spread malware from it. Files that contain the address still get 45 points.

Older versions wrote the list to `iocs.json` in Ellis's data folder. Ellis passes over these seven there too and doesn't change the file.

## 2026-12-23.1

**Reasons say only what Ellis knows, and name their source.** What is rated stays the same, with one exception: a file name on its own.

- **A file name that malware has also used** (four names come with Ellis) adds 20 points now, and a valid signature lowers that. It added 45, so any program with the same name was rated High, also one of an unrelated product. Names that you add to your own list still add 45.
- **"Listed as known malware" is now "Reported as malware"**, and the reason says who reports it: abuse.ch, URLhaus, Microsoft Defender, VirusTotal, the short list that comes with Ellis, or the list you added. Entries that come with Ellis were called "your threat list" before.
- **Connections to unusual ports** say which program often uses the port, and that others can use it too. Before, the warning named only the malware.
- **Look-alike names, shortcuts named like a hidden folder, and unsigned programs that name a well-known maker** are described by what was seen, not as proven tricks.
- **Aegis** says that a program looks like malware the model learned from, and calls the number a score.

## 2026-12-22.6

**Ways around the checks, found in a review and closed.** Ordinary files and commands are rated as before.

- **An Electron app's own code** is now found wherever it is in the folder `resources`: also next to `app`, in a folder named like an archive, in every version folder, and in pages written in UTF-16. Before, an empty folder or a list with impossible numbers was enough to keep Ellis from reading it.
- **Add-ons of an Electron app** (`.node`, or any file built as one) are checked with the app. One that rates High by itself adds up to 19 points, or more when it is known malware.
- **Code that cannot be read is said.** A folder that cannot be listed, a link to another folder, or an Electron program without any code next to it gives "Could not fully scan" (8 points).
- **A check that crashed** never reads as a clean result any more, and Gatekeeper asks you instead of letting the program go.
- **The mark of Microsoft's empty .NET program** excuses a program only when it also has the size and the parts of the real one. The mark alone is 32 bytes that anyone can copy.
- **Commands written in another way** are read like the usual way: quotes in the middle of a word, `C:/folder/file`, and a download saved under a name that starts with "delete".

The 20 Electron programs and archives on one PC were rated before and after: none changed.

## 2026-12-22.5

**Command lines of running programs and start-up entries.** Files are rated as before. Three ways of misusing Windows' own tools were missed:

| Command | Before | Now |
|---|---|---|
| `certutil`, a tool for certificates, used to download a file | not reported | Medium, or High when a program is downloaded |
| `rundll32` given script code (`javascript:`, `vbscript:`) instead of a DLL | not reported | High |
| `schtasks` setting up a task that runs an encoded command, a web address, or a script from a folder for temporary or shared files | not looked at | Medium or High |

- **Everyday uses are not reported:** checking a file's fingerprint or emptying the download cache with `certutil`, Windows' own list of trusted roots, Control Panel pages and DLLs through `rundll32`, and ordinary tasks, also with a hidden window. The start-up check still reports a new task that starts PowerShell or a similar tool.
- **A tool started with its whole path in quotes** is now rated like its plain name. Some rules missed that form.
- **Commands that are over at once.** These tools often finish in 20 to 60 ms, and Ellis looked for new programs every 2 seconds, so it saw few of them. It now looks every 20 ms and judges the command within about 2 seconds, also when it is already over. It does not stop the command.

2,147 different commands from project files, scheduled tasks and start-up entries on one PC were rated before and after: none was newly reported. What this does not see: a tool that was copied under another name, and a command that ends before Ellis's next look, which happens more often while Ellis is scanning.

## 2026-12-22.4

**Ellis reads an Electron app's own code.** The `.exe` of an Electron app is a browser engine that is the same in every app. What the app does is JavaScript next to it, in `resources\app.asar` or `resources\app`, and Ellis did not look there. Since 2026-12-22.3 the engine's own abilities count half, so this matters more. Now the code is searched whenever the program is checked:

| Sign in the code | Points |
|---|---|
| Looks for passwords or cookies saved in browsers | 12 |
| Looks for Discord or Telegram logins | 12 |
| Looks for crypto wallets | 12 |
| Has a Telegram bot or Discord webhook address | 10 |
| Any of the first three together with such an address | 25 more |
| Tries to switch off or blind antivirus | 25 |
| Deletes backups or restore points | 35 |
| Starts PowerShell hidden with an encoded command | 20 |
| Has PowerShell download something and run it | 20 |
| Is partly scrambled on purpose, or compiled so that it cannot be read | 10 each |
| Contains a known malware marker | 45 |

- **One weak sign is not enough.** An unsigned Electron app has 32 points without any. With one sign of 10 or 12 it stays Medium; High starts at 45. Harmless apps do have single signs: Discord's own code reads Discord's login, and Medal is partly scrambled.
- **The program does not vouch for the code.** A signature or a well-known fingerprint belongs to the `.exe`, so it takes nothing off these points. Every app made with the same Electron can have the very same `.exe`. So an Allow given to one does not cover another whose code has serious signs (20 points or more), and a program remembered as clean is checked again when its code changes.
- **`.asar` files are checked on their own too**, also inside ZIP, 7z and TAR files. Programs and scripts packed in them are opened. Scripts that do not rate High by themselves add 19 points at most, together.

What this does not see: code scrambled so well that none of these words are left, code the app downloads later, and pictures or other binary files in a loose `resources\app` folder (in an `.asar` everything is searched). On one PC, 17 Electron programs and 17 `.asar` files were checked: every program kept its level, and no `.asar` file rated Medium or above.

## 2026-12-22.3

**What a built-in browser engine or .NET runtime does counts less.** Of 1,048 different programs in the user folders of one PC, 13 were rated High or Critical, so Gatekeeper would have stopped them. Eight of those were rated for parts that every program of their kind has:

- **Electron apps and Chromium's headless browser** (51 and 55 points). The engine writes into its own helper processes, keeps the key to its cookies with Windows, and notices debuggers. Those three reasons now count half, and the details say "built on Electron" or "built on Chromium". Ellis goes by the engine itself: the thousands of functions an Electron program offers, or the sandbox's functions in a program of at least 150 MB. A file, folder or company name plays no part. These programs now rate Medium when they are not signed.
- **Microsoft's .NET single-file host** (`singlefilehost.exe` in the .NET SDK, 75 points), which Microsoft does not sign. Ellis already knew it with an app inside; now it also knows it while it is still empty. It rates Low.

Every other reason counts as before, also in these programs. An unsigned `chrome.exe` that says it is made by Google is still rated Critical, even though Google's own test browser for developers looks like that too: without a signature Ellis cannot tell it from an impostor. The YARA rules and Aegis did not change.

## 2026-12-22.2

**Files can no longer hide behind a limit or a false mark.** A review of the scan engine found ways to put something in a file so that Ellis did not look at it, and in some of them the result still read "No threats found". Now:

- **Archives.** In a 7z, RAR or CAB file, programs and scripts are opened however many harmless files come before them, and whatever letters the archive's own name is written in. In ZIP, TAR and 7z files, a program with a harmless name (`photo.jpg`, `data.dat`) is recognised by how it starts. A ZIP entry named like a folder but holding data is checked as a file.
- **Java archives.** Classes with a wrong checksum, or stored under a folder's name, are read: Java loads them too. A class that cannot be read is reported.
- **Disk images.** An image that is cut short is reported, and one bad entry no longer keeps Ellis from noticing that it lists different files to Windows than to other tools. Two files that share the same data are both rated, each by its own name.
- **Documents.** A batch file that starts with a UTF-16 mark is also read the way Windows runs it. All packed parts of a PDF are read (up to 3,000; it was 300), also when their name is spelled in hex codes. A document that contains the words of an encrypted one is still checked for macros. Word, Excel and PowerPoint files in the 97-2003 format that ask for a password are now recognised and reported as not fully checked.
- **Installers.** Up to 64 cabinets in an installer are opened (it was four), wherever in it they are; more than that are reported.
- **Folders.** A Full scan passes over folders such as `WinSxS` only where Windows keeps them, not any folder with that name. Programs that only carry the "offline" mark, and names that end in a dot or a space, are checked. Up to 64 alternate data streams of a file are checked (it was 16), those that hold a program first, and more than that is reported. App aliases (the empty `python.exe` and the like that the Store puts in `WindowsApps`) are passed over: they cannot be opened, and the apps themselves are checked.

What could not be checked is now said more often, so some large or damaged files that read "No threats found" before now read "Could not fully scan". Every gap is listed, but together they add 8 points once. Before, each kind of gap added 8, so a large harmless archive with two or three of them became Medium. A file that is only online (OneDrive) reads "Not checked: only online".

The other reasons and their points did not change, and neither did the YARA rules or Aegis. Files made to keep the scan busy for minutes (looping installers, PDF compression, shared import tables, repeating text) now end quickly.

## 2026-12-14.3

**Aegis no longer judges Ellis's own window program.** Aegis has always skipped the running copy of Ellis: an unsigned program that carries its own runtime looks much like the packed malware the model learned from. Since 1.7.0 Ellis is two programs in two folders, and the rule only covered the engine's folder, so `Ellis.exe` got "Aegis: 70.9% similar to malware" in its details (below the level that adds points). The rule now also covers the exact `Ellis.exe` that started the engine, and nothing else in its folder. Every other check still applies to it.

## 2026-12-14.2

**Files built into a .NET program are no longer measured as its code.** A .NET program keeps its built-in files (pictures, a zip of its own parts) in the same section as its code. Ellis measured that whole section, so any .NET program with compressed files built in was told "its code is compressed or encrypted" (12 points, and more for the program that contains it). Ellis said this about its own `Ellis.dll`, which carries its engine as a zip, and rated its own program Medium (33).

Now the code is measured without the built-in files. Code that really is packed is reported as before. Large built-in files that are compressed or encrypted get their own line, "has compressed or encrypted files built into it (.NET resources)", for 3 points: it is common in ordinary apps, and also one way malware carries a second program. With this change Ellis rates its own program Low (15: not signed, plus the .NET runtime's ordinary abilities).

## 2026-12-14.1

**A failed Microsoft Defender scan is no longer read as a detection.** Ellis asks Defender for a second opinion on risky programs. Defender's scan tool ends with the same code (2) when it finds a threat and when the scan itself fails, for example because the file was deleted or locked while it was being scanned. Ellis counted every such answer as a detection, so the file was rated "Listed as known malware" (Critical) with the reason "Microsoft Defender identifies it as (unnamed threat)", and real-time protection tried to quarantine it. Seen on 2026-12-14 on a harmless program that was deleted seconds after it started; Defender itself found nothing in that same file when asked again.

Now the answer counts as a detection only when Defender's output names a threat or says it found one or more. A failed scan is shown as "could not run" in the details and adds nothing to the score. A real Defender detection is rated as before.

## 2026-12-13.4

**Aegis model retrained with the eight newest usable weeks added** (released 2026-12-13). The previous model caught about 91% of malware in the first weeks after its training data ended and about 88 to 90% eleven weeks later: it fades as files get newer. This model was trained on all 52 training weeks of EMBER2024 plus the first 8 of its 12 test weeks (2.7 million programs, each listed twice in the published data, so 5.4 million rows; 3,347 rounds, same features and settings), with the last 4 weeks held back to choose the stopping point and the thresholds.

Because test weeks were used for training, the usual test-set figures cannot be given for this model. Instead both models were scored on the 4 held-back weeks, which neither trained on, each at the thresholds it ships with: at the mild threshold this model catches 91.6% of malware with 0.10% of safe files flagged (previous model: 89.3% with 0.13%); at the strong threshold 83.2% with 0.010% flagged (previous: 83.6% with 0.030%). It is ahead in each of the four weeks separately. On the challenge set: mild 41.6% (was 38.7%). The comparison leans slightly this model's way, because its stopping point and mild threshold were chosen on those same weeks.

New thresholds: mild 0.9679, strong 0.9966. The strong threshold was first 0.9932; on 52,544 programs installed on one PC that put one safe file at strong, the Microsoft-signed `mcupdate_GenuineIntel.dll` (0.9965), so it was raised just above that score. With it, no program outside Ellis's own folder (which the engine skips) reaches strong, and three reach mild: Steam's signed `hardwareupdater.exe`, and the unsigned Unity uninstaller and Garry's Mod `gmad.exe` seen in earlier sweeps. The file is 12.3 MB (was 12.6 MB); scoring a program of up to 1 MB takes a median of 7.7 ms.

## 2026-12-13.3

**Aegis model retrained on the whole training set** (released 2026-12-13T08:27Z). Until now the model saw 30% of EMBER2024's training weeks; this one saw all of them (2.16 million programs, each listed twice in the published data, so 4.32 million rows, with the last four weeks held back to choose the thresholds) and trained for 3,447 rounds. Same features, same settings. On the held-out test weeks: malware caught at the mild threshold 90.4% (was 89.1%) with 0.133% of safe files flagged (was 0.151%); at the strong threshold 84.7% (was 83.0%) with 0.031% flagged (was 0.048%); safe .NET programs flagged at mild 0.33% (was 0.49%). On the challenge set, mild 38.7% (was 37.3%) and strong 29.8% (was 33.2%: the strong threshold is higher). New thresholds: mild 0.9828, strong 0.9967. On 52,544 programs installed on one PC: no strong hit outside Ellis's own folder (which the engine skips), and two mild hits, both Microsoft-signed (`powershell_ise.exe` and an Intel network driver). The feature reader is unchanged since it matched EMBER2024's own on 1,995 of 1,995 programs. The file grows from 6.5 MB to 12.6 MB; scoring a program of up to 1 MB takes a median of 8.1 ms (was 6.5 ms).

## 2026-12-13.2

Three more places where contents were passed over:

- **A program inside a disk image under a harmless-looking name.** In an `.iso`, `.vhd`, `.vhdx` or bare disk copy, only files whose names said "program", "script", "document" and so on were opened. Now the first 20 bytes of every other file are read too (up to 20,000 files per image), and one that starts like a Windows program or a shortcut is opened and checked, so a program named `HOLIDAY.JPG` is reported as "really a program disguised as a .jpg file". Past the limit the result says how many files were not looked at.
- **Password-protected Office documents.** A `.docx`, `.xlsx` or `.pptx` protected with a password is an encrypted container; Ellis could read nothing in it and still reported it as checked. It now reads "Could not fully scan" with the reason "password-protected Office document: everything in it is encrypted". It stays Low: being protected is not a threat by itself. Old-format (`.doc`, `.xls`) password protection is not recognised yet.
- **PDF parts packed in other ways.** A PDF's object streams were unpacked only when packed with Flate. ASCII hex, ASCII 85, LZW and run-length packing are now undone as well, also one on top of another, so "runs JavaScript automatically when opened" is found behind them. A part that still cannot be unpacked, and a password-protected PDF that keeps its objects in encrypted streams, now read "Could not fully scan" with the reason.

Checked on this PC's own documents, PDFs and disk images: no file changed level, and none gained a "Could not fully scan".

**Aegis model retrained** (released 2026-12-12T19:48Z). Same data (EMBER2024 features, 30% of the training weeks), same settings, but trained for 1,749 rounds; the 2026-12-08 model had stopped at its limit of 1,000. On the held-out test weeks: malware caught at the mild threshold 89.1% (was 88.3%) with 0.151% of safe files flagged (was 0.146%); at the strong threshold 83.0% (was 82.9%) with 0.048% flagged (was 0.053%); the challenge set 37.3% (was 36.3%). New thresholds: mild 0.9803, strong 0.9955. On 52,544 programs installed on one PC: no strong hit outside Ellis's own folder (which the engine skips), three mild hits (two unsigned uninstaller/tool programs and one Microsoft-signed library), the same kind as before. Ellis's feature reader matched EMBER2024's own on 1,995 of 1,995 programs. The file grows from 3.8 MB to 6.5 MB; scoring a program of up to 1 MB takes a median of 6.5 ms.

## 2026-12-13.1

Looks in three more places:

- **Alternate data streams.** NTFS can keep extra content under a file's name that Explorer does not show and the file's size does not count. A program or shortcut kept in one (found by how it starts), or a script named as one, adds 30 points to the file that carries it ("a program is hidden in an alternate data stream of this file") and is checked like a file of its own. A small text stream is read as a script; if that alone would be Medium or above, the file gets 15 points and the script's reasons. The "downloaded from" mark and other ordinary streams change nothing. Full scan also picks up a harmless-looking file that carries a program this way. On 400,000 files of an ordinary PC, none had such a stream.
- **Bare disk copies.** A `.img`, `.ima`, `.vfd`, `.flp`, `.dd`, `.raw`, `.dsk` or `.bin` file that starts like a disk or a FAT, exFAT or NTFS volume is opened and its files are checked, as for `.vhd`. It gets no points for being a disk image, because Windows does not open one on a double-click. `.ima` and `.vfd` are now among the file types a scan by name looks at.
- **Very large programs.** A program's text was searched up to 48 MB. It is now searched up to 160 MB. Past that, a program with a signature Windows trusts gets a line in its details ("text checked"), and any other is shown as "Could not fully scan".

Wording, with the same points:

- **"Low risk".** A file with a reason against it that stays under 20 points now reads "Low risk". "No threats found" is kept for a file nothing was noted about.
- **Addresses.** "a domain ending heavily used for malware and scams" now reads "an ending that often appears on threat lists", and "which imitates the brand ... on a throw-away domain" now reads "an address that uses the name ... on a ".xyz" site". A reason says what Ellis saw, not what somebody else is or meant.

The disk-image reader added in 2026-12-12.3 was checked against 18 real images: FAT12, FAT16, FAT32, exFAT and NTFS volumes made with the standard Linux tools (bare, MBR and GPT; 512-byte to 64 KB clusters), as raw disks, fixed and dynamic VHD, and VHDX. Each held 631 files, among them fragmented, sparse and long- and Unicode-named ones; every file was listed and every content hash matched. Nothing had to be changed.

## 2026-12-12.3

Looks inside more kinds of file:

- **Virtual hard disks:** `.vhd` (fixed and dynamic) and `.vhdx` images are opened and the files on them are checked like the files in an archive (MBR or GPT; FAT, exFAT and NTFS). Before, such a file only got the note that it is a disk image. The two disc-image reasons ("contains hidden files", now for hidden programs and scripts only on these disks, and "a shortcut plus programs or scripts") apply to them too.
- **Old-format tar archives** (without the `ustar` mark) are recognised and opened, also inside .gz, .bz2 and .xz.
- **RTF documents:** files embedded in the document are read out and checked. An embedded program, script or shortcut adds 25 points. This covers `.doc` files that are really RTF.
- **E-mail files (`.eml`):** attachments are checked, including those of a forwarded message. A mail saved under another name is recognised by its headers.
- **Never "No threats found" when something was not read:** a disk image, an e-mail or an embedded object that Ellis cannot read (another file system, BitLocker, encrypted mail, a damaged or cut-short file) is shown as "Could not fully scan" with the reason.
- **Dressed-up disks:** a `.vhd` or `.vhdx` that starts like another kind of file adds 15 points and is still opened as a disk.
- **Files on a disc image (ISO)** are now also compared with your threat list and the abuse.ch list.
- **Full scan** lists files by what they start with as well as by name, and goes through `node_modules`, `.git` and `__pycache__` (see CHANGELOG.md). The rules for each file are the same.

Fewer false alarms:

- **A program with a text window of its own** (a terminal, an editor): when a program makes its own window and supports typing through an input method, "can record keystrokes" and "can take screenshots and read the clipboard" count half. Found on `mintty.exe` in Git for Windows, Medium 23 to Low 14. Without input-method support, or without a window of its own, they count in full.
- **A debugging tool:** when a program uses Windows's debugging calls and none of the calls that start code inside a program already running, "can write code into other running programs" counts half. Found on `ssp.exe` in Git for Windows, Medium 29 to Low 19.
- **Files with names but no code:** a .NET library with no code and no starting point (a `.winmd`, for one) no longer gets "claims to be made by ... but is not signed by them". Found on Windows SDK metadata files, Medium 30 to Low 5. A program that names a maker without their signature still gets it.

## 2026-12-12.2

Gaps found by testing Ellis with harmless imitations of known evasion tricks:

- **Hidden scripts:** a script with zero bytes added to its end, or inside its words, or saved as UTF-32, was read as gibberish and rated Low. Ellis now works out the text encoding from the start of the file, reads UTF-32, and drops zero characters.
- **Archive names:** a file inside an archive named `run.bat.` or `run.bat::$DATA` is unpacked by Windows as `run.bat`. Ellis now reads the name the same way and checks it as a script.
- **Encrypted files inside an archive** always make the result "Could not fully scan", never "No threats found".
- **Threat lists inside archives:** a file inside a zip is now compared with your threat list and the abuse.ch list, as a file outside one is.
- **Shortcuts:** `cmd /q /c`, `cmd /v:on /c`, `cmd /r` and a shortcut with a working folder set are now seen as running a command line. Before, only `cmd /c` and `cmd /k` were.
- **Publishers:** "Microsoft Windows Hardware Compatibility Publisher" is no longer on the built-in publisher list. Microsoft uses that name to sign other companies' drivers, so it does not say who wrote the driver. Such a signature still lowers a score like any other valid signature.
- **Drives without change numbers:** on FAT and exFAT drives (most USB sticks), Ellis no longer reuses an earlier clean result, because a rewritten file cannot be told from an unchanged one there.

## 2026-12-12.1

- **Fewer false alarms:** files inside an archive that Ellis cannot unpack (a newer packing method, a damaged entry) are now reported once, as "could not open ... and N more". Before, every such file added its own points, so a pack of pictures could reach Very high risk for nothing else. Found on a game's texture pack (`Assets.zip`, 48 pictures), which went from Critical 100 to Low, shown as "Could not fully scan".
- **New:** when the files that cannot be unpacked include programs or scripts, that adds 20 points ("holds N program/script file(s) packed in a way Ellis cannot unpack, so they were not checked").
- **Wording:** a Team Cymru answer now reads "reported as malware: N% of antivirus engines detected it, according to Team Cymru". Its points are unchanged.

## 2026-12-11.3

- **Fewer false alarms:** .NET single-file apps are recognised. Their program part is Microsoft's .NET host with the runtime built in, so its version text ("mscordaccore.dll", Microsoft), its AMSI support and its debugger imports no longer count as the app's own. Process-injection imports count at half weight. Found on GameMaker's `ProjectTool.exe`, which went from Critical 81 to Low.
- **Looks inside instead:** the files packed into a .NET single-file app are now unpacked in memory and checked one by one, like an archive's. Self-extracting programs and MSI installers are opened the same way.

## 2026-12-11.2

- New **Potentially unwanted** label. It covers bundled-offer screens, changing another browser's homepage or search engine, force-installed browser extensions and scareware wording. Each reason adds 8 or 10 points. See [DETECTIONS.md](DETECTIONS.md#potentially-unwanted-programs).
- ThreatFox (abuse.ch) hashes, links, sites and control servers are used when you have an abuse.ch key. Hash and site reasons name the malware family when the list does.

## 2026-12-11.1

- **Fewer false alarms:** a window toolkit library (a DLL that creates its own windows and exports 200 or more functions) counts "can record keystrokes" and "can take screenshots" at half weight. Found on `tk86.dll` in Git for Windows, which went from Medium to Low.
- **Fewer false alarms:** "reads browser passwords, cookies or crypto wallets" needs `Local State` written as a file name or path, not just the words. Found on Git's documentation.

## 2026-12-08.1

- Aegis learned check added (Ellis 1.3.0). See [DETECTIONS.md](DETECTIONS.md#aegis-learned-check).
