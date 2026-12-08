# WATCH DOGS
User-mode threat guard for Windows, written in C with XML configuration.

Created by **sobing4413** | Contributors: **oemar, whydick** | Published by **4.20**

## Boot-safety design (what it will NOT do)
| Rule | How it is enforced |
|---|---|
| No kernel driver, no service, no hooks | Pure user-mode Win32 API. `ReadDirectoryChangesW` is only a file-change notification. |
| No registry or system-file modification | The program never writes to the registry and never touches `%SystemRoot%`. |
| Scanning is read-only | Files are opened `GENERIC_READ` with full sharing; nothing is locked or changed. |
| Nothing is deleted | Default mode only reports. Optional quarantine is a reversible move (`watchdogs restore <id>`). |
| System paths are untouchable | Quarantine refuses anything under Windows, Program Files, ProgramData\Microsoft, `\Boot`, `\EFI`. |
| No forced elevation | Manifest uses `asInvoker`. Run as Administrator only if you choose to, for full read access. |
| Low impact | Background process/thread priority, duty-cycle throttle, auto-pause when CPU is busy. |

## Commands
```
watchdogs guard            real-time protection of watched folders (+ USB insertion scan)
watchdogs recon            quick scan: Downloads, Desktop, Documents, Temp, AppData
watchdogs sweep            all fixed drives
watchdogs scan <path...>   targeted scan
watchdogs qlist            list quarantine
watchdogs restore <id>     restore a quarantined item
```
Options: `--config <xml> --min-score <n> --report <xml> --quarantine --workers <n> --duty <n> --full-speed --no-color`

Run with no arguments for the interactive menu.

## Files
```
src/*.c, src/*.h        engine, monitor, workers, report, quarantine, CLI
config/watchdogs.xml    settings (copy next to watchdogs.exe)
res/watchdogs.manifest  application manifest (asInvoker, long paths)
res/watchdogs.rc        version info + manifest resource
watchdogs-report.xsl    renders XML reports as a dashboard (keep next to the report)
Makefile / build.bat    build scripts
```

## Build
* Linux/macOS: `sudo apt install gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 make` then `make`
* Windows: install MSYS2, `pacman -S --needed mingw-w64-x86_64-gcc make`, then `build.bat` (or `make CC=gcc WINDRES=windres`)

## Quick safe test
1. Create a test folder, put in a file named `invoice.pdf.exe` (any content starting with `MZ`) and a `.txt` copy of the EICAR test string from eicar.org.
2. `watchdogs scan C:\path\to\testfolder --report test.xml`
3. Open `test.xml` in a browser (with `watchdogs-report.xsl` beside it).

## Notes
* Offline heuristic engine. SUSPECT means "review", not "confirmed malware".
* Not a replacement for Microsoft Defender. Use it as an additional layer.
* The binary is unsigned; SmartScreen may warn on first run. Code-signing is recommended before distribution.
