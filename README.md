# WATCH DOGS

Professional user-mode threat guard for Windows. Written in C, configured with XML.

**Operator:** sobing4413 &nbsp;|&nbsp; **Contributors:** oemar, whydick &nbsp;|&nbsp; **Published by:** 4.20

---

## Capabilities

| Module | Command | What it does |
|---|---|---|
| Real-time guard | `guard` | Watches folders for new or changed files, scans them once they settle, scans newly inserted USB drives, and raises a **ransomware canary** alert when many distinct files change within seconds |
| File sweep | `recon`, `sweep`, `scan <path>` | Multi-engine scan: 45 signatures, PE analysis (packers, W+X sections, entropy, suspicious imports), name/location heuristics, masquerading files, SHA-256 blocklist |
| System hunt | `hunt` | Process interrogation (system-process impersonation), persistence (Run/RunOnce, Winlogon Shell/Userinit, Startup folders, Scheduled Tasks), hosts-file tampering, Defender policy and exclusion abuse |
| Network watch | `net [--follow]` | TCP connections with owning process, flags staging-folder processes, C2/miner/Tor ports, exposed listeners |
| Integrity monitor | `baseline <dir>`, `verify <dir>` | SHA-256 baseline of a folder; reports new / modified / deleted files and mass-change events |
| Quarantine | `qlist`, `restore <id>` | Reversible isolation (opt-in), XML metadata, refuses system paths |
| Self-check | `doctor` | Privileges, configuration, safety policy, guarded folders |

Reports: console, XML (`--report`), rendered as a dashboard by `watchdogs-report.xsl`.

## Boot-safety design

| Rule | Enforcement |
|---|---|
| No kernel driver, service, hook or injection | Pure user-mode Win32. `ReadDirectoryChangesW` is a change notification only |
| No registry writes, no system-file changes | Registry is opened `KEY_READ`; `%SystemRoot%` is never modified |
| Scanning is read-only | `GENERIC_READ` with full sharing: nothing is locked or altered |
| Nothing is deleted | Default mode reports only. Quarantine is an opt-in, reversible move |
| System paths are untouchable | Quarantine refuses Windows, Program Files, `ProgramData\Microsoft`, `\Boot`, `\EFI` |
| No forced elevation | Manifest is `asInvoker` |
| Low impact | Background priority for its own threads, duty-cycle throttle, auto-pause under CPU load |

Full per-module access matrix: [docs/SAFETY.md](docs/SAFETY.md).

## Quick start

```
watchdogs doctor                       self-check first
watchdogs hunt                         read-only system inspection
watchdogs scan C:\Users\you\Downloads --report report.xml
watchdogs guard                        real-time protection (Ctrl+C to stop)
watchdogs baseline D:\Projects         record a baseline
watchdogs verify   D:\Projects         compare later
```
Run without arguments for the interactive menu. `watchdogs --help` lists every option.

Keep `watchdogs.xml`, `hashlist.txt` and `watchdogs-report.xsl` next to `watchdogs.exe`.

## Project layout

```
WatchDogs/
├── include/watchdogs/      public headers (one per module)
├── src/
│   ├── core/               util (console, throttle, priority), config (XML), queue + workers
│   ├── engine/             scanner (detection), hash (SHA-256 + blocklist), walk (directory traversal)
│   ├── modules/            monitor (guard), hunt, netwatch, integrity, quarantine
│   ├── report/             console + XML reporting
│   └── cli/                main (commands, interactive menu)
├── config/                 watchdogs.xml, hashlist.txt
├── resources/              manifest, version resource, report stylesheet
├── docs/                   ARCHITECTURE.md, SAFETY.md
├── tests/                  safe fixture generator + expected results
├── Makefile, build.bat     build scripts
└── dist/                   ready-to-run package (watchdogs.exe + config + xsl)
```

## Build

* Linux/macOS: `sudo apt install gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 make` then `make`
* Windows: install MSYS2, `pacman -S --needed mingw-w64-x86_64-gcc make`, then `build.bat` (or `make CC=gcc WINDRES=windres`)

Output: `dist/watchdogs.exe` (static, ASLR + DEP + high-entropy VA, no runtime dependencies).

## Testing

`tests/make_samples.ps1` creates harmless fixtures (EICAR, fake double extension, disguised executable, webshell string, encoded-command string). Expected results are in [tests/README.md](tests/README.md).

## Notes

* Offline heuristic engine. **SUSPECT** means "review", **HOSTILE** means "very likely malicious" but is still a heuristic verdict.
* Not a replacement for Microsoft Defender: use it as an additional layer.
* The binary is unsigned; SmartScreen may warn on first run. Sign it before distributing.
* Run as Administrator only if you want full visibility into other users' processes and scheduled tasks.
