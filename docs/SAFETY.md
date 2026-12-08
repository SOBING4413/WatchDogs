# Safety model

WATCH DOGS is designed so that it cannot damage the operating system or prevent Windows from booting.

## What it never does
- loads a kernel driver, installs a service, hooks APIs or injects into other processes
- writes to the registry
- modifies, renames or deletes anything under `%SystemRoot%`, Program Files, `ProgramData\Microsoft`, `\Boot`, `\EFI`
- requests elevation by itself (manifest: `asInvoker`)
- deletes files (quarantine is a move with an XML record; `restore` puts the file back)

## Access matrix

| Module | Reads | Writes |
|---|---|---|
| engine/scanner, walk | file contents and directory listings (shared read access) | nothing |
| core/queue (workers) | paths from the queue | nothing (quarantine only when enabled) |
| modules/monitor | directory change notifications | nothing |
| modules/hunt | process image paths, registry (`KEY_READ`), Startup folders, `System32\Tasks`, hosts, Defender keys | nothing |
| modules/netwatch | TCP tables, process image paths | nothing |
| modules/integrity | files of the chosen folder | baseline XML (`%LOCALAPPDATA%\WatchDogs\Baselines` or `--out`) |
| modules/quarantine | flagged file (only with `--quarantine`) | quarantine folder + metadata XML; `restore` moves the file back |
| report | - | XML report (next to the exe, or `--report`) |
| core/util | - | priority and console mode of its **own** process only |

## Quarantine policy
Disabled by default. When enabled it only handles files scoring 70 or more, refuses protected paths, writes the metadata before moving, and refuses to overwrite an existing file on restore.

## False positives
Heuristics can misjudge security tools, installers and game cheats-detection software. SUSPECT results are leads, not verdicts. Add trusted folders to `<Exclude>` in `watchdogs.xml`.

## Ransomware canary
Counts distinct files changing within `massChangeSeconds`. Bulk operations such as extracting a large archive into a watched folder can trigger it; raise `massChangeFiles` if that is common for you.
