# Changelog

## 1.1.0
- New: **System Hunt** (`hunt`): process interrogation, persistence (Run/RunOnce, Winlogon, Startup, Scheduled Tasks), hosts file, Defender tampering
- New: **Network Watch** (`net`, `net --follow`): TCP connections with owning process and risk flags
- New: **Integrity Monitor** (`baseline`, `verify`): SHA-256 folder baselines with mass-change alert
- New: **Ransomware canary** in guard mode (configurable burst threshold)
- New: **SHA-256 blocklist** (`hashlist.txt`, configurable in XML)
- New: `doctor` self-check, `--no-hunt`, `--out`, `--baseline`, `--follow`
- `recon` and `sweep` now run a system hunt first
- Reports carry a `source` attribute for non-file findings (process, autostart, network ...)
- Project restructured: `include/`, `src/{core,engine,modules,report,cli}`, `resources/`, `config/`, `docs/`, `tests/`, `dist/`

## 1.0.0
- Initial release: multi-engine file scanner, real-time guard, reversible quarantine, XML configuration and reports
