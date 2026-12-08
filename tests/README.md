# Tests

Fixtures are harmless: the "executables" contain only an `MZ` marker and zeros, and the text files only contain strings that match signatures.

```
powershell -ExecutionPolicy Bypass -File tests\make_samples.ps1
dist\watchdogs.exe scan tests\samples --min-score 30
```

| File | Expected verdict | Why |
|---|---|---|
| `eicar_test.txt` | HOSTILE (100) | EICAR signature + blocklist hash |
| `invoice.pdf.exe` | HOSTILE (about 70) | double extension + invalid PE header |
| `photo.jpg` | HOSTILE (about 85) | PE executable masquerading as an image |
| `shell.php` | HOSTILE (70) | PHP webshell pattern |
| `dropper.ps1` | HOSTILE (about 90) | encoded PowerShell + hidden/bypass flags |
| `clean.txt` | not reported | nothing suspicious |

Other quick checks:

```
dist\watchdogs.exe doctor                     configuration and safety policy
dist\watchdogs.exe baseline tests\samples     then modify a file and run
dist\watchdogs.exe verify   tests\samples     -> shows [ MOD ] / [ NEW ] / [ DEL ]
dist\watchdogs.exe hunt                       read-only system inspection
dist\watchdogs.exe net                        connections with owning process
```
