# WATCH DOGS - harmless test fixtures
# Run:  powershell -ExecutionPolicy Bypass -File tests\make_samples.ps1
# NOTE: Windows Defender will probably quarantine eicar_test.txt immediately: that is expected and proves your AV works.
$dir = Join-Path $PSScriptRoot 'samples'
New-Item -ItemType Directory -Force -Path $dir | Out-Null

# EICAR standard test string, assembled from two halves so this script itself is not flagged
$e1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$'
$e2 = 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
[IO.File]::WriteAllText("$dir\eicar_test.txt", $e1 + $e2)

# fake executables: only an MZ marker followed by zeros (they do nothing)
$mz = [byte[]](,0x00 * 400); $mz[0] = 0x4D; $mz[1] = 0x5A
[IO.File]::WriteAllBytes("$dir\invoice.pdf.exe", $mz)
[IO.File]::WriteAllBytes("$dir\photo.jpg", $mz)

# text-only strings that match signatures (they are not executable code)
[IO.File]::WriteAllText("$dir\shell.php", '<?php sys' + 'tem($_GET["c"]); ?>')
$ps = 'power' + 'shell -windowstyle hidden -executionpolicy bypass -encoded' + 'command ' + ('QQ' * 40)
[IO.File]::WriteAllText("$dir\dropper.ps1", $ps)

[IO.File]::WriteAllText("$dir\clean.txt", 'hello, this is an ordinary file')
Write-Host "Fixtures created in $dir"
Write-Host "Now run:  dist\watchdogs.exe scan `"$dir`" --min-score 30"
