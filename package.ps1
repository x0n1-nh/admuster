<#
    package.ps1 - builds the distribution ZIP from an already built executable.

    Produces build\dist\admuster-v<Version>-<edition>.zip (+ .sha256) containing
    the exe, its .sha256, the data\ overrides folder, the demo launcher and the
    operator documentation. data\EDITION gives the edition's name on its first line;
    the next ones, if any, are "document <file>" (one more document to deliver) and
    "inside-only <file>" (a data file that is not delivered loose); "detected-as" is
    for the program. Entry names use forward slashes (ZIP specification), so Windows Explorer,
    Expand-Archive, tar and 7-Zip all extract the same tree.

    Usage (repository root):
        .\build.ps1 -Test
        .\package.ps1                # version 1.4.0
        .\package.ps1 -Version 1.4.0
#>
[CmdletBinding()]
param(
    [string]$Version = "1.4.0",
    [string]$Exe = ".\build\admuster.exe",
    [string]$OutDir = ".\build\dist"
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = (Resolve-Path ".").Path
$exePath = (Resolve-Path $Exe).Path
New-Item -ItemType Directory -Force $OutDir | Out-Null
$outAbs = (Resolve-Path $OutDir).Path

$edition = ""; $moreDocs = @(); $insideOnly = @()
foreach ($line in [IO.File]::ReadAllLines((Join-Path $root "data\EDITION"))) {
    if (-not $line.Trim()) { continue }
    if (-not $edition) {
        if ($line -cnotmatch '^[a-z]+$') { throw "data\EDITION: the first line must be the edition's name" }
        $edition = $line
    }
    elseif ($line -cmatch '^document ([\w.-]+)$') { $moreDocs += $Matches[1] }
    elseif ($line -cmatch '^inside-only ([\w.-]+)$') { $insideOnly += $Matches[1] }
    elseif ($line -cmatch '^detected-as \S+$') { } # for the program, not for the package
    else { throw "data\EDITION: line not understood: $line" }
}
if (-not $edition) { throw "data\EDITION is empty" }
$zipPath = Join-Path $outAbs "admuster-v$Version-$edition.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }

$exeHash = (Get-FileHash $exePath -Algorithm SHA256).Hash.ToLower()
$exeSidecar = Join-Path $outAbs "admuster.exe.sha256"
[IO.File]::WriteAllText($exeSidecar, "$exeHash  admuster.exe`n", [Text.Encoding]::ASCII)

# (source path, entry name)
$entries = New-Object System.Collections.Generic.List[object]
$entries.Add(@($exePath, "admuster.exe"))
$entries.Add(@($exeSidecar, "admuster.exe.sha256"))
foreach ($doc in @("README.md", "CHANGELOG.md", "OPERATOR_GUIDE.md", "TEST_PLAN.md",
                   "KNOWN_LIMITATIONS.md", "PORTABILITY.md") + $moreDocs) {
    $entries.Add(@((Join-Path $root $doc), $doc))
}
foreach ($f in @("demo\README.md", "demo\run-demo.ps1",
                 "demo\integrations\example\integration.json", "demo\integrations\example\example.ps1",
                 "demo\integrations\example-rootdse\integration.json", "demo\integrations\example-rootdse\rootdse.ps1")) {
    $entries.Add(@((Join-Path $root $f), ($f -replace '\\', '/')))
}
# An "inside-only" file is already in the executable, which writes it out only on request: a loose
# copy would reach the disk as soon as the ZIP is unpacked. Its licence and provenance record stay in.
Get-ChildItem (Join-Path $root "data") -Recurse -File | Where-Object { $_.Name -notin $insideOnly } | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($root.Length + 1) -replace '\\', '/'
    $entries.Add(@($_.FullName, $rel))
}

$fs = [IO.File]::Open($zipPath, [IO.FileMode]::CreateNew)
$zip = New-Object System.IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($e in $entries) {
        if (-not (Test-Path $e[0])) { throw "missing package input: $($e[0])" }
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $e[0], $e[1],
            [IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
} finally {
    $zip.Dispose(); $fs.Dispose()
}

$zipHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
[IO.File]::WriteAllText("$zipPath.sha256", "$zipHash  $(Split-Path $zipPath -Leaf)`n", [Text.Encoding]::ASCII)
Remove-Item $exeSidecar -Force

Write-Host ("Package : {0} ({1:N0} bytes, {2} entries)" -f $zipPath, (Get-Item $zipPath).Length, $entries.Count) -ForegroundColor Green
Write-Host "EXE  SHA-256: $exeHash"
Write-Host "ZIP  SHA-256: $zipHash"
