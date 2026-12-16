<#
    build.ps1 — reproducible build of the ADMuster single executable.

    Produces a standalone Windows x64 binary with no external runtime
    dependencies (pure Go, CGO disabled). Run from the repository root.

    Usage:
        .\build.ps1                 # build to .\build\admuster.exe
        .\build.ps1 -Test           # run the full test suite first
        .\build.ps1 -Version 1.2.3  # stamp a version
#>
[CmdletBinding()]
param(
    [switch]$Test,
    [string]$Version = "1.4.0",
    [string]$Output = ".\build\admuster.exe"
)

$ErrorActionPreference = "Stop"

# Prefer a portable Go toolchain if present; otherwise use whatever is on PATH.
if (Test-Path "$env:LOCALAPPDATA\gosdk\go\bin\go.exe") {
    $env:GOROOT = "$env:LOCALAPPDATA\gosdk\go"
    $env:Path   = "$env:GOROOT\bin;$env:Path"
}

$env:CGO_ENABLED = "0"
$env:GOOS        = "windows"
$env:GOARCH      = "amd64"

Write-Host "Go:" (go version)

if ($Test) {
    Write-Host "Running tests..." -ForegroundColor Cyan
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw "tests failed" }
}

Write-Host "Vetting..." -ForegroundColor Cyan
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed" }

New-Item -ItemType Directory -Force (Split-Path $Output) | Out-Null

Write-Host "Building $Output (v$Version)..." -ForegroundColor Cyan
go build -trimpath -ldflags "-s -w -X main.version=$Version" -o $Output .\cmd\admuster
if ($LASTEXITCODE -ne 0) { throw "build failed" }

$item = Get-Item $Output
Write-Host ("Built {0} ({1:N0} bytes)" -f $item.FullName, $item.Length) -ForegroundColor Green
