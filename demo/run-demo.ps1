<#
    run-demo.ps1 - persistent, repeatable DEMO of ADMuster using
    harmless SIMULATED tools. No Active Directory domain, no network, no real
    auditing tool is required or contacted.

    It materializes a self-contained demo environment under .\_run (git-ignored)
    with fast local PowerShell "tools" that stand in for the mandatory catalog
    entries, then launches the orchestrator interactively against it so you can
    exercise the whole workflow and watch the live ANSI dashboard.

    The demo lets you verify: Campaign Setup, Tool Manager, parameter/override
    config, task selection, execution-context config, dry-run, the live
    dashboard, error handling (a tool is made to fail), timeout (an optional slow
    tool), interruption + resume, output organization, archive generation and the
    final summary.

    Usage (from the repository root or the demo folder):
        .\demo\run-demo.ps1                       # uses .\build\admuster.exe
        .\demo\run-demo.ps1 -Exe C:\path\admuster.exe
        .\demo\run-demo.ps1 -Reset                # rebuild the demo env from scratch
#>
[CmdletBinding()]
param(
    [string]$Exe = "",
    [string]$Base = "",
    [switch]$Reset
)

$ErrorActionPreference = 'Stop'

# Defaults are resolved here, not in param(): Windows PowerShell 5.1 leaves
# $PSScriptRoot empty inside param() defaults when the script is started with
# "powershell -File", which made the demo fail with a Join-Path error.
$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Exe)  { $Exe  = Join-Path $here "..\build\admuster.exe" }
if (-not $Base) { $Base = Join-Path $here "_run" }

if (-not (Test-Path $Exe)) {
    # Fallbacks: the exe sitting beside the demo folder (distribution package)
    # or in the repo root.
    foreach ($cand in @(
        (Join-Path $here "..\admuster.exe"),
        (Join-Path $here "..\build\admuster.exe"))) {
        if (Test-Path $cand) { $Exe = $cand; break }
    }
}
if (-not (Test-Path $Exe)) {
    Write-Host "Executable not found." -ForegroundColor Red
    Write-Host "Build it first:  .\build.ps1   (or pass -Exe <path to admuster.exe>)"
    exit 1
}
$Exe = (Resolve-Path $Exe).Path

if ($Reset -and (Test-Path $Base)) { Remove-Item -Recurse -Force $Base }

# (Re)generate the demo data + simulated tool scripts every run, so the demo is
# deterministic and self-healing. Existing campaigns under _run\campaigns are
# preserved unless -Reset is used.
New-Item -ItemType Directory -Force "$Base\data\tools" | Out-Null
New-Item -ItemType Directory -Force "$Base\data\profiles" | Out-Null
New-Item -ItemType Directory -Force "$Base\config" | Out-Null
Copy-Item $Exe "$Base\admuster.exe" -Force

# Every simulated script accepts -Domain/-Client so its output reflects the
# wizard parameters. param() must be the first statement, so it is prepended.
$paramLine = 'param([string]$Domain="demo.local",[string]$Client="DemoClient")' + "`n"

function New-SimTool($id,$name,$cat,$mand,$exe,$ctx,$globs,$expectZero,$interactive,$timeout,$scriptBody) {
    New-Item -ItemType Directory -Force "$Base\tools\$id" | Out-Null
    Set-Content -Encoding UTF8 "$Base\tools\$id\$exe" ($paramLine + $scriptBody)
    # Pass the wizard's client/domain so simulated outputs are consistent with them.
    $task = [ordered]@{ id="$id-run"; name="$name run";
        args=@("-Domain","{{domain}}","-Client","{{client}}"); timeout_seconds=$timeout;
        output_globs=$globs; expect_exit_zero=$expectZero; interactive=$interactive }
    $def = [ordered]@{ id=$id; name=$name; category=$cat; mandatory=$mand; demo=$true;
        description="SIMULATED $name for the demonstration session (no real AD, no network).";
        source=@{ type="manual"; notes="demo simulated tool" }; archive=$false; executable=$exe;
        interpreter="powershell"; default_context=$ctx; tasks=@($task) }
    ($def | ConvertTo-Json -Depth 6) | Set-Content -Encoding UTF8 "$Base\data\tools\$id.json"
}

# NOTE the trailing blank line: it keeps the generated script lines separated.
$pre = @'
Write-Output "[*] Connecting to domain controller..."
Start-Sleep -Milliseconds 900
Write-Output "[*] Enumerating directory objects..."
Start-Sleep -Milliseconds 700

'@

New-SimTool "demo-health" "Demo Health Check" "audit" $true "pc.ps1" "standard_user" @("*.html","*.xml") $false $false 120 ($pre + @'
"<html>Health check for $Domain (demo)</html>" | Out-File -Encoding UTF8 (Join-Path (Get-Location) "$Domain.html")
"<report domain='$Domain'/>" | Out-File -Encoding UTF8 (Join-Path (Get-Location) "ad_hc_$Domain.xml")
Write-Output "[+] Health-check report for $Domain written (demo score 45/100)"
exit 0
'@)

New-SimTool "demo-inventory" "Demo Inventory" "inventory" $true "ar.ps1" "standard_user" @("*.csv") $true $false 120 ($pre + @'
"SamAccountName,Domain,Enabled`nadministrator,$Domain,True`njdoe,$Domain,True" | Out-File -Encoding UTF8 (Join-Path (Get-Location) "Users_$Domain.csv")
Write-Output "[+] Inventory ($Client / $Domain): 2 users, 1 group, 1 computer"
exit 0
'@)

New-SimTool "demo-certs" "Demo Certificates" "adcs" $true "cf.ps1" "standard_user" @() $true $false 120 ($pre + @'
Write-Output "[*] CA: $Domain-DC01-CA"
Write-Output "[*] Template: User (enrolment open to all users)"
Write-Output "[+] AD CS enumeration complete for $Domain"
exit 0
'@)

New-SimTool "demo-assess" "Demo Assessment" "audit" $true "pk.ps1" "standard_user" @("*.csv") $false $true 120 ($pre + @'
"Indicator,Severity,Domain`nAdminSDHolder,Critical,$Domain" | Out-File -Encoding UTF8 (Join-Path (Get-Location) "Assessment_$Client.csv")
Write-Output "[+] Assessment complete for $Client ($Domain)"
exit 0
'@)

# Deliberately FAILS -> demonstrates error handling + continue-on-error.
New-SimTool "demo-collect" "Demo Collector" "audit" $true "sh.ps1" "standard_user" @("*.zip") $true $false 120 @'
Write-Output "[*] Starting collection (-c all) against $Domain..."
Start-Sleep -Milliseconds 800
Write-Output "[!] LDAP bind failed"
[Console]::Error.WriteLine("collection aborted: access denied")
exit 1
'@

# Optional SLOW tool (sleeps 60s, 5s timeout) -> demonstrates TIMEOUT and, if you
# press Ctrl+C while it runs, controlled interruption + Resume.
New-SimTool "demo-slow" "Slow Tool (timeout demo)" "audit" $false "slow.ps1" "standard_user" @("*.txt") $true $false 5 @'
Write-Output "[*] Long-running collection against $Domain (will exceed its 5s timeout)..."
Start-Sleep -Seconds 60
"done" | Out-File (Join-Path (Get-Location) 'out.txt')
exit 0
'@

# Profiles are preset tool selections; isolation comes from demo_mode (below),
# NOT from the profile's offline flag.
$profiles = @'
{ "profiles": [
  { "name":"Standard","description":"Demo: five simulated mandatory tools (the Demo Collector fails on purpose).","offline":false,
    "tools":["demo-health","demo-inventory","demo-certs","demo-assess","demo-collect"] },
  { "name":"Extended","description":"Demo + optional slow tool to show a timeout.","offline":false,
    "tools":["demo-health","demo-inventory","demo-certs","demo-assess","demo-collect","demo-slow"] },
  { "name":"Custom","description":"Start empty.","offline":false,"tools":[] }
] }
'@
Set-Content -Encoding UTF8 "$Base\data\profiles\profiles.json" $profiles

$esc = $Base -replace '\\','\\'
$config = @"
{ "tools_dir":"$esc\\tools", "cache_dir":"$esc\\cache",
  "default_output_root":"$esc\\campaigns", "offline_mode":true, "demo_mode":true,
  "default_timeout_secs":120, "protect_archives":true, "verbosity":"normal" }
"@
Set-Content -Encoding UTF8 "$Base\config\config.json" $config

Write-Host ""
Write-Host "=== ADMuster - DEMO MODE (simulated tools, no AD) ===" -ForegroundColor Cyan
Write-Host "Demo environment: $Base"
Write-Host ""
Write-Host "Suggested walkthrough:"
Write-Host "  - 4) Windows Defender check   (read-only)"
Write-Host "  - 3) Tool Manager             (all demo tools show as source 'manual')"
Write-Host "  - 1) New campaign -> profile 'Standard' -> review plan -> Dry-run, then run again and Run"
Write-Host "       (the Demo Collector fails on purpose; the campaign continues -> Progress 100%, Success 80%)"
Write-Host "  - For a TIMEOUT: pick profile 'Extended' (adds the slow tool). To see INTERRUPTION+RESUME,"
Write-Host "    press Ctrl+C while it runs, then menu 2) Resume."
Write-Host "  - Outputs, SHA256SUMS, archive and summary.md are written under: $Base\campaigns"
Write-Host ""
Write-Host "Launching... (Ctrl+C interrupts a running campaign; choose 6 to quit)" -ForegroundColor Green
Write-Host ""

& "$Base\admuster.exe"
