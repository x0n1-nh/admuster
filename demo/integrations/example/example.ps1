# Example integration. It writes what this PowerShell is, as CSV. It starts
# nothing, uses no network and records no computer or user name.
param([Parameter(Mandatory = $true)][string]$OutDir)
$ErrorActionPreference = 'Stop'
try {
    [pscustomobject]@{
        PowerShell   = $PSVersionTable.PSVersion.ToString()
        Is64Bit      = [Environment]::Is64BitProcess
        CollectedUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    } | Export-Csv -LiteralPath (Join-Path $OutDir 'example.csv') -NoTypeInformation -Encoding UTF8
    Write-Output 'example.csv written'
    exit 0
} catch {
    [Console]::Error.WriteLine('example failed: ' + $_.Exception.Message)
    exit 1
}
