# Example integration. It reads the root entry (RootDSE) of the directory named by
# -Server and writes it as CSV: one anonymous LDAP read, no credentials, no other
# server, nothing changed.
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName System.DirectoryServices.Protocols
    $target = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($Server, 389)
    $link = New-Object System.DirectoryServices.Protocols.LdapConnection($target)
    $link.AuthType = [System.DirectoryServices.Protocols.AuthType]::Anonymous
    $link.Timeout = [TimeSpan]::FromSeconds(15)
    $link.SessionOptions.ProtocolVersion = 3
    $link.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
    [string[]]$names = 'defaultNamingContext', 'rootDomainNamingContext', 'dnsHostName',
        'domainFunctionality', 'forestFunctionality', 'domainControllerFunctionality'
    $ask = New-Object System.DirectoryServices.Protocols.SearchRequest(
        '', '(objectClass=*)', [System.DirectoryServices.Protocols.SearchScope]::Base, $names)
    $link.Bind()
    $answer = $link.SendRequest($ask)
    if ($answer.Entries.Count -ne 1) { throw 'the server returned no root entry' }
    $entry = $answer.Entries[0]
    $rows = foreach ($name in $names) {
        $value = ''
        if ($entry.Attributes.Contains($name)) { $value = ($entry.Attributes[$name].GetValues([string]) -join ';') }
        [pscustomobject]@{ Attribute = $name; Value = $value }
    }
    $rows | Export-Csv -LiteralPath (Join-Path $OutDir 'rootdse.csv') -NoTypeInformation -Encoding UTF8
    Write-Output ('rootdse.csv written, ' + @($rows).Count + ' attributes')
    exit 0
} catch {
    [Console]::Error.WriteLine('rootdse failed: ' + $_.Exception.Message)
    exit 1
} finally {
    if ($link) { $link.Dispose() }
}
