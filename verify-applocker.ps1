#requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$Path
)

$ErrorActionPreference = 'Stop'
Import-Module AppLocker -ErrorAction Stop

Write-Host 'Application Identity service:' -ForegroundColor Cyan
Get-Service -Name AppIDSvc | Format-Table Name, Status, StartType -AutoSize

Write-Host 'Testing the effective AppLocker policy for the selected executable...' -ForegroundColor Cyan
$effective = Join-Path $env:TEMP ('NetControl-Effective-' + [guid]::NewGuid().ToString('N') + '.xml')
try {
    $xml = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
    [System.IO.File]::WriteAllText($effective, [string]$xml, [System.Text.Encoding]::Unicode)
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    Test-AppLockerPolicy -XmlPolicy $effective -Path (Resolve-Path -LiteralPath $Path).Path -User $identity |
        Format-List FilePath, PolicyDecision, MatchingRule
} finally {
    Remove-Item -LiteralPath $effective -Force -ErrorAction SilentlyContinue
}
