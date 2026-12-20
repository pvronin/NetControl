#requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $env:ProgramData 'NetControl'
$appLockerBackup = Join-Path $stateDir 'applocker-before-netcontrol.xml'

Write-Host 'Removing NetControl Firewall rules...'
try {
    Import-Module NetSecurity -ErrorAction Stop
    Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like 'NetControl_Block_*' } |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
} catch {
    Write-Warning "Firewall cleanup failed: $($_.Exception.Message)"
}

Write-Host 'Removing legacy NetControl QoS rules...'
try {
    Import-Module NetQos -ErrorAction Stop
    Get-NetQosPolicy -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'NetControl_Upload_*' } |
        Remove-NetQosPolicy -Confirm:$false -ErrorAction SilentlyContinue
} catch {
    # NetQos is optional; this release uses WinDivert for both directions.
}

Write-Host 'Removing NetControl automatic-start task...'
try {
    Unregister-ScheduledTask -TaskName 'NetControl Network Engine' -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'NetControl Traffic Shaper' -Confirm:$false -ErrorAction SilentlyContinue
} catch {
    Write-Warning "Scheduled-task cleanup failed: $($_.Exception.Message)"
}

Write-Host 'Restoring the AppLocker policy saved before NetControl...'
try {
    Import-Module AppLocker -ErrorAction Stop
    if (Test-Path -LiteralPath $appLockerBackup) {
        $temp = Join-Path $env:TEMP ('NetControl-Cleanup-' + [guid]::NewGuid().ToString('N') + '.xml')
        try {
            Copy-Item -LiteralPath $appLockerBackup -Destination $temp -Force
            Set-AppLockerPolicy -XmlPolicy $temp -Replace -ErrorAction Stop
        } finally {
            Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        }
    } else {
        # If the backup is missing, remove only NetControl-named rules and do not
        # overwrite the rest of the user's local AppLocker policy.
        $raw = Get-AppLockerPolicy -Local -Xml -ErrorAction Stop
        [xml]$doc = [string]$raw
        $exe = $doc.DocumentElement.SelectSingleNode("RuleCollection[@Type='Exe']")
        if ($null -ne $exe) {
            @($exe.SelectNodes("FilePathRule[starts-with(@Name,'NetControl Deny ')]")) |
                ForEach-Object { [void]$exe.RemoveChild($_) }
            $defaultAllow = $exe.SelectSingleNode("FilePathRule[@Name='NetControl Default Allow All']")
            if ($null -ne $defaultAllow) { [void]$exe.RemoveChild($defaultAllow) }
            $remainingRules = @($exe.SelectNodes('FilePathRule'))
            if ($remainingRules.Count -eq 0) {
                # Without the original backup, an enabled EXE collection with no
                # allow rules could block every executable. Leave it unconfigured.
                $exe.SetAttribute('EnforcementMode', 'NotConfigured')
            }
            $temp = Join-Path $env:TEMP ('NetControl-Cleanup-' + [guid]::NewGuid().ToString('N') + '.xml')
            try {
                $doc.Save($temp)
                Set-AppLockerPolicy -XmlPolicy $temp -ErrorAction Stop
            } finally {
                Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
            }
        }
        Write-Warning 'No original AppLocker backup existed; only NetControl-named rules were removed.'
    }
} catch {
    Write-Warning "AppLocker cleanup failed: $($_.Exception.Message)"
    Write-Warning 'The backup files were kept. Do not delete them until the AppLocker policy has been restored.'
    exit 1
}

if (Test-Path -LiteralPath $stateDir) {
    Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host 'NetControl rules were removed. Restart Windows if you want the WinDivert driver to unload immediately.' -ForegroundColor Green
