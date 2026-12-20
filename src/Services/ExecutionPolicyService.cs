using System.Diagnostics;
using System.Text;

namespace NetControl.Services;

/// <summary>
/// Persistent EXE blocking through Windows AppLocker. The original local
/// AppLocker policy is backed up before the first NetControl rule and restored
/// when the final rule is removed. AppIDSvc is configured for automatic start
/// because AppLocker is not enforced while that service is stopped.
/// </summary>
public sealed class ExecutionPolicyService
{
    private readonly string _stateDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetControl");

    private string PolicyBackupPath => Path.Combine(_stateDirectory, "applocker-before-netcontrol.xml");

    public async Task EnsureEnforcementServiceAsync()
    {
        var script = $$"""
        $ErrorActionPreference = 'Stop'
        & "$env:SystemRoot\System32\sc.exe" config AppIDSvc start= auto | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'Windows نتوانست سرویس Application Identity را برای شروع خودکار تنظیم کند.'
        }
        $service = Get-Service -Name AppIDSvc -ErrorAction Stop
        if ($service.Status -ne 'Running') {
            Start-Service -Name AppIDSvc -ErrorAction Stop
            $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
        }
        if ((Get-Service -Name AppIDSvc).Status -ne 'Running') {
            throw 'سرویس Application Identity در حال اجرا نیست؛ قوانین AppLocker اعمال نمی‌شوند.'
        }
        """;
        await RunPowerShellAsync(script);
    }

    public async Task BlockExecutablesAsync(IEnumerable<(string Path, string RuleId)> entries)
    {
        var targets = entries
            .Select(x => (Path: Path.GetFullPath(x.Path), Id: Guid.Parse(x.RuleId)))
            .GroupBy(x => x.Path, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
        if (targets.Count == 0)
            throw new ArgumentException("هیچ فایل اجرایی برای مسدودسازی انتخاب نشده است.", nameof(entries));

        foreach (var target in targets)
            ValidatePath(target.Path);

        Directory.CreateDirectory(_stateDirectory);
        var targetsPs = string.Join(Environment.NewLine, targets.Select(t =>
            "    @{ Path = " + PsQuote(t.Path) + "; Id = "
            + PsQuote("{" + t.Id.ToString("D") + "}") + " }"));

        var script = $$"""
        $ErrorActionPreference = 'Stop'
        $backupPath = {{PsQuote(PolicyBackupPath)}}
        $targets = @(
        {{targetsPs}}
        )

        Import-Module AppLocker -ErrorAction Stop
        $raw = Get-AppLockerPolicy -Local -Xml -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace([string]$raw)) {
            $raw = '<AppLockerPolicy Version="1"></AppLockerPolicy>'
        }
        if (-not (Test-Path -LiteralPath $backupPath)) {
            # Preserve the exact existing local policy. Do not reconfigure AppIDSvc:
            # modern Windows may protect its service configuration from Set-Service.
            [System.IO.File]::WriteAllText($backupPath, [string]$raw, [System.Text.Encoding]::Unicode)
        }

        [xml]$doc = [string]$raw
        $root = $doc.DocumentElement
        $exe = $root.SelectSingleNode("RuleCollection[@Type='Exe']")
        if ($null -eq $exe) {
            $exe = $doc.CreateElement('RuleCollection')
            $exe.SetAttribute('Type', 'Exe')
            $exe.SetAttribute('EnforcementMode', 'Enabled')
            [void]$root.AppendChild($exe)
        }

        # Do not silently turn an existing AuditOnly policy into enforcement.
        $existingRules = @($exe.ChildNodes | Where-Object {
            $_.NodeType -eq [System.Xml.XmlNodeType]::Element -and $_.LocalName -ne 'RuleCollectionExtensions'
        })
        $enforcementMode = $exe.GetAttribute('EnforcementMode')
        if ($enforcementMode -eq 'AuditOnly') {
            throw 'سیاست AppLocker موجود در حالت AuditOnly است. برای جلوگیری از تغییر ناخواسته سیاست امنیتی، ابتدا باید وضعیت آن را جداگانه بررسی کنی.'
        }
        if ($existingRules.Count -gt 0 -and $enforcementMode -ne 'Enabled') {
            throw 'برای Exe از قبل قانون AppLocker وجود دارد اما حالت Enforcement آن Enabled نیست. برای جلوگیری از فعال‌شدن ناخواسته قوانین موجود، ابتدا سیاست فعلی را جداگانه بررسی کن.'
        }

        # On a clean machine, create a default allow-all rule and then add targeted
        # deny rules. AppLocker deny rules take precedence over allow rules.
        if ($existingRules.Count -eq 0) {
            $allow = $doc.CreateElement('FilePathRule')
            $allow.SetAttribute('Id', ('{' + [guid]::NewGuid().ToString('D') + '}'))
            $allow.SetAttribute('Name', 'NetControl Default Allow All')
            $allow.SetAttribute('Description', 'Keeps existing executable behavior unchanged except for explicit NetControl deny rules.')
            $allow.SetAttribute('UserOrGroupSid', 'S-1-1-0')
            $allow.SetAttribute('Action', 'Allow')
            $conditions = $doc.CreateElement('Conditions')
            $condition = $doc.CreateElement('FilePathCondition')
            $condition.SetAttribute('Path', '*')
            [void]$conditions.AppendChild($condition)
            [void]$allow.AppendChild($conditions)
            [void]$exe.AppendChild($allow)
            $exe.SetAttribute('EnforcementMode', 'Enabled')
        }

        foreach ($target in $targets) {
            $ruleId = [string]$target.Id
            $appPath = [string]$target.Path
            $old = $exe.SelectSingleNode("FilePathRule[@Id='$ruleId']")
            if ($null -ne $old) { [void]$exe.RemoveChild($old) }

            $deny = $doc.CreateElement('FilePathRule')
            $deny.SetAttribute('Id', $ruleId)
            $deny.SetAttribute('Name', "NetControl Deny $ruleId")
            $deny.SetAttribute('Description', 'Blocks this executable until its NetControl execution rule is removed.')
            $deny.SetAttribute('UserOrGroupSid', 'S-1-1-0')
            $deny.SetAttribute('Action', 'Deny')
            $conditions = $doc.CreateElement('Conditions')
            $condition = $doc.CreateElement('FilePathCondition')
            $condition.SetAttribute('Path', $appPath)
            [void]$conditions.AppendChild($condition)
            [void]$deny.AppendChild($conditions)
            [void]$exe.AppendChild($deny)
        }

        # When the EXE collection is enforced, packaged apps need an explicit
        # allow rule too. Otherwise Windows can block Store/MSIX apps by default.
        # Preserve any existing Appx policy; add a safe default only if it has no rules.
        $appx = $root.SelectSingleNode("RuleCollection[@Type='Appx']")
        if ($null -eq $appx) {
            $appx = $doc.CreateElement('RuleCollection')
            $appx.SetAttribute('Type', 'Appx')
            $appx.SetAttribute('EnforcementMode', 'Enabled')
            [void]$root.AppendChild($appx)
        }
        $appxRules = @($appx.ChildNodes | Where-Object {
            $_.NodeType -eq [System.Xml.XmlNodeType]::Element -and $_.LocalName -ne 'RuleCollectionExtensions'
        })
        if ($appxRules.Count -eq 0 -and $appx.GetAttribute('EnforcementMode') -ne 'AuditOnly') {
            $appx.SetAttribute('EnforcementMode', 'Enabled')
            $packageAllow = $doc.CreateElement('FilePublisherRule')
            $packageAllow.SetAttribute('Id', ('{' + [guid]::NewGuid().ToString('D') + '}'))
            $packageAllow.SetAttribute('Name', 'NetControl Default Allow Signed Packaged Apps')
            $packageAllow.SetAttribute('Description', 'Keeps signed packaged apps available while NetControl applies selected EXE deny rules.')
            $packageAllow.SetAttribute('UserOrGroupSid', 'S-1-1-0')
            $packageAllow.SetAttribute('Action', 'Allow')
            $packageConditions = $doc.CreateElement('Conditions')
            $publisher = $doc.CreateElement('FilePublisherCondition')
            $publisher.SetAttribute('PublisherName', '*')
            $publisher.SetAttribute('ProductName', '*')
            $publisher.SetAttribute('BinaryName', '*')
            $version = $doc.CreateElement('BinaryVersionRange')
            $version.SetAttribute('LowSection', '0.0.0.0')
            $version.SetAttribute('HighSection', '*')
            [void]$publisher.AppendChild($version)
            [void]$packageConditions.AppendChild($publisher)
            [void]$packageAllow.AppendChild($packageConditions)
            [void]$appx.AppendChild($packageAllow)
        }

        # Services enforcement extends EXE rules to non-user/SYSTEM service processes.
        # Windows system code remains exempt to avoid destabilizing the operating system.
        $extensions = $exe.SelectSingleNode('RuleCollectionExtensions')
        if ($null -eq $extensions) {
            $extensions = $doc.CreateElement('RuleCollectionExtensions')
            [void]$exe.AppendChild($extensions)
        }
        $threshold = $extensions.SelectSingleNode('ThresholdExtensions')
        if ($null -eq $threshold) {
            $threshold = $doc.CreateElement('ThresholdExtensions')
            [void]$extensions.AppendChild($threshold)
        }
        $services = $threshold.SelectSingleNode('Services')
        if ($null -eq $services) {
            $services = $doc.CreateElement('Services')
            [void]$threshold.AppendChild($services)
        }
        $services.SetAttribute('EnforcementMode', 'Enabled')
        $redstone = $extensions.SelectSingleNode('RedstoneExtensions')
        if ($null -eq $redstone) {
            $redstone = $doc.CreateElement('RedstoneExtensions')
            [void]$extensions.AppendChild($redstone)
        }
        $systemApps = $redstone.SelectSingleNode('SystemApps')
        if ($null -eq $systemApps) {
            $systemApps = $doc.CreateElement('SystemApps')
            [void]$redstone.AppendChild($systemApps)
        }
        $systemApps.SetAttribute('Allow', 'Enabled')

        # AppLocker cannot enforce anything while Application Identity is stopped.
        # Microsoft documents sc.exe config as the supported way to set this
        # protected service to Automatic on current Windows versions. Do not use
        # Set-Service here: it can fail while attempting to change the protected
        # service description (the error reported by the user).
        & "$env:SystemRoot\System32\sc.exe" config AppIDSvc start= auto | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'Windows نتوانست سرویس Application Identity را برای شروع خودکار تنظیم کند. PowerShell را با Administrator اجرا کن و وضعیت AppIDSvc را بررسی کن.'
        }
        $appId = Get-Service -Name AppIDSvc -ErrorAction Stop
        if ($appId.Status -ne 'Running') {
            Start-Service -Name AppIDSvc -ErrorAction Stop
            $appId.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
        }
        if ((Get-Service -Name AppIDSvc).Status -ne 'Running') {
            throw 'سرویس Application Identity اجرا نشد؛ سیاست جلوگیری از اجرا اعمال نشده است.'
        }

        $temp = Join-Path $env:TEMP ('NetControl-AppLocker-' + [guid]::NewGuid().ToString('N') + '.xml')
        $rollbackTemp = Join-Path $env:TEMP ('NetControl-AppLocker-Rollback-' + [guid]::NewGuid().ToString('N') + '.xml')
        $effectiveTemp = Join-Path $env:TEMP ('NetControl-AppLocker-Effective-' + [guid]::NewGuid().ToString('N') + '.xml')
        $policyApplied = $false
        try {
            $doc.Save($temp)
            Set-AppLockerPolicy -XmlPolicy $temp -ErrorAction Stop
            $policyApplied = $true

            # Verify the effective policy before NetControl reports success or
            # stores the rules locally. This prevents a false "blocked" status.
            $effectiveXml = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
            [System.IO.File]::WriteAllText($effectiveTemp, [string]$effectiveXml, [System.Text.Encoding]::Unicode)
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            $paths = @($targets | ForEach-Object { [string]$_.Path })
            $decisions = @(Test-AppLockerPolicy -XmlPolicy $effectiveTemp -Path $paths -User $identity -ErrorAction Stop)
            foreach ($target in $targets) {
                $decision = $decisions | Where-Object {
                    [string]$_.FilePath -ieq [string]$target.Path
                } | Select-Object -First 1
                if ($null -eq $decision -or [string]$decision.PolicyDecision -ne 'Denied') {
                    $actual = if ($null -eq $decision) { 'Unknown' } else { [string]$decision.PolicyDecision }
                    throw "AppLocker policy was written but verification did not return Denied for '$($target.Path)' (result: $actual). NetControl did not mark this executable as blocked."
                }
            }
        } catch {
            if ($policyApplied) {
                try {
                    # Roll back this attempt to the exact local policy read above.
                    [System.IO.File]::WriteAllText($rollbackTemp, [string]$raw, [System.Text.Encoding]::Unicode)
                    Set-AppLockerPolicy -XmlPolicy $rollbackTemp -ErrorAction Stop
                } catch {
                    throw "AppLocker verification failed and automatic rollback also failed. Keep the NetControl backup at '$backupPath'. Original error: $($_.Exception.Message)"
                }
            }
            throw
        } finally {
            Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $rollbackTemp -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $effectiveTemp -Force -ErrorAction SilentlyContinue
        }
        """;

        await RunPowerShellAsync(script);
    }

    public Task BlockExecutableAsync(string appPath, string ruleId) =>
        BlockExecutablesAsync([(appPath, ruleId)]);

    public async Task UnblockExecutablesAsync(IEnumerable<string> ruleIds)
    {
        var ids = ruleIds.Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => Guid.Parse(id))
            .Distinct()
            .ToList();
        if (ids.Count == 0)
            throw new ArgumentException("شناسه قانون AppLocker معتبر نیست.", nameof(ruleIds));

        var idsPs = string.Join(",", ids.Select(id => PsQuote("{" + id.ToString("D") + "}")));
        var script = $$"""
        $ErrorActionPreference = 'Stop'
        $backupPath = {{PsQuote(PolicyBackupPath)}}
        $ruleIds = @({{idsPs}})
        Import-Module AppLocker -ErrorAction Stop
        if (-not (Test-Path -LiteralPath $backupPath)) {
            throw 'فایل پشتیبان سیاست AppLocker پیدا نشد؛ برای جلوگیری از تغییر سیاست‌های دیگر، قانون حذف نشد.'
        }
        $raw = Get-AppLockerPolicy -Local -Xml -ErrorAction Stop
        [xml]$doc = [string]$raw
        $exe = $doc.DocumentElement.SelectSingleNode("RuleCollection[@Type='Exe']")
        if ($null -ne $exe) {
            foreach ($ruleId in $ruleIds) {
                $rule = $exe.SelectSingleNode("FilePathRule[@Id='$ruleId']")
                if ($null -ne $rule) { [void]$exe.RemoveChild($rule) }
            }
        }
        $remaining = @($doc.SelectNodes("//RuleCollection[@Type='Exe']/FilePathRule[starts-with(@Name,'NetControl Deny ')]"))
        if ($remaining.Count -eq 0) {
            # Restore the exact local policy that existed before NetControl's first block.
            $backup = [System.IO.File]::ReadAllText($backupPath, [System.Text.Encoding]::Unicode)
            $temp = Join-Path $env:TEMP ('NetControl-AppLocker-Restore-' + [guid]::NewGuid().ToString('N') + '.xml')
            try {
                [System.IO.File]::WriteAllText($temp, $backup, [System.Text.Encoding]::Unicode)
                Set-AppLockerPolicy -XmlPolicy $temp -Replace -ErrorAction Stop
            } finally {
                Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
            }

            Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
        } else {
            $temp = Join-Path $env:TEMP ('NetControl-AppLocker-' + [guid]::NewGuid().ToString('N') + '.xml')
            try {
                $doc.Save($temp)
                Set-AppLockerPolicy -XmlPolicy $temp -ErrorAction Stop
            } finally {
                Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
            }
        }
        """;

        await RunPowerShellAsync(script);
    }

    public Task UnblockExecutableAsync(string ruleId) => UnblockExecutablesAsync([ruleId]);

    private static void ValidatePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || !File.Exists(path))
            throw new ArgumentException("مسیر فایل اجرایی معتبر نیست یا فایل وجود ندارد.", nameof(path));
    }

    private static string PsQuote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    private static async Task RunPowerShellAsync(string script)
    {
        var wrapped = "$ErrorActionPreference='Stop'\ntry {\n" + script + "\nexit 0\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }";
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped));
        var startInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
            throw new InvalidOperationException("PowerShell اجرا نشد.");

        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var stdout = await stdoutTask;
        var stderr = await stderrTask;

        if (process.ExitCode != 0)
        {
            var detail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(detail)
                ? "ویندوز نتوانست سیاست AppLocker را اعمال کند."
                : detail.Trim());
        }
    }
}
