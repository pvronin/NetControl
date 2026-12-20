using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace NetControl.Services;

/// <summary>Per-executable network access rules using Windows Defender Firewall.</summary>
public sealed class WindowsNetworkPolicy
{
    public async Task SetBlockedAsync(string appPath, bool blocked)
    {
        if (!Path.IsPathFullyQualified(appPath) || !File.Exists(appPath))
            throw new ArgumentException("مسیر فایل اجرایی معتبر نیست.", nameof(appPath));

        var (inboundName, outboundName) = GetFirewallNames(appPath);
        var script = blocked
            ? $@"
Import-Module NetSecurity -ErrorAction Stop
$app = {PsQuote(Path.GetFullPath(appPath))}
$inName = {PsQuote(inboundName)}
$outName = {PsQuote(outboundName)}
if (-not (Get-NetFirewallRule -DisplayName $inName -ErrorAction SilentlyContinue)) {{
    New-NetFirewallRule -DisplayName $inName -Direction Inbound -Program $app -Action Block -Profile Any -Enabled True -ErrorAction Stop | Out-Null
}}
if (-not (Get-NetFirewallRule -DisplayName $outName -ErrorAction SilentlyContinue)) {{
    New-NetFirewallRule -DisplayName $outName -Direction Outbound -Program $app -Action Block -Profile Any -Enabled True -ErrorAction Stop | Out-Null
}}
"
            : $@"
Import-Module NetSecurity -ErrorAction Stop
$inName = {PsQuote(inboundName)}
$outName = {PsQuote(outboundName)}
Get-NetFirewallRule -DisplayName $inName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName $outName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
";

        await RunPowerShellAsync(script);
    }

    private static (string Inbound, string Outbound) GetFirewallNames(string appPath)
    {
        var normalized = Path.GetFullPath(appPath).Trim().ToUpperInvariant();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        var id = Convert.ToHexString(hash.AsSpan(0, 8));
        return ($"NetControl_Block_IN_{id}", $"NetControl_Block_OUT_{id}");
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
                ? "ویندوز نتوانست قانون Firewall را اعمال کند."
                : detail.Trim());
        }
    }
}
