using System.Diagnostics;
using System.Text;

namespace NetControl.Services;

/// <summary>Starts NetControl elevated at interactive logon while a persistent WinDivert rule exists.</summary>
public sealed class StartupTaskService
{
    private const string TaskName = "NetControl Network Engine";

    public Task EnableAsync(string executablePath) => RunAsync($@"
$ErrorActionPreference = 'Stop'
$taskName = {PsQuote(TaskName)}
$exe = {PsQuote(Path.GetFullPath(executablePath))}
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $exe -Argument '--background'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
");

    public Task DisableAsync() => RunAsync($@"
$ErrorActionPreference = 'Stop'
Unregister-ScheduledTask -TaskName {PsQuote(TaskName)} -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'NetControl Traffic Shaper' -Confirm:$false -ErrorAction SilentlyContinue
");

    private static string PsQuote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    private static async Task RunAsync(string script)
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
                ? "ثبت وظیفه شروع خودکار NetControl ناموفق بود."
                : detail.Trim());
        }
    }
}
