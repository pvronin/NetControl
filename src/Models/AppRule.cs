namespace NetControl.Models;

public sealed class AppRule
{
    public string AppPath { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public long? DownloadLimitBytesPerSecond { get; set; }
    public long? UploadLimitBytesPerSecond { get; set; }
    public bool IsBlocked { get; set; }
    public bool IsExecutionBlocked { get; set; }
    public bool IsPinned { get; set; }
    public string? ExecutionRuleId { get; set; }
    // All executables captured from one selected process tree share this id.
    public string? ExecutionGroupId { get; set; }
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class AppRow
{
    public string DisplayName { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public int ParentProcessId { get; init; }
    public string DownloadLimitText { get; init; } = "بدون محدودیت";
    public string UploadLimitText { get; init; } = "بدون محدودیت";
    public string AccessText { get; init; } = "مجاز";
    public string ExecutionText { get; init; } = "مجاز";
    public long MemoryBytes { get; init; }
    public int TreeDepth { get; init; }
    public string MemoryText => MemoryBytes <= 0 ? "—" : MemoryBytes >= 1024L * 1024 * 1024 ? $"{MemoryBytes / (1024d * 1024 * 1024):0.##} GB" : $"{MemoryBytes / (1024d * 1024):N0} MB";
    public string AppPath { get; init; } = string.Empty;
    public bool IsRunning => ProcessId > 0;
    public bool IsCritical { get; init; }
    public bool IsPathAvailable => !string.IsNullOrWhiteSpace(AppPath);
}

public sealed class RunningProcess
{
    public int ProcessId { get; init; }
    public int ParentProcessId { get; init; }
    public string ImageName { get; init; } = string.Empty;
    public string AppPath { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public int TreeDepth { get; set; }
    public long MemoryBytes { get; init; }
    public bool IsCritical { get; init; }
}

public sealed record TrafficLimit(long? DownloadBytesPerSecond, long? UploadBytesPerSecond);
