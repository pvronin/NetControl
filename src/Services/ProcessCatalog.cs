using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using NetControl.Models;

namespace NetControl.Services;

public sealed class ProcessCatalog
{
    public const string SystemProcessKey = "netcontrol://system-process";
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private readonly Dictionary<string, string> _displayNameCache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> CriticalExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe",
        "secure system", "memory compression"
    };

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint Size;
        public uint Usage;
        public uint ProcessId;
        public UIntPtr DefaultHeapId;
        public uint ModuleId;
        public uint Threads;
        public uint ParentProcessId;
        public int BasePriority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string ExecutableFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32FirstW(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll", EntryPoint = "Process32NextW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32NextW(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint processAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder imageName, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    public List<RunningProcess> GetRunningProcesses()
    {
        var parents = GetParentProcessMap();
        var result = new List<RunningProcess>();

        foreach (var process in Process.GetProcesses())
        {
            try
            {
                var pid = process.Id;
                var isKernelSystem = pid == 4;
                var path = isKernelSystem ? SystemProcessKey : TryGetProcessPath((uint)pid) ?? string.Empty;
                var imageName = isKernelSystem
                    ? "System"
                    : string.IsNullOrWhiteSpace(path) ? process.ProcessName : Path.GetFileName(path);
                var displayName = isKernelSystem
                    ? "System (PID 4)"
                    : string.IsNullOrWhiteSpace(path) ? process.ProcessName : GetCachedDisplayName(path);
                parents.TryGetValue((uint)pid, out var parentId);

                result.Add(new RunningProcess
                {
                    ProcessId = pid,
                    ParentProcessId = (int)parentId,
                    ImageName = imageName,
                    AppPath = path,
                    DisplayName = displayName,
                    IsCritical = IsCriticalProcess(imageName, path),
                    MemoryBytes = TryGetWorkingSet(process)
                });
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
            {
                // Processes can exit or become protected while the snapshot is collected.
            }
            finally
            {
                process.Dispose();
            }
        }

        // Render a real parent/child tree (depth-first), rather than sorting all
        // roots first and merely indenting by depth.
        var byPid = result.ToDictionary(p => p.ProcessId);
        var children = result
            .GroupBy(p => p.ParentProcessId)
            .ToDictionary(g => g.Key, g => g.OrderBy(p => p.DisplayName, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(p => p.ProcessId).ToList());
        var ordered = new List<RunningProcess>(result.Count);
        var visited = new HashSet<int>();

        void AddBranch(RunningProcess item, int depth)
        {
            if (!visited.Add(item.ProcessId))
                return;
            item.TreeDepth = Math.Min(depth, 20);
            ordered.Add(item);
            if (!children.TryGetValue(item.ProcessId, out var childItems))
                return;
            foreach (var child in childItems)
                AddBranch(child, depth + 1);
        }

        foreach (var item in result.Where(p => p.ParentProcessId <= 0 || !byPid.ContainsKey(p.ParentProcessId))
                     .OrderBy(p => p.DisplayName, StringComparer.CurrentCultureIgnoreCase)
                     .ThenBy(p => p.ProcessId))
            AddBranch(item, 0);

        // Include any orphaned/cyclic entries not reachable from a root.
        foreach (var item in result.OrderBy(p => p.ProcessId))
            AddBranch(item, 0);

        return ordered;
    }

    public List<RunningProcess> GetProcessTree(int rootProcessId)
    {
        var processes = GetRunningProcesses();
        var byPid = processes.ToDictionary(p => p.ProcessId);
        if (!byPid.TryGetValue(rootProcessId, out var root))
            return [];

        var children = processes.GroupBy(p => p.ParentProcessId)
            .ToDictionary(g => g.Key, g => g.ToList());
        var result = new List<RunningProcess>();
        var visited = new HashSet<int>();

        void Add(RunningProcess item)
        {
            if (!visited.Add(item.ProcessId))
                return;
            result.Add(item);
            if (!children.TryGetValue(item.ProcessId, out var childItems))
                return;
            foreach (var child in childItems)
                Add(child);
        }

        Add(root);
        return result;
    }

    public static string? TryGetProcessPath(uint processId)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, processId);
        if (handle == IntPtr.Zero)
            return null;

        try
        {
            var capacity = 32768u;
            var buffer = new StringBuilder((int)capacity);
            return QueryFullProcessImageName(handle, 0, buffer, ref capacity)
                ? buffer.ToString()
                : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static bool IsCriticalProcess(string imageName, string path)
    {
        if (CriticalExecutables.Contains(imageName))
            return true;

        // Do not allow persistent execution-deny rules against core Windows boot/logon files.
        if (string.IsNullOrWhiteSpace(path))
            return false;

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var normalized = Path.GetFullPath(path);
        if (!normalized.StartsWith(windows, StringComparison.OrdinalIgnoreCase))
            return false;

        return imageName.Equals("wininit.exe", StringComparison.OrdinalIgnoreCase)
            || imageName.Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase)
            || imageName.Equals("smss.exe", StringComparison.OrdinalIgnoreCase)
            || imageName.Equals("csrss.exe", StringComparison.OrdinalIgnoreCase)
            || imageName.Equals("services.exe", StringComparison.OrdinalIgnoreCase)
            || imageName.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static long TryGetWorkingSet(Process process)
    {
        try { return process.WorkingSet64; }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException) { return 0; }
    }

    private static Dictionary<uint, uint> GetParentProcessMap()
    {
        const uint snapshotFlags = 0x00000002; // TH32CS_SNAPPROCESS
        var result = new Dictionary<uint, uint>();
        var snapshot = CreateToolhelp32Snapshot(snapshotFlags, 0);
        if (snapshot == new IntPtr(-1))
            return result;

        try
        {
            var entry = new ProcessEntry32 { Size = (uint)Marshal.SizeOf<ProcessEntry32>() };
            if (Process32FirstW(snapshot, ref entry))
            {
                do
                {
                    result[entry.ProcessId] = entry.ParentProcessId;
                }
                while (Process32NextW(snapshot, ref entry));
            }
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return result;
    }

    private string GetCachedDisplayName(string path)
    {
        if (_displayNameCache.TryGetValue(path, out var cached))
            return cached;

        string displayName;
        try
        {
            var description = FileVersionInfo.GetVersionInfo(path).FileDescription;
            displayName = string.IsNullOrWhiteSpace(description)
                ? Path.GetFileNameWithoutExtension(path)
                : description.Trim();
        }
        catch
        {
            displayName = Path.GetFileNameWithoutExtension(path);
        }

        _displayNameCache[path] = displayName;
        return displayName;
    }
}
