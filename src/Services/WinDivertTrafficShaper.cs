using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using NetControl.Models;

namespace NetControl.Services;

/// <summary>
/// Per-process upload/download shaping using WinDivert FLOW events to resolve
/// process IDs and NETWORK packets to delay/re-inject traffic.
/// Requires the official x64 WinDivert.dll and WinDivert64.sys next to the app.
/// </summary>
public sealed class WinDivertTrafficShaper : IAsyncDisposable
{
    private const uint NetworkLayer = 0;
    private const uint FlowLayer = 2;
    private const ulong FlagSniff = 1;
    private const ulong FlagReceiveOnly = 4;
    private const uint ShutdownReceive = 1;
    private const int AddressSize = 80;
    private const int MaxPacketSize = 65535;
    private const long MaxQueuedBytes = 32L * 1024 * 1024;

    private readonly ConcurrentDictionary<string, TrafficLimit> _limits = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<FlowKey, FlowOwner> _flows = new();
    private readonly Dictionary<RateKey, long> _nextDue = new();
    private readonly object _rateLock = new();
    private readonly PriorityQueue<QueuedPacket, long> _pendingPackets = new();
    private readonly object _queueLock = new();
    private readonly AutoResetEvent _queueSignal = new(false);
    private long _queuedBytes;
    private long _droppedPackets;
    private long _failedSends;
    private long _matchedPackets;
    private long _limitedPackets;
    private long _unmatchedPackets;

    private IntPtr _flowHandle = IntPtr.Zero;
    private IntPtr _networkHandle = IntPtr.Zero;
    private Task? _flowTask;
    private Task? _networkTask;
    private Task? _schedulerTask;
    private volatile bool _stopping;
    private volatile bool _running;
    private volatile bool _systemBlocked;
    private int _packetsSinceCleanup;

    public bool IsRunning => _running && LastError is null;
    public string? LastError { get; private set; }
    public long DroppedPackets => Interlocked.Read(ref _droppedPackets);
    public long FailedSends => Interlocked.Read(ref _failedSends);
    public long MatchedPackets => Interlocked.Read(ref _matchedPackets);
    public long LimitedPackets => Interlocked.Read(ref _limitedPackets);
    public long UnmatchedPackets => Interlocked.Read(ref _unmatchedPackets);

    public static bool NativeFilesAvailable
    {
        get
        {
            var basePath = AppContext.BaseDirectory;
            return File.Exists(Path.Combine(basePath, "WinDivert.dll"))
                && File.Exists(Path.Combine(basePath, "WinDivert64.sys"));
        }
    }

    public async Task SetLimitsAsync(string appPath, TrafficLimit limit)
    {
        if (!Path.IsPathFullyQualified(appPath) || !File.Exists(appPath))
            throw new ArgumentException("مسیر فایل اجرایی معتبر نیست.", nameof(appPath));
        if (limit.DownloadBytesPerSecond is < 0 || limit.UploadBytesPerSecond is < 0)
            throw new ArgumentOutOfRangeException(nameof(limit), "سرعت نمی‌تواند منفی باشد.");
        var normalized = Path.GetFullPath(appPath);
        // Treat both null and zero as unlimited, matching the UI and README.
        var normalizedLimit = new TrafficLimit(
            limit.DownloadBytesPerSecond is > 0 ? limit.DownloadBytesPerSecond : null,
            limit.UploadBytesPerSecond is > 0 ? limit.UploadBytesPerSecond : null);
        if (normalizedLimit.DownloadBytesPerSecond is null && normalizedLimit.UploadBytesPerSecond is null)
        {
            await RemoveLimitsAsync(normalized);
            return;
        }
        if (LastError is not null)
            throw new InvalidOperationException("موتور محدودسازی سرعت در همین نشست با خطا متوقف شده است. NetControl را ببند و دوباره اجرا کن. جزئیات: " + LastError);

        if (!NativeFilesAvailable)
        {
            throw new FileNotFoundException(
                "موتور محدودسازی دانلود/آپلود نصب نشده است. فایل WinDivert.dll و WinDivert64.sys را از بسته رسمی WinDivert 2.2.2-A در پوشه کنار NetControl.exe قرار بده.");
        }

        var hadPrevious = _limits.TryGetValue(normalized, out var previousLimit);
        _limits[normalized] = normalizedLimit;
        if (!_running)
        {
            try
            {
                StartEngine();
            }
            catch
            {
                if (hadPrevious && previousLimit is not null)
                    _limits[normalized] = previousLimit;
                else
                    _limits.TryRemove(normalized, out _);
                throw;
            }
        }
    }

    public Task SetSystemBlockedAsync(bool blocked)
    {
        if (blocked)
        {
            if (!NativeFilesAvailable)
                throw new FileNotFoundException("برای کنترل اینترنت پردازش System (PID 4)، فایل‌های WinDivert.dll و WinDivert64.sys باید کنار NetControl.exe باشند.");
            if (LastError is not null)
                throw new InvalidOperationException("موتور شبکه در همین نشست با خطا متوقف شده است. NetControl را ببند و دوباره اجرا کن. جزئیات: " + LastError);
            var wasBlocked = _systemBlocked;
            _systemBlocked = true;
            if (!_running)
            {
                try
                {
                    StartEngine();
                }
                catch
                {
                    _systemBlocked = wasBlocked;
                    throw;
                }
            }
            return Task.CompletedTask;
        }

        _systemBlocked = false;
        return StopWhenUnusedAsync();
    }

    public async Task RemoveLimitsAsync(string appPath)
    {
        var normalized = Path.GetFullPath(appPath);
        _limits.TryRemove(normalized, out _);
        FlushQueuedPacketsForApp(normalized);
        lock (_rateLock)
        {
            foreach (var key in _nextDue.Keys.Where(k => PathEquals(k.AppPath, normalized)).ToList())
                _nextDue.Remove(key);
        }
        await StopWhenUnusedAsync();
    }

    private void FlushQueuedPacketsForApp(string appPath)
    {
        var now = Stopwatch.GetTimestamp();
        lock (_queueLock)
        {
            var items = new List<(QueuedPacket Packet, long Due)>();
            while (_pendingPackets.TryDequeue(out var packet, out var due))
                items.Add((packet, due));

            foreach (var item in items)
                _pendingPackets.Enqueue(item.Packet,
                    PathEquals(item.Packet.AppPath, appPath) ? now : item.Due);
        }
        _queueSignal.Set();
    }

    private static bool PathEquals(string left, string right) =>
        string.Equals(left, right, StringComparison.OrdinalIgnoreCase);

    private void StartEngine()
    {
        if (_running)
            return;

        _stopping = false;
        LastError = null;
        try
        {
            // Open FLOW first so new connections are associated with their PIDs.
            _flowHandle = WinDivertOpen("true", FlowLayer, 0, FlagSniff | FlagReceiveOnly);
            if (_flowHandle == IntPtr.Zero || _flowHandle == new IntPtr(-1))
                throw CreateNativeException("بازکردن جریان‌های شبکه");

            _networkHandle = WinDivertOpen("!impostor and (ip or ipv6)", NetworkLayer, 0, 0);
            if (_networkHandle == IntPtr.Zero || _networkHandle == new IntPtr(-1))
                throw CreateNativeException("بازکردن بسته‌های شبکه");

            _running = true;
            _flowTask = Task.Run(FlowReceiveLoop);
            _networkTask = Task.Run(NetworkReceiveLoop);
            _schedulerTask = Task.Run(SendSchedulerLoop);
        }
        catch
        {
            CloseHandles();
            _running = false;
            throw;
        }
    }

    private async Task StopWhenUnusedAsync()
    {
        if (_limits.Count != 0 || _systemBlocked || !_running)
            return;

        _stopping = true;
        try
        {
            if (_flowHandle != IntPtr.Zero)
                WinDivertShutdown(_flowHandle, ShutdownReceive);
            if (_networkHandle != IntPtr.Zero)
                WinDivertShutdown(_networkHandle, ShutdownReceive);
            _queueSignal.Set();

            var tasks = new[] { _flowTask, _networkTask, _schedulerTask }
                .Where(t => t is not null)
                .Cast<Task>()
                .ToArray();
            if (tasks.Length > 0)
                await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (TimeoutException)
        {
            // Handles are still closed below; all queued packets are flushed by the scheduler.
        }
        finally
        {
            CloseHandles();
            _running = false;
            _stopping = false;
            _flows.Clear();
            lock (_rateLock) _nextDue.Clear();
            lock (_queueLock) _queuedBytes = 0;
        }
    }

    private void FlowReceiveLoop()
    {
        var address = Marshal.AllocHGlobal(AddressSize);
        try
        {
            while (true)
            {
                if (!WinDivertRecv(_flowHandle, null, 0, out _, address))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (_stopping || error == 232 || error == 995) // no data / operation aborted
                        break;
                    SignalEngineFailure($"دریافت رویدادهای اتصال شبکه ناموفق شد (کد {error}).");
                    break;
                }

                var flags = unchecked((ulong)Marshal.ReadInt64(address, 8));
                var eventId = (byte)((flags >> 8) & 0xFF);
                var flow = ReadFlowKey(address);
                if (flow is null)
                    continue;

                if (eventId == 2) // FLOW_DELETED
                {
                    _flows.TryRemove(flow.Value.Key, out _);
                    _flows.TryRemove(Reverse(flow.Value.Key), out _);
                    continue;
                }

                var pid = unchecked((int)Marshal.ReadInt32(address, 32));
                var path = pid == 4
                    ? ProcessCatalog.SystemProcessKey
                    : ProcessCatalog.TryGetProcessPath(unchecked((uint)pid));
                if (pid > 0 && !string.IsNullOrWhiteSpace(path))
                {
                    var owner = new FlowOwner(pid, path == ProcessCatalog.SystemProcessKey ? path : Path.GetFullPath(path));
                    // Keep both tuple orientations. This avoids depending on packet direction
                    // conventions when matching inbound/outbound NETWORK packets to FLOW data.
                    _flows[flow.Value.Key] = owner;
                    _flows[Reverse(flow.Value.Key)] = owner;
                }
            }
        }
        catch (Exception ex)
        {
            SignalEngineFailure("خطا در ردیابی اتصال‌های برنامه‌ها: " + ex.Message);
            Debug.WriteLine("NetControl FLOW loop: " + ex);
        }
        finally
        {
            Marshal.FreeHGlobal(address);
        }
    }

    private void NetworkReceiveLoop()
    {
        var address = Marshal.AllocHGlobal(AddressSize);
        var packetBuffer = new byte[MaxPacketSize];
        try
        {
            while (true)
            {
                if (!WinDivertRecv(_networkHandle, packetBuffer, MaxPacketSize, out var received, address))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (_stopping || error == 232 || error == 995)
                        break;
                    SignalEngineFailure($"دریافت بسته‌های شبکه ناموفق شد (کد {error}).");
                    break;
                }

                var length = checked((int)received);
                if (length <= 0)
                    continue;

                var packet = new byte[length];
                Buffer.BlockCopy(packetBuffer, 0, packet, 0, length);
                var addressBytes = new byte[AddressSize];
                Marshal.Copy(address, addressBytes, 0, AddressSize);

                var packetFlags = BitConverter.ToUInt64(addressBytes, 8);
                var outbound = (packetFlags & (1UL << 17)) != 0;
                if (TryGetPacketFlow(packet, out var flowKey)
                    && _flows.TryGetValue(flowKey, out var owner))
                {
                    Interlocked.Increment(ref _matchedPackets);
                    // PID 4 (System) has no user-mode EXE path, so its flow is
                    // handled as a special target instead of a normal Firewall app rule.
                    if (_systemBlocked && owner.AppPath == ProcessCatalog.SystemProcessKey)
                        continue; // Deliberately drop packets owned by System.

                    if (_limits.TryGetValue(owner.AppPath, out var rule))
                    {
                        var rate = outbound ? rule.UploadBytesPerSecond : rule.DownloadBytesPerSecond;
                        if (rate is > 0)
                        {
                            Interlocked.Increment(ref _limitedPackets);
                            var due = GetDueTime(owner.AppPath, outbound, length, rate.Value);
                            QueuePacket(new QueuedPacket(packet, length, addressBytes, owner.AppPath), due);
                        }
                        else
                        {
                            SendPacket(packet, length, addressBytes);
                        }
                    }
                    else
                    {
                        SendPacket(packet, length, addressBytes);
                    }
                }
                else
                {
                    // No process mapping/rule applies: re-inject immediately.
                    Interlocked.Increment(ref _unmatchedPackets);
                    SendPacket(packet, length, addressBytes);
                }

                if (++_packetsSinceCleanup >= 20000)
                    CleanupOldFlows();
            }
        }
        catch (Exception ex)
        {
            SignalEngineFailure("خطا در کنترل بسته‌های شبکه: " + ex.Message);
            Debug.WriteLine("NetControl NETWORK loop: " + ex);
        }
        finally
        {
            Marshal.FreeHGlobal(address);
        }
    }

    private void SendSchedulerLoop()
    {
        while (true)
        {
            QueuedPacket? ready = null;
            var waitMilliseconds = Timeout.Infinite;

            lock (_queueLock)
            {
                if (_pendingPackets.Count > 0)
                {
                    _pendingPackets.TryPeek(out _, out var due);
                    var now = Stopwatch.GetTimestamp();
                    if (_stopping || due <= now)
                    {
                        _pendingPackets.TryDequeue(out var packet, out _);
                        ready = packet;
                        if (ready is not null)
                            _queuedBytes = Math.Max(0, _queuedBytes - ready.Length);
                    }
                    else
                    {
                        var remainingTicks = due - now;
                        waitMilliseconds = Math.Max(1, (int)Math.Min(1000,
                            Math.Ceiling(remainingTicks * 1000d / Stopwatch.Frequency)));
                    }
                }
                else if (_stopping)
                {
                    return;
                }
            }

            if (ready is not null)
            {
                SendPacket(ready.Buffer, ready.Length, ready.Address);
                continue;
            }

            _queueSignal.WaitOne(waitMilliseconds);
        }
    }

    private long GetDueTime(string appPath, bool outbound, int packetLength, long bytesPerSecond)
    {
        // Share a single rate budget across all processes launched from the same EXE.
        var key = new RateKey(appPath, outbound);
        var now = Stopwatch.GetTimestamp();
        lock (_rateLock)
        {
            if (!_nextDue.TryGetValue(key, out var next))
                next = now;
            var due = Math.Max(now, next);
            var duration = Math.Max(1L, (long)Math.Ceiling(packetLength / (double)bytesPerSecond * Stopwatch.Frequency));
            _nextDue[key] = due + duration;
            return due;
        }
    }

    private void QueuePacket(QueuedPacket packet, long due)
    {
        lock (_queueLock)
        {
            // Bound memory use when a very low cap is applied to a high-speed flow.
            // A dropped TCP packet is retransmitted by TCP; UDP may lose the packet.
            if (_queuedBytes + packet.Length > MaxQueuedBytes)
            {
                Interlocked.Increment(ref _droppedPackets);
                return;
            }

            _queuedBytes += packet.Length;
            _pendingPackets.Enqueue(packet, due);
        }
        _queueSignal.Set();
    }

    private void SendPacket(byte[] packet, int length, byte[] address)
    {
        if (_networkHandle == IntPtr.Zero || _networkHandle == new IntPtr(-1))
            return;

        var addressPointer = Marshal.AllocHGlobal(AddressSize);
        try
        {
            Marshal.Copy(address, 0, addressPointer, AddressSize);
            if (!WinDivertSend(_networkHandle, packet, (uint)length, out _, addressPointer))
            {
                Interlocked.Increment(ref _failedSends);
                var error = Marshal.GetLastWin32Error();
                SignalEngineFailure($"بازگرداندن بسته به شبکه ناموفق شد (کد {error}).");
                Debug.WriteLine($"NetControl: WinDivertSend failed ({error}).");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(addressPointer);
        }
    }

    private void SignalEngineFailure(string message)
    {
        LastError ??= message;
        _stopping = true;
        if (_flowHandle != IntPtr.Zero && _flowHandle != new IntPtr(-1))
            WinDivertShutdown(_flowHandle, ShutdownReceive);
        if (_networkHandle != IntPtr.Zero && _networkHandle != new IntPtr(-1))
            WinDivertShutdown(_networkHandle, ShutdownReceive);
        _queueSignal.Set();
    }

    private void CleanupOldFlows()
    {
        _packetsSinceCleanup = 0;
        // FLOW_DELETED events do the primary cleanup. This is only a safety cap.
        if (_flows.Count > 10000)
        {
            foreach (var item in _flows.Keys.Take(_flows.Count - 8000))
                _flows.TryRemove(item, out _);
        }
    }

    private static (FlowKey Key, int ProcessId)? ReadFlowKey(IntPtr address)
    {
        var pid = Marshal.ReadInt32(address, 32);
        var localBytes = new byte[16];
        var remoteBytes = new byte[16];
        Marshal.Copy(IntPtr.Add(address, 36), localBytes, 0, 16);
        Marshal.Copy(IntPtr.Add(address, 52), remoteBytes, 0, 16);
        // WinDivert's FLOW_DATA port fields are exposed as host-order UINT16 values.
        // The NETWORK packet parser below converts TCP/UDP header bytes to host order.
        var localPort = ReadHostUInt16(address, 68);
        var remotePort = ReadHostUInt16(address, 70);
        var protocol = Marshal.ReadByte(address, 72);

        var local = NormalizeAddress(new IPAddress(localBytes));
        var remote = NormalizeAddress(new IPAddress(remoteBytes));
        return (new FlowKey(local, localPort, remote, remotePort, protocol), pid);
    }

    private static bool TryGetPacketFlow(byte[] packet, out FlowKey key)
    {
        key = default;
        if (packet.Length < 20)
            return false;

        var version = packet[0] >> 4;
        int transportOffset;
        byte protocol;
        IPAddress source;
        IPAddress destination;

        if (version == 4)
        {
            var headerLength = (packet[0] & 0x0F) * 4;
            if (headerLength < 20 || packet.Length < headerLength)
                return false;
            var fragment = (ushort)((packet[6] << 8) | packet[7]);
            if ((fragment & 0x1FFF) != 0)
                return false;
            protocol = packet[9];
            source = new IPAddress(packet.AsSpan(12, 4)).MapToIPv6();
            destination = new IPAddress(packet.AsSpan(16, 4)).MapToIPv6();
            transportOffset = headerLength;
        }
        else if (version == 6)
        {
            if (packet.Length < 40)
                return false;
            source = new IPAddress(packet.AsSpan(8, 16));
            destination = new IPAddress(packet.AsSpan(24, 16));
            protocol = packet[6];
            transportOffset = 40;
            for (var i = 0; i < 8 && IsIpv6Extension(protocol); i++)
            {
                if (transportOffset + 2 > packet.Length)
                    return false;
                var next = packet[transportOffset];
                if (protocol == 44)
                {
                    if (transportOffset + 8 > packet.Length)
                        return false;
                    var fragmentOffset = (ushort)((packet[transportOffset + 2] << 8) | packet[transportOffset + 3]);
                    if ((fragmentOffset & 0xFFF8) != 0)
                        return false;
                    transportOffset += 8;
                }
                else if (protocol == 51)
                {
                    transportOffset += (packet[transportOffset + 1] + 2) * 4;
                }
                else
                {
                    transportOffset += (packet[transportOffset + 1] + 1) * 8;
                }
                protocol = next;
                if (transportOffset > packet.Length)
                    return false;
            }
        }
        else
        {
            return false;
        }

        ushort sourcePort = 0;
        ushort destinationPort = 0;
        if (protocol is 6 or 17)
        {
            if (transportOffset + 4 > packet.Length)
                return false;
            sourcePort = (ushort)((packet[transportOffset] << 8) | packet[transportOffset + 1]);
            destinationPort = (ushort)((packet[transportOffset + 2] << 8) | packet[transportOffset + 3]);
        }
        // Return the packet's source->destination tuple. FLOW entries are indexed
        // in both orientations, so direction is used only to choose upload/download.
        key = new FlowKey(NormalizeAddress(source), sourcePort,
            NormalizeAddress(destination), destinationPort, protocol);
        return true;
    }

    private static bool IsIpv6Extension(byte protocol) =>
        protocol is 0 or 43 or 44 or 51 or 60 or 135 or 139 or 140;

    private static string NormalizeAddress(IPAddress address) =>
        (address.AddressFamily == AddressFamily.InterNetwork ? address.MapToIPv6() : address).ToString();

    private static ushort ReadHostUInt16(IntPtr pointer, int offset) =>
        unchecked((ushort)Marshal.ReadInt16(pointer, offset));

    private static FlowKey Reverse(FlowKey key) =>
        new(key.RemoteAddress, key.RemotePort, key.LocalAddress, key.LocalPort, key.Protocol);

    private static Exception CreateNativeException(string operation)
    {
        var error = Marshal.GetLastWin32Error();
        var message = error switch
        {
            2 => "فایل WinDivert64.sys پیدا نشد.",
            5 => "NetControl باید با دسترسی Administrator اجرا شود.",
            577 => "امضای درایور WinDivert معتبر نیست یا ویندوز آن را مسدود کرده است.",
            1275 => "درایور WinDivert توسط Windows Security یا یک نرم‌افزار امنیتی مسدود شده است.",
            _ => new System.ComponentModel.Win32Exception(error).Message
        };
        return new InvalidOperationException($"خطا در {operation}: {message} (کد {error})");
    }

    private void CloseHandles()
    {
        if (_flowHandle != IntPtr.Zero && _flowHandle != new IntPtr(-1))
        {
            WinDivertClose(_flowHandle);
            _flowHandle = IntPtr.Zero;
        }
        if (_networkHandle != IntPtr.Zero && _networkHandle != new IntPtr(-1))
        {
            WinDivertClose(_networkHandle);
            _networkHandle = IntPtr.Zero;
        }
    }

    public async ValueTask DisposeAsync()
    {
        _limits.Clear();
        _systemBlocked = false;
        await StopWhenUnusedAsync();
        _queueSignal.Dispose();
    }

    private readonly record struct FlowKey(string LocalAddress, ushort LocalPort,
        string RemoteAddress, ushort RemotePort, byte Protocol);
    private readonly record struct FlowOwner(int ProcessId, string AppPath);
    private readonly record struct RateKey(string AppPath, bool Outbound);
    private sealed record QueuedPacket(byte[] Buffer, int Length, byte[] Address, string AppPath);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr WinDivertOpen(string filter, uint layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinDivertRecv(IntPtr handle, [Out] byte[]? packet, uint packetLength,
        out uint receivedLength, IntPtr address);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinDivertSend(IntPtr handle, [In] byte[] packet, uint packetLength,
        out uint sentLength, IntPtr address);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinDivertShutdown(IntPtr handle, uint how);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinDivertClose(IntPtr handle);
}
