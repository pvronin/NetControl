using System.Diagnostics;
using NetControl.Models;
using NetControl.Services;

namespace NetControl;

public sealed class MainForm : Form
{
    private readonly RuleStore _store = new();
    private readonly ProcessCatalog _catalog = new();
    private readonly WindowsNetworkPolicy _networkPolicy = new();
    private readonly ExecutionPolicyService _executionPolicy = new();
    private readonly WinDivertTrafficShaper _shaper = new();
    private readonly StartupTaskService _startupTaskService = new();
    private readonly NotifyIcon _notifyIcon = new();
    private readonly bool _startInBackground;
    private bool _allowClose;
    private readonly System.Windows.Forms.Timer _refreshTimer = new() { Interval = 4500 };
    private readonly SemaphoreSlim _refreshLock = new(1, 1);

    private readonly TextBox _searchBox = new();
    private readonly DataGridView _grid = new();
    private readonly Label _statusLabel = new();
    private Button _limitButton = new();
    private Button _internetButton = new();
    private Button _executionButton = new();
    private Button _killButton = new();
    private Button _removeButton = new();
    private FlowLayoutPanel _toolbar = new();

    private List<AppRule> _rules = [];
    private List<AppRow> _allRows = [];
    private string? _sortProperty;
    private bool _sortAscending = true;

    public MainForm(bool startInBackground)
    {
        _startInBackground = startInBackground;
        Text = "NetControl - کنترل برنامه‌ها و اینترنت";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(1120, 650);
        Size = new Size(1450, 790);
        Font = new Font("Segoe UI", 9.5f);
        RightToLeft = RightToLeft.Yes;
        RightToLeftLayout = true;
        BackColor = Color.FromArgb(246, 248, 251);

        BuildLayout();
        _rules = _store.Load();
        ConfigureTrayIcon();

        Shown += async (_, _) =>
        {
            await RestoreExecutionBlocksAsync();
            await RestoreTrafficLimitsAsync();
            await RefreshAppsAsync();
            _refreshTimer.Start();
            if (_startInBackground && _shaper.IsRunning)
                HideToTray();
        };
        _refreshTimer.Tick += async (_, _) => await RefreshAppsAsync();
        FormClosing += (_, e) =>
        {
            if (!_allowClose && HasNetworkEngineRules() && _shaper.IsRunning)
            {
                e.Cancel = true;
                HideToTray();
            }
        };
        FormClosed += async (_, _) =>
        {
            _refreshTimer.Stop();
            _refreshTimer.Dispose();
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            await _shaper.DisposeAsync();
            _refreshLock.Dispose();
        };
    }

    private void ConfigureTrayIcon()
    {
        var menu = new ContextMenuStrip();
        var showItem = new ToolStripMenuItem("باز کردن NetControl");
        showItem.Click += (_, _) => ShowFromTray();
        var exitItem = new ToolStripMenuItem("خروج و توقف کنترل شبکه");
        exitItem.Click += (_, _) =>
        {
            _allowClose = true;
            Close();
        };
        menu.Items.Add(showItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);
        _notifyIcon.Icon = SystemIcons.Application;
        _notifyIcon.Text = "NetControl - کنترل ترافیک برنامه‌ها";
        _notifyIcon.ContextMenuStrip = menu;
        _notifyIcon.DoubleClick += (_, _) => ShowFromTray();
    }

    private void HideToTray()
    {
        _notifyIcon.Visible = true;
        ShowInTaskbar = false;
        Hide();
    }

    private void ShowFromTray()
    {
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
        _notifyIcon.Visible = false;
    }

    private bool HasNetworkEngineRules() => _rules.Any(r =>
        r.DownloadLimitBytesPerSecond is > 0 || r.UploadLimitBytesPerSecond is > 0
        || (r.IsBlocked && PathEquals(r.AppPath, ProcessCatalog.SystemProcessKey)));

    private async Task RestoreExecutionBlocksAsync()
    {
        var savedRules = _rules.Where(r => r.IsExecutionBlocked).ToList();
        if (savedRules.Count == 0)
            return;

        try
        {
            // Old releases could save a UI rule without proving that AppLocker
            // was enforcing it. Re-start the service and re-apply/verify all
            // existing file rules so an upgrade repairs those saved entries.
            await _executionPolicy.EnsureEnforcementServiceAsync();
            var existingFiles = new List<(string Path, string RuleId)>();
            foreach (var rule in savedRules.Where(r => File.Exists(r.AppPath)))
            {
                if (!Guid.TryParse(rule.ExecutionRuleId, out _))
                    rule.ExecutionRuleId = Guid.NewGuid().ToString("D");
                if (string.IsNullOrWhiteSpace(rule.ExecutionGroupId))
                    rule.ExecutionGroupId = Guid.NewGuid().ToString("D");
                existingFiles.Add((rule.AppPath, rule.ExecutionRuleId!));
            }
            if (existingFiles.Count > 0)
            {
                await _executionPolicy.BlockExecutablesAsync(existingFiles);
                _store.Save(_rules);
            }

            _statusLabel.Text = existingFiles.Count > 0
                ? $"{existingFiles.Count} قانون جلوگیری از اجرا بازیابی و با سیاست مؤثر ویندوز بررسی شد."
                : "سرویس اجرای قوانین AppLocker فعال شد؛ فایل هدف قوانین ذخیره‌شده فعلاً روی دیسک نیست.";
        }
        catch (Exception ex)
        {
            _statusLabel.Text = "هشدار: اجرای قوانین جلوگیری از اجرا تأیید نشد: " + ex.Message;
        }
    }

    private async Task RestoreTrafficLimitsAsync()
    {
        var speedRules = _rules.Where(r =>
            r.DownloadLimitBytesPerSecond is > 0 || r.UploadLimitBytesPerSecond is > 0).ToList();
        var systemBlocked = _rules.Any(r => r.IsBlocked &&
            PathEquals(r.AppPath, ProcessCatalog.SystemProcessKey));
        if (speedRules.Count == 0 && !systemBlocked)
        {
            try { await _startupTaskService.DisableAsync(); } catch { }
            return;
        }

        if (!WinDivertTrafficShaper.NativeFilesAvailable)
        {
            _statusLabel.Text = "قوانین شبکه ذخیره هستند، اما فایل‌های WinDivert در پوشه برنامه موجود نیستند؛ محدودیت سرعت و کنترل PID 4 فعال نمی‌شوند.";
            return;
        }

        if (systemBlocked)
        {
            try { await _shaper.SetSystemBlockedAsync(true); }
            catch (Exception ex) { _statusLabel.Text = "بازیابی قطع اینترنت System (PID 4) ناموفق بود: " + ex.Message; }
        }

        foreach (var rule in speedRules)
        {
            try
            {
                if (File.Exists(rule.AppPath))
                    await _shaper.SetLimitsAsync(rule.AppPath,
                        new TrafficLimit(rule.DownloadLimitBytesPerSecond, rule.UploadLimitBytesPerSecond));
            }
            catch (Exception ex)
            {
                _statusLabel.Text = "بازیابی یکی از محدودیت‌های سرعت ناموفق بود: " + ex.Message;
            }
        }

        try { await _startupTaskService.EnableAsync(Application.ExecutablePath); }
        catch (Exception ex) { _statusLabel.Text = "کنترل شبکه فعال شد، اما شروع خودکار ثبت نشد: " + ex.Message; }
    }

    private void BuildLayout()
    {
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4,
            Padding = new Padding(16),
            BackColor = BackColor
        };
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 70));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 90));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 62));
        Controls.Add(root);

        var header = new Panel { Dock = DockStyle.Fill };
        header.Controls.Add(new Label
        {
            Text = "NetControl",
            Font = new Font("Segoe UI Semibold", 21, FontStyle.Bold),
            ForeColor = Color.FromArgb(28, 42, 61),
            AutoSize = true,
            Location = new Point(0, 0)
        });
        header.Controls.Add(new Label
        {
            Text = "مدیریت پردازش‌ها، محدودیت دانلود و آپلود، قطع اینترنت و جلوگیری از اجرای مجدد",
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(100, 112, 128),
            AutoSize = true,
            Location = new Point(2, 40)
        });
        root.Controls.Add(header, 0, 0);

        var toolbarHost = new Panel { Dock = DockStyle.Fill };
        _toolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = true,
            Padding = new Padding(0, 4, 0, 0),
            AutoScroll = true
        };
        toolbarHost.Controls.Add(_toolbar);

        _searchBox.Width = 220;
        _searchBox.Height = 34;
        _searchBox.PlaceholderText = "جست‌وجوی نام، PID یا مسیر...";
        _searchBox.Font = Font;
        _searchBox.Margin = new Padding(0, 4, 8, 4);
        _searchBox.TextChanged += (_, _) => RenderRows();

        var refreshButton = CreateButton("به‌روزرسانی", Color.FromArgb(226, 233, 242), Color.FromArgb(35, 54, 75), 105);
        refreshButton.Click += async (_, _) => await RefreshAppsAsync();
        var addButton = CreateButton("افزودن EXE به فهرست", Color.FromArgb(226, 233, 242), Color.FromArgb(35, 54, 75), 142);
        addButton.Click += async (_, _) => await AddExecutableAsync();

        _limitButton = CreateButton("محدودیت سرعت", Color.FromArgb(35, 100, 173), Color.White, 112);
        _limitButton.Click += async (_, _) => await SetLimitsForSelectedAsync();
        _internetButton = CreateButton("قطع اینترنت", Color.FromArgb(180, 56, 61), Color.White, 105);
        _internetButton.Click += async (_, _) => await ToggleInternetForSelectedAsync();
        _executionButton = CreateButton("جلوگیری از اجرا", Color.FromArgb(120, 73, 155), Color.White, 120);
        _executionButton.Click += async (_, _) => await ToggleExecutionForSelectedAsync();
        _killButton = CreateButton("پایان پردازش و فرزندان", Color.FromArgb(226, 233, 242), Color.FromArgb(35, 54, 75), 155);
        _killButton.Click += async (_, _) => await TerminateSelectedTreeAsync();
        _removeButton = CreateButton("حذف همه قوانین", Color.FromArgb(226, 233, 242), Color.FromArgb(35, 54, 75), 112);
        _removeButton.Click += async (_, _) => await RemoveAllRulesForSelectedAsync();

        _toolbar.Controls.AddRange([
            _searchBox, refreshButton, addButton, _limitButton, _internetButton,
            _executionButton, _killButton, _removeButton
        ]);
        root.Controls.Add(toolbarHost, 0, 1);

        var gridPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 4, 0, 4) };
        ConfigureGrid();
        gridPanel.Controls.Add(_grid);
        root.Controls.Add(gridPanel, 0, 2);

        var footer = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2,
            Padding = new Padding(0, 5, 0, 0)
        };
        footer.RowStyles.Add(new RowStyle(SizeType.Absolute, 25));
        footer.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        _statusLabel.Text = "در حال آماده‌سازی...";
        _statusLabel.AutoSize = true;
        _statusLabel.ForeColor = Color.FromArgb(70, 83, 100);
        footer.Controls.Add(_statusLabel, 0, 0);
        footer.Controls.Add(new Label
        {
            Text = "محدودسازی سرعت و کنترل System (PID 4) به WinDivert نیاز دارند؛ قطع اینترنت EXEها با Firewall و جلوگیری دائمی از اجرا با AppLocker انجام می‌شود. فایل‌های حیاتی ویندوز از مسدودسازی اجرا محافظت شده‌اند.",
            AutoSize = true,
            ForeColor = Color.FromArgb(168, 104, 24),
            Font = new Font("Segoe UI", 8.2f)
        }, 0, 1);
        root.Controls.Add(footer, 0, 3);

        _grid.SelectionChanged += (_, _) => UpdateActionButtons();
        _grid.ColumnHeaderMouseClick += (_, e) => SortByColumn(e.ColumnIndex);
        UpdateActionButtons();
    }

    private void ConfigureGrid()
    {
        _grid.Dock = DockStyle.Fill;
        _grid.BackgroundColor = Color.White;
        _grid.BorderStyle = BorderStyle.FixedSingle;
        _grid.AllowUserToAddRows = false;
        _grid.AllowUserToDeleteRows = false;
        _grid.AllowUserToResizeRows = false;
        _grid.ReadOnly = true;
        _grid.MultiSelect = false;
        _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _grid.RowHeadersVisible = false;
        _grid.AutoGenerateColumns = false;
        _grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None;
        _grid.RowTemplate.Height = 33;
        _grid.EnableHeadersVisualStyles = false;
        _grid.ColumnHeadersHeight = 38;
        _grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(235, 240, 246);
        _grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(38, 53, 71);
        _grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI Semibold", 9f, FontStyle.Bold);
        _grid.DefaultCellStyle.Font = Font;
        _grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(220, 235, 250);
        _grid.DefaultCellStyle.SelectionForeColor = Color.FromArgb(25, 42, 60);
        _grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(249, 251, 253);
        _grid.GridColor = Color.FromArgb(230, 235, 241);

        AddTextColumn("DisplayName", "برنامه / پردازش", 230, DataGridViewAutoSizeColumnMode.Fill);
        AddTextColumn("ProcessId", "PID", 70, DataGridViewAutoSizeColumnMode.AllCells);
        AddTextColumn("ParentProcessId", "PID والد", 78, DataGridViewAutoSizeColumnMode.AllCells);
        AddTextColumn("MemoryText", "RAM", 90, DataGridViewAutoSizeColumnMode.AllCells);
        AddTextColumn("DownloadLimitText", "سقف دانلود", 105, DataGridViewAutoSizeColumnMode.AllCells);
        AddTextColumn("UploadLimitText", "سقف آپلود", 105, DataGridViewAutoSizeColumnMode.AllCells);
        AddTextColumn("AccessText", "اینترنت", 90, DataGridViewAutoSizeColumnMode.AllCells);
        AddTextColumn("ExecutionText", "اجرای مجدد", 105, DataGridViewAutoSizeColumnMode.AllCells);
        AddTextColumn("AppPath", "مسیر فایل اجرایی", 350, DataGridViewAutoSizeColumnMode.Fill);
    }

    private void AddTextColumn(string property, string header, int width, DataGridViewAutoSizeColumnMode mode)
    {
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            DataPropertyName = property,
            HeaderText = header,
            Width = width,
            AutoSizeMode = mode,
            SortMode = DataGridViewColumnSortMode.Programmatic,
            MinimumWidth = 60
        });
    }

    private static Button CreateButton(string text, Color backColor, Color foreColor, int width)
    {
        var button = new Button { Text = text, Width = width };
        button.AutoSize = false;
        button.Height = 35;
        button.Margin = new Padding(0, 4, 7, 4);
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderSize = 0;
        button.BackColor = backColor;
        button.ForeColor = foreColor;
        button.Font = new Font("Segoe UI Semibold", 8.7f, FontStyle.Bold);
        button.Cursor = Cursors.Hand;
        return button;
    }

    private async Task RefreshAppsAsync()
    {
        if (IsDisposed || !await _refreshLock.WaitAsync(0))
            return;

        try
        {
            var selected = GetSelectedRow();
            _statusLabel.Text = "در حال خواندن پردازش‌ها...";
            var runningProcesses = await Task.Run(_catalog.GetRunningProcesses);
            var runningPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rows = new List<AppRow>(runningProcesses.Count + _rules.Count);

            foreach (var process in runningProcesses)
            {
                var path = process.AppPath;
                AppRule? rule = string.IsNullOrWhiteSpace(path) ? null : FindRule(path);
                if (!string.IsNullOrWhiteSpace(path))
                    runningPaths.Add(path);

                // Make parent/child hierarchy visually explicit in the flat process grid.
                var indent = process.TreeDepth > 0 ? string.Concat(Enumerable.Repeat("│   ", Math.Min(process.TreeDepth - 1, 8))) : string.Empty;
                var prefix = process.TreeDepth > 0 ? "└─ " : "▸ ";
                var displayName = indent + prefix + process.DisplayName;
                var isSelf = process.ProcessId == Environment.ProcessId;

                rows.Add(new AppRow
                {
                    DisplayName = displayName,
                    ProcessId = process.ProcessId,
                    ParentProcessId = process.ParentProcessId,
                    DownloadLimitText = FormatRate(rule?.DownloadLimitBytesPerSecond),
                    UploadLimitText = FormatRate(rule?.UploadLimitBytesPerSecond),
                    AccessText = rule?.IsBlocked == true ? "مسدود" : "مجاز",
                    ExecutionText = rule?.IsExecutionBlocked == true ? "مسدود دائمی" : "مجاز",
                    MemoryBytes = process.MemoryBytes,
                    TreeDepth = process.TreeDepth,
                    AppPath = path,
                    IsCritical = process.IsCritical || isSelf
                });
            }

            // Keep stopped-but-blocked executables visible so they can be unblocked.
            foreach (var rule in _rules.Where(r => !runningPaths.Contains(r.AppPath)))
            {
                rows.Add(new AppRow
                {
                    DisplayName = rule.DisplayName + (rule.IsPinned ? " (در فهرست / متوقف)" : " (در حال اجرا نیست)"),
                    ProcessId = 0,
                    ParentProcessId = 0,
                    DownloadLimitText = FormatRate(rule.DownloadLimitBytesPerSecond),
                    UploadLimitText = FormatRate(rule.UploadLimitBytesPerSecond),
                    AccessText = rule.IsBlocked ? "مسدود" : "مجاز",
                    ExecutionText = rule.IsExecutionBlocked ? "مسدود دائمی" : "مجاز",
                    MemoryBytes = 0,
                    AppPath = rule.AppPath,
                    IsCritical = ProcessCatalog.IsCriticalProcess(Path.GetFileName(rule.AppPath), rule.AppPath)
                });
            }

            _allRows = rows;
            RenderRows(selected?.ProcessId, selected?.AppPath);
            var runningCount = runningProcesses.Count;
            var blockedCount = _rules.Count(r => r.IsExecutionBlocked);
            var speedStatus = _shaper.IsRunning ? "موتور سرعت فعال" : "موتور سرعت غیرفعال";
            var driverStatus = !WinDivertTrafficShaper.NativeFilesAvailable
                ? "فایل‌های موتور سرعت نصب نشده"
                : _shaper.LastError is not null
                    ? "خطای موتور سرعت: " + _shaper.LastError
                    : speedStatus;
            var droppedPackets = _shaper.DroppedPackets;
            var dropStatus = droppedPackets > 0 ? $" | بسته‌های حذف‌شده از صف: {droppedPackets:N0}" : string.Empty;
            var failedSends = _shaper.FailedSends;
            var sendStatus = failedSends > 0 ? $" | ارسال مجدد ناموفق: {failedSends:N0}" : string.Empty;
            var trafficDiagnostics = _shaper.IsRunning
                ? $" | بسته‌های تطبیق‌یافته: {_shaper.MatchedPackets:N0} | محدودشده: {_shaper.LimitedPackets:N0} | بدون تطبیق: {_shaper.UnmatchedPackets:N0}"
                : string.Empty;
            _statusLabel.Text = $"{runningCount} پردازش | {_rules.Count} قانون ذخیره‌شده | {blockedCount} فایل با اجرای مسدود | {driverStatus}{trafficDiagnostics}{dropStatus}{sendStatus} | بروزرسانی هر ۴٫۵ ثانیه";
        }
        catch (Exception ex)
        {
            _statusLabel.Text = "خطا در خواندن فهرست پردازش‌ها";
            MessageBox.Show(ex.Message, "NetControl", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private void RenderRows(int? selectPid = null, string? selectPath = null)
    {
        var filter = _searchBox.Text.Trim();
        var filtered = string.IsNullOrWhiteSpace(filter)
            ? _allRows
            : _allRows.Where(row =>
                    row.DisplayName.Contains(filter, StringComparison.CurrentCultureIgnoreCase) ||
                    row.AppPath.Contains(filter, StringComparison.CurrentCultureIgnoreCase) ||
                    row.ProcessId.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                    row.ParentProcessId.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase))
                .ToList();

        int? firstVisiblePid = null;
        string? firstVisiblePath = null;
        try
        {
            var firstIndex = _grid.FirstDisplayedScrollingRowIndex;
            if (firstIndex >= 0 && firstIndex < _grid.Rows.Count && _grid.Rows[firstIndex].DataBoundItem is AppRow first)
            {
                firstVisiblePid = first.ProcessId;
                firstVisiblePath = first.AppPath;
            }
        }
        catch (InvalidOperationException) { }

        if (!string.IsNullOrWhiteSpace(_sortProperty))
            filtered = SortRowsHierarchically(filtered, _sortProperty, _sortAscending);

        _grid.DataSource = filtered.ToList();
        foreach (DataGridViewRow row in _grid.Rows)
        {
            if (row.DataBoundItem is not AppRow item)
                continue;
            var pidMatch = selectPid is > 0 && item.ProcessId == selectPid;
            var pathMatch = !(selectPid is > 0) && !string.IsNullOrWhiteSpace(selectPath)
                && string.Equals(item.AppPath, selectPath, StringComparison.OrdinalIgnoreCase);
            if (pidMatch || pathMatch)
            {
                row.Selected = true;
                _grid.CurrentCell = row.Cells[0];
                break;
            }
        }

        if (firstVisiblePid.HasValue || !string.IsNullOrWhiteSpace(firstVisiblePath))
        {
            var topIndex = -1;
            for (var i = 0; i < _grid.Rows.Count; i++)
            {
                if (_grid.Rows[i].DataBoundItem is not AppRow candidate) continue;
                if ((firstVisiblePid > 0 && candidate.ProcessId == firstVisiblePid)
                    || (firstVisiblePid is null or 0 && string.Equals(candidate.AppPath, firstVisiblePath, StringComparison.OrdinalIgnoreCase)))
                { topIndex = i; break; }
            }
            if (topIndex >= 0)
            {
                try { _grid.FirstDisplayedScrollingRowIndex = topIndex; }
                catch (InvalidOperationException) { }
            }
        }
        for (var i = 0; i < _grid.Columns.Count; i++)
            _grid.Columns[i].HeaderCell.SortGlyphDirection = _grid.Columns[i].DataPropertyName == _sortProperty
                ? (_sortAscending ? SortOrder.Ascending : SortOrder.Descending) : SortOrder.None;
        UpdateActionButtons();
    }

    private static List<AppRow> SortRowsHierarchically(List<AppRow> rows, string property, bool ascending)
    {
        int Compare(AppRow a, AppRow b)
        {
            var result = Comparer<object?>.Default.Compare(SortValue(a, property), SortValue(b, property));
            return ascending ? result : -result;
        }

        var running = rows.Where(r => r.ProcessId > 0).ToDictionary(r => r.ProcessId);
        var children = rows.Where(r => r.ProcessId > 0 && running.ContainsKey(r.ParentProcessId))
            .GroupBy(r => r.ParentProcessId).ToDictionary(g => g.Key, g => g.ToList());
        var resultRows = new List<AppRow>(rows.Count);
        var visited = new HashSet<int>();

        void AddBranch(AppRow item)
        {
            if (!visited.Add(item.ProcessId)) return;
            resultRows.Add(item);
            if (!children.TryGetValue(item.ProcessId, out var descendants)) return;
            descendants.Sort(Compare);
            foreach (var child in descendants) AddBranch(child);
        }

        var roots = rows.Where(r => r.ProcessId > 0 && !running.ContainsKey(r.ParentProcessId)).ToList();
        roots.Sort(Compare);
        foreach (var root in roots) AddBranch(root);
        foreach (var orphan in rows.Where(r => r.ProcessId > 0 && !visited.Contains(r.ProcessId)).OrderBy(r => r.ProcessId))
            AddBranch(orphan);

        // Saved rules for stopped processes have PID 0 and are sorted after live trees.
        var stopped = rows.Where(r => r.ProcessId == 0).ToList();
        stopped.Sort(Compare);
        resultRows.AddRange(stopped);
        return resultRows;
    }

    private static object? SortValue(AppRow row, string property) => property switch
    {
        nameof(AppRow.DisplayName) => row.DisplayName,
        nameof(AppRow.ProcessId) => row.ProcessId,
        nameof(AppRow.ParentProcessId) => row.ParentProcessId,
        nameof(AppRow.MemoryText) or nameof(AppRow.MemoryBytes) => row.MemoryBytes,
        nameof(AppRow.DownloadLimitText) => row.DownloadLimitText,
        nameof(AppRow.UploadLimitText) => row.UploadLimitText,
        nameof(AppRow.AccessText) => row.AccessText,
        nameof(AppRow.ExecutionText) => row.ExecutionText,
        nameof(AppRow.AppPath) => row.AppPath,
        _ => row.DisplayName
    };

    private void SortByColumn(int columnIndex)
    {
        if (columnIndex < 0 || columnIndex >= _grid.Columns.Count) return;
        var property = _grid.Columns[columnIndex].DataPropertyName;
        if (string.IsNullOrWhiteSpace(property)) return;
        if (_sortProperty == property) _sortAscending = !_sortAscending;
        else { _sortProperty = property; _sortAscending = true; }
        RenderRows(GetSelectedRow()?.ProcessId, GetSelectedRow()?.AppPath);
    }

    private async Task AddExecutableAsync()
    {
        using var picker = new OpenFileDialog
        {
            Title = "افزودن فایل اجرایی به فهرست NetControl",
            Filter = "فایل‌های اجرایی (*.exe)|*.exe",
            CheckFileExists = true,
            Multiselect = false
        };
        if (picker.ShowDialog(this) != DialogResult.OK)
            return;

        var path = Path.GetFullPath(picker.FileName);
        var rule = FindRule(path);
        if (rule is null)
        {
            rule = new AppRule
            {
                AppPath = path,
                DisplayName = GetDisplayName(path),
                IsPinned = true
            };
            _rules.Add(rule);
        }
        else
        {
            rule.IsPinned = true;
            rule.UpdatedAtUtc = DateTime.UtcNow;
        }

        _store.Save(_rules);
        await RefreshAppsAsync();
        RenderRows(null, path);
        _statusLabel.Text = "فایل به فهرست اضافه شد؛ حالا می‌توانی برای آن محدودیت سرعت یا قانون شبکه و اجرا تنظیم کنی.";
    }

    private async Task SetLimitsForSelectedAsync()
    {
        var selected = GetSelectedRow();
        if (selected is null || !selected.IsPathAvailable
            || PathEquals(selected.AppPath, ProcessCatalog.SystemProcessKey))
            return;

        var current = FindRule(selected.AppPath);
        using var dialog = new LimitDialog(selected.DisplayName, current?.DownloadLimitBytesPerSecond,
            current?.UploadLimitBytesPerSecond);
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        await ApplyTrafficLimitsAsync(selected.AppPath, GetBaseDisplayName(selected.DisplayName),
            dialog.DownloadBytesPerSecond, dialog.UploadBytesPerSecond);
    }

    private async Task ApplyTrafficLimitsAsync(string path, string displayName, long? download, long? upload)
    {
        var current = FindRule(path);
        await RunBusyAsync(async () =>
        {
            if (download is null && upload is null)
                await _shaper.RemoveLimitsAsync(path);
            else
                await _shaper.SetLimitsAsync(path, new TrafficLimit(download, upload));

            var rule = current ?? new AppRule { AppPath = path, DisplayName = displayName };
            rule.DownloadLimitBytesPerSecond = download;
            rule.UploadLimitBytesPerSecond = upload;
            rule.UpdatedAtUtc = DateTime.UtcNow;
            if (HasAnyRule(rule)) UpsertRule(rule); else _rules.RemoveAll(r => PathEquals(r.AppPath, path));
            _store.Save(_rules);
            await ConfigureSpeedAutostartAsync();
            await RefreshAppsAsync();
            RenderRows(null, path);
        });
    }

    private async Task ConfigureSpeedAutostartAsync()
    {
        if (HasNetworkEngineRules())
            await _startupTaskService.EnableAsync(Application.ExecutablePath);
        else
            await _startupTaskService.DisableAsync();
    }

    private async Task ToggleInternetForSelectedAsync()
    {
        var selected = GetSelectedRow();
        if (selected is null || !selected.IsPathAvailable)
            return;

        var current = FindRule(selected.AppPath);
        var shouldBlock = current?.IsBlocked != true;
        if (shouldBlock)
        {
            var isSystemProcess = PathEquals(selected.AppPath, ProcessCatalog.SystemProcessKey);
            var isWindowsPath = selected.AppPath.StartsWith(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);
            var warning = isSystemProcess
                ? "این گزینه ترافیکی را که رویدادهای شبکه ویندوز به System (PID 4) نسبت می‌دهند، از مسیر WinDivert حذف می‌کند. ممکن است برخی ترافیک‌های هسته‌ای که به PID دیگری نسبت داده می‌شوند پوشش داده نشوند.\n\n"
                : isWindowsPath
                    ? "این فایل متعلق به ویندوز است. قطع اینترنت آن ممکن است Windows Update، ورود، همگام‌سازی یا سرویس‌های وابسته را مختل کند.\n\n"
                    : string.Empty;
            var targetDescription = isSystemProcess
                ? "دسترسی شبکه پردازش System (PID 4) قطع شود؟"
                : "دسترسی اینترنت ورودی و خروجی تمام پردازش‌هایی که از این فایل اجرایی استفاده می‌کنند قطع شود؟\n\n" + selected.AppPath;
            var answer = MessageBox.Show(
                warning + targetDescription,
                "تأیید قطع اینترنت",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes)
                return;
        }

        await RunBusyAsync(async () =>
        {
            if (PathEquals(selected.AppPath, ProcessCatalog.SystemProcessKey))
                await _shaper.SetSystemBlockedAsync(shouldBlock);
            else
                await _networkPolicy.SetBlockedAsync(selected.AppPath, shouldBlock);
            var rule = current ?? new AppRule { AppPath = selected.AppPath, DisplayName = GetBaseDisplayName(selected.DisplayName) };
            rule.IsBlocked = shouldBlock;
            rule.UpdatedAtUtc = DateTime.UtcNow;
            if (HasAnyRule(rule)) UpsertRule(rule); else _rules.RemoveAll(r => PathEquals(r.AppPath, selected.AppPath));
            _store.Save(_rules);
            await ConfigureSpeedAutostartAsync();
            await RefreshAppsAsync();
            RenderRows(selected.ProcessId, selected.AppPath);
        });
    }

    private async Task ToggleExecutionForSelectedAsync()
    {
        var selected = GetSelectedRow();
        if (selected is null || !selected.IsPathAvailable)
            return;

        var current = FindRule(selected.AppPath);
        var shouldBlock = current?.IsExecutionBlocked != true;
        if (!shouldBlock)
        {
            var groupedRules = GetExecutionGroupRules(current!);
            var answer = MessageBox.Show(
                $"قانون جلوگیری از اجرای {groupedRules.Count} فایل اجرایی که در یک گروه ثبت شده‌اند حذف شود؟\n\nبا حذف قانون، آن فایل‌ها دوباره قابل اجرا خواهند بود.",
                "اجازه اجرای مجدد",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (answer != DialogResult.Yes)
                return;

            await RunBusyAsync(async () =>
            {
                await _executionPolicy.UnblockExecutablesAsync(groupedRules
                    .Where(r => !string.IsNullOrWhiteSpace(r.ExecutionRuleId))
                    .Select(r => r.ExecutionRuleId!));

                foreach (var rule in groupedRules)
                {
                    rule.IsExecutionBlocked = false;
                    rule.ExecutionRuleId = null;
                    rule.ExecutionGroupId = null;
                    rule.UpdatedAtUtc = DateTime.UtcNow;
                }
                _rules.RemoveAll(r => !HasAnyRule(r));
                _store.Save(_rules);
                await RefreshAppsAsync();
                RenderRows(null, selected.AppPath);
            });
            return;
        }

        if (selected.IsCritical)
        {
            MessageBox.Show(
                "این پردازش برای بوت، ورود یا پایداری ویندوز حیاتی تشخیص داده شده است و مسدودسازی دائمی اجرای آن در NetControl مجاز نیست. دسترسی اینترنت همین فایل همچنان قابل کنترل است.",
                "پردازش حیاتی ویندوز",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        var processTree = selected.ProcessId > 0
            ? await Task.Run(() => _catalog.GetProcessTree(selected.ProcessId))
            : new List<RunningProcess>();
        if (processTree.Count == 0)
        {
            processTree = [new RunningProcess
            {
                ProcessId = 0,
                AppPath = selected.AppPath,
                DisplayName = GetBaseDisplayName(selected.DisplayName),
                ImageName = Path.GetFileName(selected.AppPath),
                IsCritical = false
            }];
        }

        // A blocked parent cannot spawn its children later. Also add persistent
        // deny rules for the currently running descendant executables so those
        // child programs cannot be relaunched independently after a reboot.
        var targets = processTree
            .Where(p => !string.IsNullOrWhiteSpace(p.AppPath) && !p.IsCritical
                && !ProcessCatalog.IsCriticalProcess(p.ImageName, p.AppPath))
            .GroupBy(p => Path.GetFullPath(p.AppPath), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Where(p => FindRule(p.AppPath)?.IsExecutionBlocked != true)
            .ToList();

        if (!targets.Any(p => PathEquals(p.AppPath, selected.AppPath)))
        {
            targets.Insert(0, new RunningProcess
            {
                ProcessId = selected.ProcessId,
                ParentProcessId = selected.ParentProcessId,
                AppPath = selected.AppPath,
                DisplayName = GetBaseDisplayName(selected.DisplayName),
                ImageName = Path.GetFileName(selected.AppPath),
                IsCritical = false
            });
        }

        var groupId = Guid.NewGuid().ToString("D");
        var targetEntries = targets.Select(p => (p.AppPath, Guid.NewGuid().ToString("D"))).ToList();
        var preview = string.Join("\n", targets.Take(8).Select(p => "• " + p.AppPath));
        if (targets.Count > 8)
            preview += $"\n... و {targets.Count - 8} فایل دیگر";

        var confirmation = MessageBox.Show(
            $"برای {targets.Count} فایل اجراییِ موجود در درخت این پردازش، قانون دائمی AppLocker ثبت شود؟\n\n"
            + "همه نمونه‌های در حال اجرای این فایل‌ها و درخت فرزندشان نیز متوقف می‌شوند. این قوانین پس از Restart باقی می‌مانند.\n\n"
            + "توجه: اگر فایل فرزند در برنامه دیگری هم استفاده شود، آن برنامه نیز مسدود خواهد شد.\n\n" + preview,
            "جلوگیری دائمی از اجرای برنامه و فرزندان",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);
        if (confirmation != DialogResult.Yes)
            return;

        await RunBusyAsync(async () =>
        {
            await _executionPolicy.BlockExecutablesAsync(targetEntries);
            for (var index = 0; index < targets.Count; index++)
            {
                var target = targets[index];
                var rule = FindRule(target.AppPath) ?? new AppRule
                {
                    AppPath = target.AppPath,
                    DisplayName = target.DisplayName
                };
                rule.IsExecutionBlocked = true;
                rule.ExecutionRuleId = targetEntries[index].Item2;
                rule.ExecutionGroupId = groupId;
                rule.UpdatedAtUtc = DateTime.UtcNow;
                UpsertRule(rule);
            }

            _store.Save(_rules);
            await Task.Run(() => TerminateAllInstancesOfPaths(targets.Select(t => t.AppPath)));
            await RefreshAppsAsync();
            RenderRows(null, selected.AppPath);
        });
    }

    private List<AppRule> GetExecutionGroupRules(AppRule selectedRule)
    {
        if (!string.IsNullOrWhiteSpace(selectedRule.ExecutionGroupId))
        {
            var group = _rules.Where(r => r.IsExecutionBlocked &&
                string.Equals(r.ExecutionGroupId, selectedRule.ExecutionGroupId, StringComparison.OrdinalIgnoreCase)).ToList();
            if (group.Count > 0)
                return group;
        }
        return [selectedRule];
    }

    private async Task TerminateSelectedTreeAsync()
    {
        var selected = GetSelectedRow();
        if (selected is null || !selected.IsRunning || selected.IsCritical)
            return;

        var answer = MessageBox.Show(
            $"پردازش انتخاب‌شده و پردازش‌های فرزند آن متوقف شوند؟\n\nPID: {selected.ProcessId}\n{selected.AppPath}",
            "پایان پردازش",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);
        if (answer != DialogResult.Yes)
            return;

        await RunBusyAsync(async () =>
        {
            await Task.Run(() => KillProcessTree(selected.ProcessId));
            await RefreshAppsAsync();
        });
    }

    private async Task RemoveAllRulesForSelectedAsync()
    {
        var selected = GetSelectedRow();
        if (selected is null || !selected.IsPathAvailable)
            return;

        var current = FindRule(selected.AppPath);
        if (current is null)
        {
            MessageBox.Show("برای این فایل قانونی در NetControl ثبت نشده است.", "NetControl",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var answer = MessageBox.Show(
            "تمام قوانین NetControl برای این فایل حذف شوند؟\n- محدودیت دانلود و آپلود\n- قطع اینترنت\n- جلوگیری دائمی از اجرا",
            "حذف همه قوانین",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);
        if (answer != DialogResult.Yes)
            return;

        await RunBusyAsync(async () =>
        {
            if (!PathEquals(selected.AppPath, ProcessCatalog.SystemProcessKey))
                await _shaper.RemoveLimitsAsync(selected.AppPath);
            if (current.IsBlocked)
            {
                if (PathEquals(selected.AppPath, ProcessCatalog.SystemProcessKey))
                    await _shaper.SetSystemBlockedAsync(false);
                else
                    await _networkPolicy.SetBlockedAsync(selected.AppPath, false);
            }
            if (current.IsExecutionBlocked)
            {
                var executionGroup = GetExecutionGroupRules(current);
                var ids = executionGroup.Where(r => !string.IsNullOrWhiteSpace(r.ExecutionRuleId))
                    .Select(r => r.ExecutionRuleId!).ToList();
                if (ids.Count == 0)
                    throw new InvalidOperationException("شناسه قانون اجرای برنامه پیدا نشد؛ قانون AppLocker به‌صورت خودکار حذف نشد.");
                await _executionPolicy.UnblockExecutablesAsync(ids);
                foreach (var groupedRule in executionGroup)
                {
                    groupedRule.IsExecutionBlocked = false;
                    groupedRule.ExecutionRuleId = null;
                    groupedRule.ExecutionGroupId = null;
                }
            }

            current.IsPinned = false;
            _rules.RemoveAll(r => !HasAnyRule(r));
            _store.Save(_rules);
            await ConfigureSpeedAutostartAsync();
            await RefreshAppsAsync();
            RenderRows(selected.ProcessId, selected.AppPath);
        });
    }

    private static void KillProcessTree(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            throw new InvalidOperationException($"توقف پردازش {processId} ناموفق بود: {ex.Message}", ex);
        }
    }

    private static void TerminateAllInstancesOfPaths(IEnumerable<string> paths)
    {
        var blockedPaths = paths.Select(Path.GetFullPath)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var process in Process.GetProcesses())
        {
            try
            {
                var processPath = ProcessCatalog.TryGetProcessPath((uint)process.Id);
                if (processPath is not null && blockedPaths.Contains(Path.GetFullPath(processPath))
                    && process.Id != Environment.ProcessId)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException or NotSupportedException)
            {
                // Protected processes may refuse termination; AppLocker still prevents later launches.
            }
            finally
            {
                process.Dispose();
            }
        }
    }

    private async Task RunBusyAsync(Func<Task> action)
    {
        SetControlsEnabled(false);
        _statusLabel.Text = "در حال اعمال قوانین ویندوز...";
        try
        {
            await action();
            _statusLabel.Text = "عملیات با موفقیت انجام شد.";
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "عملیات انجام نشد. مطمئن شو NetControl با دسترسی Administrator اجرا شده و سرویس‌ها و فایل‌های لازم ویندوز در دسترس هستند.\n\n" + ex.Message,
                "خطا در اجرای عملیات",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            _statusLabel.Text = "عملیات ناموفق بود.";
        }
        finally
        {
            SetControlsEnabled(true);
            UpdateActionButtons();
        }
    }

    private void SetControlsEnabled(bool enabled)
    {
        _toolbar.Enabled = enabled;
        _grid.Enabled = enabled;
    }

    private void UpdateActionButtons()
    {
        var selected = GetSelectedRow();
        var hasPath = selected?.IsPathAvailable == true;
        var rule = hasPath ? FindRule(selected!.AppPath) : null;

        _limitButton.Enabled = hasPath && !PathEquals(selected!.AppPath, ProcessCatalog.SystemProcessKey);
        _internetButton.Enabled = hasPath;
        _executionButton.Enabled = hasPath && (rule?.IsExecutionBlocked == true || selected?.IsCritical != true);
        _killButton.Enabled = selected?.IsRunning == true && selected.IsCritical == false;
        _removeButton.Enabled = hasPath && rule is not null;

        _internetButton.Text = rule?.IsBlocked == true ? "وصل اینترنت" : "قطع اینترنت";
        _internetButton.BackColor = rule?.IsBlocked == true
            ? Color.FromArgb(36, 132, 93)
            : Color.FromArgb(180, 56, 61);
        _executionButton.Text = rule?.IsExecutionBlocked == true ? "اجازه اجرای مجدد" : "جلوگیری از اجرا";
        _executionButton.BackColor = rule?.IsExecutionBlocked == true
            ? Color.FromArgb(36, 132, 93)
            : Color.FromArgb(120, 73, 155);
    }

    private AppRow? GetSelectedRow() =>
        _grid.CurrentRow?.DataBoundItem as AppRow ?? _grid.SelectedRows.Cast<DataGridViewRow>()
            .Select(r => r.DataBoundItem as AppRow)
            .FirstOrDefault(r => r is not null);

    private AppRule? FindRule(string path) => _rules.FirstOrDefault(r => PathEquals(r.AppPath, path));

    private void UpsertRule(AppRule rule)
    {
        var existing = FindRule(rule.AppPath);
        if (existing is null)
            _rules.Add(rule);
        else
        {
            existing.DisplayName = rule.DisplayName;
            existing.DownloadLimitBytesPerSecond = rule.DownloadLimitBytesPerSecond;
            existing.UploadLimitBytesPerSecond = rule.UploadLimitBytesPerSecond;
            existing.IsBlocked = rule.IsBlocked;
            existing.IsExecutionBlocked = rule.IsExecutionBlocked;
            existing.IsPinned = rule.IsPinned;
            existing.ExecutionRuleId = rule.ExecutionRuleId;
            existing.ExecutionGroupId = rule.ExecutionGroupId;
            existing.UpdatedAtUtc = rule.UpdatedAtUtc;
        }
    }

    private static bool HasAnyRule(AppRule rule) =>
        rule.DownloadLimitBytesPerSecond is > 0 || rule.UploadLimitBytesPerSecond is > 0
        || rule.IsBlocked || rule.IsExecutionBlocked || rule.IsPinned;

    private static bool PathEquals(string left, string right)
    {
        var leftIsSystem = string.Equals(left, ProcessCatalog.SystemProcessKey, StringComparison.OrdinalIgnoreCase);
        var rightIsSystem = string.Equals(right, ProcessCatalog.SystemProcessKey, StringComparison.OrdinalIgnoreCase);
        if (leftIsSystem || rightIsSystem)
            return leftIsSystem && rightIsSystem;
        return string.Equals(Path.GetFullPath(left), Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase);
    }

    private static string GetDisplayName(string path)
    {
        try
        {
            var description = FileVersionInfo.GetVersionInfo(path).FileDescription;
            return string.IsNullOrWhiteSpace(description) ? Path.GetFileNameWithoutExtension(path) : description.Trim();
        }
        catch
        {
            return Path.GetFileNameWithoutExtension(path);
        }
    }

    private static string GetBaseDisplayName(string displayed)
    {
        var value = displayed.TrimStart(' ', '↳');
        return value.Replace(" (در حال اجرا نیست)", string.Empty, StringComparison.Ordinal)
            .Replace(" (در فهرست / متوقف)", string.Empty, StringComparison.Ordinal);
    }

    private static string FormatRate(long? bytesPerSecond)
    {
        if (bytesPerSecond is null or <= 0)
            return "بدون محدودیت";
        if (bytesPerSecond >= 1024L * 1024L)
            return $"{bytesPerSecond.Value / (1024d * 1024d):0.##} MB/s";
        return $"{bytesPerSecond.Value / 1024d:0.##} KB/s";
    }
}
