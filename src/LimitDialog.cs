namespace NetControl;

public sealed class LimitDialog : Form
{
    private readonly TextBox _downloadBox = new();
    private readonly TextBox _uploadBox = new();

    public long? DownloadBytesPerSecond { get; private set; }
    public long? UploadBytesPerSecond { get; private set; }

    public LimitDialog(string appName, long? currentDownload, long? currentUpload)
    {
        Text = "محدودیت سرعت اینترنت";
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        RightToLeft = RightToLeft.Yes;
        RightToLeftLayout = true;
        Font = new Font("Segoe UI", 9.5f);
        ClientSize = new Size(500, 330);
        MinimumSize = new Size(500, 330);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(18),
            ColumnCount = 1,
            RowCount = 6,
            AutoScroll = true,
            AutoScrollMinSize = new Size(0, 390)
        };
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 64));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 64));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 82));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        Controls.Add(root);

        root.Controls.Add(new Label
        {
            Text = appName,
            AutoEllipsis = true,
            Dock = DockStyle.Fill,
            Font = new Font("Segoe UI Semibold", 10.5f, FontStyle.Bold)
        }, 0, 0);

        root.Controls.Add(new Label
        {
            Text = "سرعت را برحسب KB/s وارد کن. مقدار صفر یعنی بدون محدودیت.",
            Dock = DockStyle.Fill,
            ForeColor = Color.FromArgb(90, 104, 120)
        }, 0, 1);

        AddRateRow(root, 2, "حداکثر دانلود (KB/s)", _downloadBox, currentDownload);
        AddRateRow(root, 3, "حداکثر آپلود (KB/s)", _uploadBox, currentUpload);

        root.Controls.Add(new Label
        {
            Text = "نکته: برای شناسایی دقیق برنامه، اتصال‌های جدید آن ردیابی می‌شوند. اگر برنامه از قبل باز بوده، یک‌بار آن را ببند و دوباره اجرا کن. مقدارها برحسب KB/s هستند؛ برای مثال 1024 یعنی حدود 1 MB/s.",
            Dock = DockStyle.Fill,
            AutoSize = false,
            ForeColor = Color.FromArgb(168, 104, 24),
            Font = new Font("Segoe UI", 8.5f),
            TextAlign = ContentAlignment.MiddleRight
        }, 0, 4);

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false
        };
        var save = new Button { Text = "ذخیره", DialogResult = DialogResult.None, Width = 100, Height = 32 };
        save.Click += (_, _) => SaveValues();
        var cancel = new Button { Text = "انصراف", DialogResult = DialogResult.Cancel, Width = 100, Height = 32 };
        buttons.Controls.Add(save);
        buttons.Controls.Add(cancel);
        root.Controls.Add(buttons, 0, 5);

        AcceptButton = save;
        CancelButton = cancel;
    }

    private static void AddRateRow(TableLayoutPanel parent, int row, string label, TextBox box, long? current)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42));
        panel.Controls.Add(new Label { Text = label, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
        box.Dock = DockStyle.Fill;
        box.Text = current is > 0 ? (current.Value / 1024d).ToString("0.##", System.Globalization.CultureInfo.InvariantCulture) : "0";
        box.TextAlign = HorizontalAlignment.Center;
        box.BorderStyle = BorderStyle.FixedSingle;
        panel.Controls.Add(box, 1, 0);
        parent.Controls.Add(panel, 0, row);
    }

    private void SaveValues()
    {
        if (!TryParseRate(_downloadBox.Text, out var download) || !TryParseRate(_uploadBox.Text, out var upload))
        {
            MessageBox.Show("مقدار سرعت باید عددی بزرگ‌تر یا مساوی صفر باشد.", "مقدار نامعتبر",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        DownloadBytesPerSecond = download == 0 ? null : download;
        UploadBytesPerSecond = upload == 0 ? null : upload;
        DialogResult = DialogResult.OK;
        Close();
    }

    private static bool TryParseRate(string text, out long bytesPerSecond)
    {
        bytesPerSecond = 0;
        if (!decimal.TryParse(text.Trim(), System.Globalization.NumberStyles.Number,
                System.Globalization.CultureInfo.InvariantCulture, out var kbPerSecond)
            || kbPerSecond < 0 || kbPerSecond > 10_000_000)
            return false;

        var bytes = kbPerSecond * 1024m;
        if (bytes > long.MaxValue)
            return false;
        bytesPerSecond = (long)Math.Round(bytes, MidpointRounding.AwayFromZero);
        return true;
    }
}
