namespace NetControl;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        var startInBackground = Environment.GetCommandLineArgs()
            .Skip(1)
            .Any(arg => string.Equals(arg, "--background", StringComparison.OrdinalIgnoreCase));

        using var mutex = new Mutex(initiallyOwned: true, name: "Local\\NetControl.SingleInstance", createdNew: out var isFirstInstance);
        if (!isFirstInstance)
        {
            if (!startInBackground)
            {
                MessageBox.Show(
                    "NetControl در حال اجراست. برای بازکردن پنجره، روی آیکون آن کنار ساعت ویندوز دوبار کلیک کن.",
                    "NetControl", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            return;
        }

        Application.Run(new MainForm(startInBackground));
        mutex.ReleaseMutex();
    }
}
