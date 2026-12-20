using System.Text.Json;
using NetControl.Models;

namespace NetControl.Services;

public sealed class RuleStore
{
    private readonly string _directory;
    private readonly string _filePath;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public RuleStore()
    {
        _directory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "NetControl");
        _filePath = Path.Combine(_directory, "rules.json");
    }

    public List<AppRule> Load()
    {
        try
        {
            if (!File.Exists(_filePath))
                return [];

            var json = File.ReadAllText(_filePath);
            return JsonSerializer.Deserialize<List<AppRule>>(json, JsonOptions) ?? [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            MessageBox.Show(
                $"فایل تنظیمات قابل خواندن نبود. برنامه با فهرست خالی اجرا می‌شود.\n\n{ex.Message}",
                "NetControl - تنظیمات",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return [];
        }
    }

    public void Save(IEnumerable<AppRule> rules)
    {
        Directory.CreateDirectory(_directory);
        var tempPath = _filePath + ".tmp";
        var json = JsonSerializer.Serialize(rules.OrderBy(r => r.DisplayName), JsonOptions);
        File.WriteAllText(tempPath, json);

        if (File.Exists(_filePath))
            File.Move(tempPath, _filePath, overwrite: true);
        else
            File.Move(tempPath, _filePath);
    }
}
