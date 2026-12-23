// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

/// <summary>
/// Persisted Layer 10 Clipboard Shield preferences so user toggles survive app restarts and upgrades.
/// </summary>
public sealed record ClipboardShieldSettings(
    bool Enabled = true,
    bool ClickFixEnabled = true,
    bool CryptoClipperEnabled = true,
    bool AutoClearOnThreat = true,
    bool StrictRemotePipeBlock = false,
    bool SecretAutoClearEnabled = true,
    int SecretClearSeconds = 45)
{
    public static ClipboardShieldSettings Default { get; } = new();
}

/// <summary>
/// Atomic local-storage persistence for Layer 10 Clipboard Shield preferences
/// (<c>clipboard-shield-settings.json</c> under <c>%LOCALAPPDATA%/LockTier</c>).
/// </summary>
public sealed class ClipboardShieldSettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private static readonly int[] AllowedClearDelays = [0, 15, 30, 45, 60];

    private readonly object _gate = new();
    private readonly string _path;

    public ClipboardShieldSettingsStore(string? path = null)
    {
        _path = path ?? DefaultPath;
    }

    public static string DefaultPath
    {
        get
        {
            var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(baseDir))
            {
                baseDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    ".local",
                    "share");
            }

            return Path.Combine(baseDir, "LockTier", "clipboard-shield-settings.json");
        }
    }

    public string FilePath => _path;

    public ClipboardShieldSettings Load()
    {
        lock (_gate)
        {
            try
            {
                if (!File.Exists(_path))
                {
                    return ClipboardShieldSettings.Default;
                }

                var loaded = JsonSerializer.Deserialize<ClipboardShieldSettings>(
                    File.ReadAllText(_path, Encoding.UTF8),
                    JsonOptions);
                if (loaded is null)
                {
                    return ClipboardShieldSettings.Default;
                }

                var seconds = AllowedClearDelays.Contains(loaded.SecretClearSeconds)
                    ? loaded.SecretClearSeconds
                    : ClipboardShieldSettings.Default.SecretClearSeconds;

                return loaded with { SecretClearSeconds = seconds };
            }
            catch (Exception exception) when (exception is
                IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
            {
                return ClipboardShieldSettings.Default;
            }
        }
    }

    public bool Save(ClipboardShieldSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var normalized = settings with
        {
            SecretClearSeconds = AllowedClearDelays.Contains(settings.SecretClearSeconds)
                ? settings.SecretClearSeconds
                : ClipboardShieldSettings.Default.SecretClearSeconds,
        };

        lock (_gate)
        {
            string? tempPath = null;
            try
            {
                var directory = Path.GetDirectoryName(_path);
                if (!string.IsNullOrEmpty(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                tempPath = $"{_path}.{Guid.NewGuid():N}.tmp";
                var json = JsonSerializer.Serialize(normalized, JsonOptions);
                File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                File.Move(tempPath, _path, overwrite: true);
                tempPath = null;
                return true;
            }
            catch (Exception exception) when (exception is
                IOException or UnauthorizedAccessException or NotSupportedException)
            {
                return false;
            }
            finally
            {
                if (tempPath is not null)
                {
                    try { File.Delete(tempPath); } catch { /* best effort cleanup */ }
                }
            }
        }
    }
}
