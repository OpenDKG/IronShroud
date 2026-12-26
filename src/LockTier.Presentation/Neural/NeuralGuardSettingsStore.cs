// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Neural;
using LockTier.Core;

namespace LockTier.Presentation;

/// <summary>
/// Atomic, symlink-safe persistence for opt-in LockTier Neural Guard settings
/// (<c>neural-guard-settings.json</c>). Defaults to OFF so zero background resources are
/// used until the user explicitly enables it or Enterprise MDM enforces <c>ForceNeuralGuardOn</c>.
/// </summary>
public sealed class NeuralGuardSettingsStore
{
    private static readonly object FileIoGate = new();
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private readonly string _path;

    public NeuralGuardSettingsStore(string? localAppData = null)
    {
        var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        _path = Path.Combine(baseDir, "LockTier", "neural-guard-settings.json");
    }

    public string SettingsPath => _path;

    public static string DefaultModelDirectory()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        return Path.Combine(baseDir, "LockTier", "models", "neural-guard");
    }

    public static bool IsMdmForceOnActive()
    {
        var managed = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        return managed.IsEnforced && managed.ForceNeuralGuardOn;
    }

    public NeuralGuardSettings Load()
    {
        var settings = new NeuralGuardSettings();
        try
        {
            lock (FileIoGate)
            {
                if (File.Exists(_path) && !StorageSafety.IsReparsePointInPath(_path))
                {
                    using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    using var reader = new StreamReader(stream, Encoding.UTF8);
                    var loaded = JsonSerializer.Deserialize<NeuralGuardSettings>(reader.ReadToEnd(), JsonOptions);
                    if (loaded is not null)
                    {
                        settings = loaded;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        var managed = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (managed.IsEnforced && managed.ForceNeuralGuardOn)
        {
            settings = settings with { Enabled = true, StartWithWindows = true };
        }

        return settings;
    }

    public bool Save(NeuralGuardSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        string? tmp = null;
        try
        {
            lock (FileIoGate)
            {
                var dir = Path.GetDirectoryName(_path);
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    if (StorageSafety.IsReparsePointInPath(dir))
                    {
                        return false;
                    }

                    Directory.CreateDirectory(dir);
                }

                if (StorageSafety.IsReparsePointInPath(_path))
                {
                    return false;
                }

                var tmpFile = $"{_path}.{Guid.NewGuid():N}.tmp";
                tmp = tmpFile;
                File.WriteAllText(tmpFile, JsonSerializer.Serialize(settings, JsonOptions), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                for (var attempt = 0; attempt < 5; attempt++)
                {
                    try
                    {
                        File.Move(tmpFile, _path, overwrite: true);
                        tmp = null;
                        return true;
                    }
                    catch (Exception ex) when (attempt < 4 && (ex is IOException or UnauthorizedAccessException))
                    {
                        Thread.Sleep(20 * (attempt + 1));
                    }
                }

                return false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
        finally
        {
            if (tmp is not null)
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch
                {
                }
            }
        }
    }
}
