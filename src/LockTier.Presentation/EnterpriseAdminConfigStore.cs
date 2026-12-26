// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Core;

namespace LockTier.Presentation;

public sealed record EnterpriseAdminConfig(
    string SiemWebhookUrl = "",
    string FleetConsoleUrl = "http://127.0.0.1:8443/",
    bool EnforceOutboundDlp = true,
    bool EnforceInboundDlp = true,
    bool EnforceSemanticShield = true,
    int CircuitBreakerMaxDenials = 5,
    string? ProtectedFleetToken = null);

/// <summary>
/// Shared, symlink-safe, atomic local store for Enterprise Admin settings
/// (<c>enterprise-admin.json</c>) read by both the Desktop UI and CLI (<c>locktier gateway</c>).
/// Bearer tokens are stored strictly encrypted via <see cref="IApiKeyProtector"/> (DPAPI/Keychain/Secret Service)
/// and never in plaintext.
/// </summary>
public static class EnterpriseAdminConfigStore
{
    private const long MaxConfigBytes = 64 * 1024;
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly JsonDocumentOptions ParseOptions = new() { MaxDepth = 32 };

    public static string DefaultConfigPath()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "enterprise-admin.json");
        }

        var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        var baseDir = !string.IsNullOrWhiteSpace(xdg)
            ? xdg
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        return Path.Combine(baseDir, "locktier", "enterprise-admin.json");
    }

    public static EnterpriseAdminConfig Load(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultConfigPath() : path;
        if (!File.Exists(target) && string.IsNullOrWhiteSpace(path) && !OperatingSystem.IsWindows())
        {
            // Legacy Unix location fallback (~/.local/share/LockTier/enterprise-admin.json)
            var legacy = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "enterprise-admin.json");
            if (File.Exists(legacy))
            {
                target = legacy;
            }
        }

        try
        {
            if (!File.Exists(target) || StorageSafety.IsReparsePointInPath(target))
            {
                return new EnterpriseAdminConfig();
            }

            var info = new FileInfo(target);
            if (info.Length == 0 || info.Length > MaxConfigBytes)
            {
                return new EnterpriseAdminConfig();
            }

            using var stream = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            var raw = reader.ReadToEnd();
            using var doc = JsonDocument.Parse(raw, ParseOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new EnterpriseAdminConfig();
            }

            var cfg = JsonSerializer.Deserialize<EnterpriseAdminConfig>(raw);
            if (cfg is null)
            {
                return new EnterpriseAdminConfig();
            }

            return cfg with
            {
                SiemWebhookUrl = (cfg.SiemWebhookUrl ?? string.Empty).Trim(),
                FleetConsoleUrl = string.IsNullOrWhiteSpace(cfg.FleetConsoleUrl)
                    ? "http://127.0.0.1:8443/"
                    : cfg.FleetConsoleUrl.Trim(),
                CircuitBreakerMaxDenials = Math.Clamp(cfg.CircuitBreakerMaxDenials, 1, 100),
            };
        }
        catch
        {
            return new EnterpriseAdminConfig();
        }
    }

    public static (bool Saved, string PathOrError) Save(EnterpriseAdminConfig config, string? path = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        var target = string.IsNullOrWhiteSpace(path) ? DefaultConfigPath() : Path.GetFullPath(path);
        string? tmp = null;
        try
        {
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write Enterprise Admin config into a symlinked directory.");
                }

                Directory.CreateDirectory(dir);
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write Enterprise Admin config into a symlinked directory.");
                }
            }

            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked enterprise-admin.json path.");
            }

            var sanitized = config with
            {
                SiemWebhookUrl = (config.SiemWebhookUrl ?? string.Empty).Trim(),
                FleetConsoleUrl = string.IsNullOrWhiteSpace(config.FleetConsoleUrl)
                    ? "http://127.0.0.1:8443/"
                    : config.FleetConsoleUrl.Trim(),
                CircuitBreakerMaxDenials = Math.Clamp(config.CircuitBreakerMaxDenials, 1, 100),
            };

            tmp = $"{target}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(
                tmp,
                JsonSerializer.Serialize(sanitized, IndentedJson),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                }
            }

            File.Move(tmp, target, overwrite: true);
            tmp = null;
            return (true, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (false, ex.Message);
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

    public static string? TryProtectToken(string? plainToken, IApiKeyProtector? protector)
    {
        var trimmed = (plainToken ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed) || protector is null)
        {
            return null;
        }

        try
        {
            return protector.Protect(trimmed);
        }
        catch
        {
            return null;
        }
    }

    public static string TryUnprotectToken(string? protectedBase64, IApiKeyProtector? protector)
    {
        if (string.IsNullOrWhiteSpace(protectedBase64) || protector is null)
        {
            return string.Empty;
        }

        try
        {
            return (protector.Unprotect(protectedBase64) ?? string.Empty).Trim();
        }
        catch
        {
            return string.Empty;
        }
    }

    public static Uri? TryResolveSiemWebhookUri(LockTierLicenseInfo license, string? configPath = null)
    {
        if (license is null || !license.IsValid || !license.HasFeature("siem-export"))
        {
            return null;
        }

        var cfg = Load(configPath);
        if (string.IsNullOrWhiteSpace(cfg.SiemWebhookUrl))
        {
            return null;
        }

        if (Uri.TryCreate(cfg.SiemWebhookUrl, UriKind.Absolute, out var uri) &&
            (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
        {
            return uri;
        }

        return null;
    }
}
