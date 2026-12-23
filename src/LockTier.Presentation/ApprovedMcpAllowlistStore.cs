// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record DiscoveredMcpAsset(
    string ServerName,
    string SourceApp,
    string ConfigPath,
    string ConfigSha256,
    bool IsApproved);

public sealed record ApprovedMcpAllowlistState(
    bool EnforceApprovedOnly,
    IReadOnlyList<string> ApprovedServers);

/// <summary>
/// Local-only Shadow AI &amp; MCP Asset Discovery + Approved MCP Server Allowlist store.
/// Scans known AI coding-agent config files offline (zero network) and persists org-approved
/// MCP server names to <c>approved-mcp.json</c>.
/// </summary>
public static class ApprovedMcpAllowlistStore
{
    private const long MaxAllowlistBytes = 1024 * 1024;
    private const long MaxMcpConfigBytes = 16 * 1024 * 1024;
    private const int MaxApprovedServerNameLength = 128;
    private const int MaxDiscoveredServerNameLength = 256;
    private const int MaxDiscoveredAssets = 4096;

    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly JsonDocumentOptions ParseOptions = new() { MaxDepth = 64 };

    public static string DefaultAllowlistPath()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "approved-mcp.json");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "approved-mcp.json");
    }

    public static ApprovedMcpAllowlistState Load(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultAllowlistPath() : path;
        try
        {
            if (!File.Exists(target))
            {
                return new ApprovedMcpAllowlistState(false, Array.Empty<string>());
            }

            // An existing allowlist file that cannot be trusted or parsed must not silently
            // downgrade enforcement to advisory: fail closed with no servers approved.
            if (StorageSafety.IsReparsePointInPath(target))
            {
                return FailClosedState();
            }

            if (new FileInfo(target).Length > MaxAllowlistBytes)
            {
                return FailClosedState();
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(target), ParseOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || HasDuplicateProperties(doc.RootElement))
            {
                return FailClosedState();
            }

            var enforce = false;
            if (doc.RootElement.TryGetProperty("enforceApprovedOnly", out var e))
            {
                if (e.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                {
                    return FailClosedState();
                }

                enforce = e.GetBoolean();
            }

            var servers = new List<string>();
            if (doc.RootElement.TryGetProperty("approvedServers", out var arr))
            {
                if (arr.ValueKind != JsonValueKind.Array)
                {
                    return FailClosedState();
                }

                foreach (var item in arr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                    {
                        return FailClosedState();
                    }

                    var val = item.GetString()?.Trim();
                    if (string.IsNullOrWhiteSpace(val) || !IsSafeServerName(val, MaxApprovedServerNameLength))
                    {
                        return FailClosedState();
                    }

                    servers.Add(val);
                }
            }

            return new ApprovedMcpAllowlistState(
                enforce,
                servers.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray());
        }
        catch
        {
            return FailClosedState();
        }
    }

    public static (bool Saved, string Message) Save(ApprovedMcpAllowlistState state, string? path = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        var target = string.IsNullOrWhiteSpace(path) ? DefaultAllowlistPath() : Path.GetFullPath(path);
        string? tmp = null;
        try
        {
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write approved-mcp.json into a symlinked directory.");
                }

                Directory.CreateDirectory(dir);
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write approved-mcp.json into a symlinked directory.");
                }
            }

            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked approved-mcp.json path.");
            }

            var normalized = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawName in state.ApprovedServers)
            {
                if (string.IsNullOrWhiteSpace(rawName))
                {
                    continue;
                }

                var trimmed = rawName.Trim();
                if (!IsSafeServerName(trimmed, MaxApprovedServerNameLength))
                {
                    return (false, "Refused to save an invalid approved server name (control/format characters or length limit).");
                }

                if (seen.Add(trimmed))
                {
                    normalized.Add(trimmed);
                }
            }

            var ordered = normalized.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray();
            var payload = new
            {
                schema = "locktier.approved-mcp.v1",
                enforceApprovedOnly = state.EnforceApprovedOnly,
                approvedServers = ordered,
                updatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            };

            tmp = $"{target}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(payload, IndentedJson), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked approved-mcp.json path.");
            }

            File.Move(tmp, target, overwrite: true);
            tmp = null;
            return (true, target);
        }
        catch (Exception ex)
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
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    public static IReadOnlyList<DiscoveredMcpAsset> DiscoverLocalMcpAssets(
        ApprovedMcpAllowlistState allowlist,
        string? userProfile = null)
    {
        var profile = string.IsNullOrWhiteSpace(userProfile)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : userProfile;
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var approvedSet = new HashSet<string>(allowlist.ApprovedServers, StringComparer.OrdinalIgnoreCase);

        var candidates = new (string App, string Path)[]
        {
            ("Claude Desktop", Path.Combine(appData, "Claude", "claude_desktop_config.json")),
            ("Claude Code", Path.Combine(profile, ".claude.json")),
            ("Cursor", Path.Combine(profile, ".cursor", "mcp.json")),
            ("Windsurf", Path.Combine(profile, ".codeium", "windsurf", "mcp_config.json")),
            ("Antigravity", Path.Combine(profile, ".gemini", "antigravity", "mcp_config.json")),
            ("VS Code", Path.Combine(appData, "Code", "User", "mcp.json")),
        };

        var results = new List<DiscoveredMcpAsset>();
        foreach (var (app, cfgPath) in candidates)
        {
            if (results.Count >= MaxDiscoveredAssets)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(cfgPath) || !File.Exists(cfgPath) || StorageSafety.IsReparsePointInPath(cfgPath))
            {
                continue;
            }

            try
            {
                if (new FileInfo(cfgPath).Length > MaxMcpConfigBytes)
                {
                    continue;
                }

                var raw = File.ReadAllText(cfgPath);
                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant()[..16];
                using var doc = JsonDocument.Parse(raw, ParseOptions);
                if (doc.RootElement.ValueKind != JsonValueKind.Object || HasDuplicateProperties(doc.RootElement))
                {
                    continue;
                }

                JsonElement serversNode = default;
                var found = doc.RootElement.TryGetProperty("mcpServers", out serversNode) ||
                            doc.RootElement.TryGetProperty("servers", out serversNode);
                if (!found || serversNode.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (var prop in serversNode.EnumerateObject())
                {
                    if (results.Count >= MaxDiscoveredAssets)
                    {
                        break;
                    }

                    var name = prop.Name.Length > MaxDiscoveredServerNameLength
                        ? prop.Name[..MaxDiscoveredServerNameLength]
                        : prop.Name;
                    results.Add(new DiscoveredMcpAsset(
                        ServerName: name,
                        SourceApp: app,
                        ConfigPath: cfgPath,
                        ConfigSha256: hash,
                        IsApproved: IsSafeServerName(prop.Name, MaxApprovedServerNameLength) && approvedSet.Contains(prop.Name)));
                }
            }
            catch
            {
                // Ignore malformed or oversized third-party JSON configs during passive inventory.
            }
        }

        return results;
    }

    private static ApprovedMcpAllowlistState FailClosedState() =>
        new(EnforceApprovedOnly: true, ApprovedServers: Array.Empty<string>());

    private static bool IsSafeServerName(string value, int maxLength)
    {
        if (value.Length == 0 || value.Length > maxLength)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format)
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var prop in element.EnumerateObject())
            {
                if (!names.Add(prop.Name) || HasDuplicateProperties(prop.Value))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDuplicateProperties(item))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
