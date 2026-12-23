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
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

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
            if (!File.Exists(target) || StorageSafety.IsReparsePointInPath(target))
            {
                return new ApprovedMcpAllowlistState(false, Array.Empty<string>());
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(target));
            var enforce = doc.RootElement.TryGetProperty("enforceApprovedOnly", out var e) && e.ValueKind == JsonValueKind.True;
            var servers = new List<string>();
            if (doc.RootElement.TryGetProperty("approvedServers", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in arr.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var val = item.GetString()?.Trim();
                        if (!string.IsNullOrWhiteSpace(val))
                        {
                            servers.Add(val);
                        }
                    }
                }
            }

            return new ApprovedMcpAllowlistState(
                enforce,
                servers.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray());
        }
        catch
        {
            return new ApprovedMcpAllowlistState(false, Array.Empty<string>());
        }
    }

    public static (bool Saved, string Message) Save(ApprovedMcpAllowlistState state, string? path = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        var target = string.IsNullOrWhiteSpace(path) ? DefaultAllowlistPath() : Path.GetFullPath(path);
        try
        {
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write approved-mcp.json into a symlinked directory.");
                }
            }

            if (File.Exists(target) && StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked approved-mcp.json path.");
            }

            var normalized = state.ApprovedServers
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Select(s => s.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            var payload = new
            {
                schema = "locktier.approved-mcp.v1",
                enforceApprovedOnly = state.EnforceApprovedOnly,
                approvedServers = normalized,
                updatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            };

            var tmp = $"{target}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(payload, IndentedJson), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmp, target, overwrite: true);
            return (true, target);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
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
            if (string.IsNullOrWhiteSpace(cfgPath) || !File.Exists(cfgPath) || StorageSafety.IsReparsePointInPath(cfgPath))
            {
                continue;
            }

            try
            {
                var raw = File.ReadAllText(cfgPath);
                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant()[..16];
                using var doc = JsonDocument.Parse(raw);

                JsonElement serversNode = default;
                var found = doc.RootElement.TryGetProperty("mcpServers", out serversNode) ||
                            doc.RootElement.TryGetProperty("servers", out serversNode);
                if (!found || serversNode.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (var prop in serversNode.EnumerateObject())
                {
                    results.Add(new DiscoveredMcpAsset(
                        ServerName: prop.Name,
                        SourceApp: app,
                        ConfigPath: cfgPath,
                        ConfigSha256: hash,
                        IsApproved: approvedSet.Contains(prop.Name)));
                }
            }
            catch
            {
                // Ignore malformed third-party JSON configs during passive inventory.
            }
        }

        return results;
    }
}
