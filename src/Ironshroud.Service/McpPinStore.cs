// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using Ironshroud.Contracts.Ipc;

namespace Ironshroud.Service;

/// <summary>
/// Service-owned MCP server and tool-definition pin store for <c>mcp.verify_pin</c>.
/// Records the initial baseline pin per <c>serverId</c> and blocks any subsequent executable,
/// argument, or tool-schema drift until explicitly re-approved.
/// </summary>
public sealed class McpPinStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _path;
    private readonly Lock _gate = new();

    public McpPinStore(string? path = null)
    {
        _path = path ?? PrivacyShieldPaths.Resolve("mcp-pins.json");
    }

    public McpVerifyPinResponse VerifyOrRecord(McpVerifyPinRequest request, string actorSid)
    {
        ArgumentNullException.ThrowIfNull(request);
        var serverId = request.ServerId.Trim();
        if (string.IsNullOrWhiteSpace(serverId))
        {
            return new McpVerifyPinResponse
            {
                PinRevision = 0,
                Approved = [],
                Blocked = request.Tools.Select(t => t.Name).Where(n => !string.IsNullOrWhiteSpace(n)).ToArray(),
                Reason = "serverId is required.",
                RequiresApproval = true,
            };
        }

        lock (_gate)
        {
            var requestedTools = request.Tools
                .Where(t => !string.IsNullOrWhiteSpace(t.Name))
                .ToArray();

            // K40: Fail closed when an existing pin store is corrupted or unreadable instead of
            // silently resetting to an empty store (which would open a re-pin window).
            if (!TryLoadLocked(out var document))
            {
                return new McpVerifyPinResponse
                {
                    PinRevision = 0,
                    Approved = [],
                    Blocked = requestedTools.Select(t => t.Name).ToArray(),
                    Reason = "MCP pin store is corrupted or unreadable; failing closed.",
                    RequiresApproval = true,
                };
            }

            if (!document.Servers.TryGetValue(serverId, out var existing))
            {
                // K30 / K64: Reject empty baseline registrations (missing both executable hash and tool digests)
                // so a caller cannot poison a serverId with a blank baseline.
                if (string.IsNullOrWhiteSpace(request.ExecutableSha256) && requestedTools.Length == 0)
                {
                    return new McpVerifyPinResponse
                    {
                        PinRevision = 0,
                        Approved = [],
                        Blocked = [],
                        Reason = "Baseline pin requires an executable SHA-256 or at least one tool digest.",
                        RequiresApproval = true,
                    };
                }

                var record = new PinnedServerRecord
                {
                    ServerId = serverId,
                    PinRevision = 1,
                    ExecutablePath = request.ExecutablePath,
                    ExecutableSha256 = request.ExecutableSha256,
                    ArgsSha256 = request.ArgsSha256,
                    ProtocolEra = request.ProtocolEra,
                    UpdatedBy = actorSid,
                    UpdatedUtc = DateTimeOffset.UtcNow,
                    Tools = requestedTools.ToDictionary(
                        t => t.Name,
                        t => new PinnedToolRecord(t.DefinitionSha256, t.InputSchemaSha256),
                        StringComparer.Ordinal),
                };

                document.Servers[serverId] = record;
                if (!SaveLocked(document))
                {
                    return new McpVerifyPinResponse
                    {
                        PinRevision = 0,
                        Approved = [],
                        Blocked = requestedTools.Select(t => t.Name).ToArray(),
                        Reason = "Failed to persist MCP baseline pin; failing closed.",
                        RequiresApproval = true,
                    };
                }

                return new McpVerifyPinResponse
                {
                    PinRevision = record.PinRevision,
                    Approved = requestedTools.Select(t => t.Name).ToArray(),
                    Blocked = [],
                    Reason = "Baseline pin recorded for server.",
                    RequiresApproval = false,
                };
            }

            if (!HashMatches(existing.ExecutableSha256, request.ExecutableSha256) ||
                !HashMatches(existing.ArgsSha256, request.ArgsSha256))
            {
                return new McpVerifyPinResponse
                {
                    PinRevision = existing.PinRevision,
                    Approved = [],
                    Blocked = requestedTools.Select(t => t.Name).ToArray(),
                    Reason = "Server executable or arguments changed since pinned revision.",
                    RequiresApproval = true,
                };
            }

            var approved = new List<string>(requestedTools.Length);
            var blocked = new List<string>();
            foreach (var tool in requestedTools)
            {
                if (existing.Tools.TryGetValue(tool.Name, out var pinned) &&
                    HashMatches(pinned.DefinitionSha256, tool.DefinitionSha256) &&
                    HashMatches(pinned.InputSchemaSha256, tool.InputSchemaSha256))
                {
                    approved.Add(tool.Name);
                }
                else
                {
                    blocked.Add(tool.Name);
                }
            }

            var reason = blocked.Count == 0
                ? "All tools match pinned definitions."
                : $"{string.Join(", ", blocked)} is new or changed";

            return new McpVerifyPinResponse
            {
                PinRevision = existing.PinRevision,
                Approved = approved,
                Blocked = blocked,
                Reason = reason,
                RequiresApproval = blocked.Count > 0,
            };
        }
    }

    private static bool HashMatches(string? expected, string? actual) =>
        string.Equals(expected?.Trim() ?? string.Empty, actual?.Trim() ?? string.Empty, StringComparison.OrdinalIgnoreCase);

    private bool TryLoadLocked(out PinDocument document)
    {
        try
        {
            if (!File.Exists(_path))
            {
                document = new PinDocument();
                return true;
            }

            var parsed = JsonSerializer.Deserialize<PinDocument>(File.ReadAllText(_path), JsonOptions);
            if (parsed is null)
            {
                document = new PinDocument();
                return false;
            }

            // System.Text.Json replaces the initialized dictionary with a default case-sensitive one,
            // losing OrdinalIgnoreCase; rebuild it so serverId casing cannot open a new baseline.
            var servers = new Dictionary<string, PinnedServerRecord>(StringComparer.OrdinalIgnoreCase);
            if (parsed.Servers is not null)
            {
                foreach (var pair in parsed.Servers)
                {
                    if (!string.IsNullOrWhiteSpace(pair.Key) && pair.Value is not null)
                    {
                        servers[pair.Key.Trim()] = pair.Value;
                    }
                }
            }

            parsed.Servers = servers;
            document = parsed;
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            document = new PinDocument();
            return false;
        }
    }

    private bool SaveLocked(PinDocument document)
    {
        try
        {
            var directory = Path.GetDirectoryName(_path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var temp = _path + ".tmp-" + Guid.NewGuid().ToString("N");
            File.WriteAllText(
                temp,
                JsonSerializer.Serialize(document, JsonOptions),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            ServiceFiles.SetOwnerOnly(temp);
            File.Move(temp, _path, overwrite: true);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private sealed class PinDocument
    {
        public Dictionary<string, PinnedServerRecord> Servers { get; set; } =
            new(StringComparer.OrdinalIgnoreCase);
    }

    private sealed class PinnedServerRecord
    {
        public string ServerId { get; set; } = string.Empty;
        public int PinRevision { get; set; }
        public string ExecutablePath { get; set; } = string.Empty;
        public string ExecutableSha256 { get; set; } = string.Empty;
        public string ArgsSha256 { get; set; } = string.Empty;
        public string ProtocolEra { get; set; } = string.Empty;
        public string UpdatedBy { get; set; } = string.Empty;
        public DateTimeOffset UpdatedUtc { get; set; }
        public Dictionary<string, PinnedToolRecord> Tools { get; set; } =
            new(StringComparer.Ordinal);
    }

    private sealed record PinnedToolRecord(string DefinitionSha256, string InputSchemaSha256);
}
