// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Ironshroud.Contracts.Dkg;
using ModelContextProtocol.Server;

namespace Ironshroud.McpServer;

/// <summary>
/// Read-and-memory MCP tools bridging Ironshroud's cross-platform agent security findings with a local
/// OriginTrail DKG v10 Edge Node over loopback HTTP (Working Memory and Shared Working Memory only).
/// Never writes on-chain Verifiable Memory and never mutates firewall rules.
/// </summary>
[McpServerToolType]
public sealed class DkgMemoryTools
{
    private const string SchemaVersion = "1";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        MaxDepth = 16,
    };

    private static readonly HashSet<string> AllowedIndicatorTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "domain", "ip", "command", "package", "skill", "process",
    };

    private static readonly HashSet<string> AllowedSeverities = new(StringComparer.OrdinalIgnoreCase)
    {
        "low", "medium", "high", "critical",
    };

    private static readonly HashSet<string> AllowedActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "blocked", "alerted", "advised",
    };

    private static Func<DkgMemoryToolService> _serviceFactory = static () => new DkgMemoryToolService();

    internal static Func<DkgMemoryToolService> ServiceFactory
    {
        get => _serviceFactory;
        set => _serviceFactory = value ?? (static () => new DkgMemoryToolService());
    }

    [McpServerTool(Name = "ironshroud_dkg_status")]
    [Description("Return local OriginTrail DKG v10 Edge Node connectivity, agent DID/address identity, and known Context Graphs.")]
    public static Task<string> GetDkgStatus() =>
        GuardDkgAsync("ironshroud_dkg_status", async client =>
        {
            var identity = await client.GetIdentityAsync().ConfigureAwait(false);
            var graphs = identity.Verified
                ? await client.ListContextGraphsAsync().ConfigureAwait(false)
                : [];

            return new
            {
                schemaVersion = SchemaVersion,
                status = identity.Verified ? "OK" : "UNAVAILABLE",
                endpoint = client.BaseUri.AbsoluteUri,
                verified = identity.Verified,
                statusCode = identity.StatusCode,
                agentAddress = identity.AgentAddress,
                agentDid = identity.AgentDid,
                contextGraphCount = graphs.Count,
                contextGraphs = graphs.Select(g => new { id = g.Id, name = g.Name, accessPolicy = g.AccessPolicy }),
                detail = identity.Detail,
            };
        });

    [McpServerTool(Name = "ironshroud_query_threat_memory")]
    [Description("Query sanitized Ironshroud threat findings stored in a local DKG v10 Context Graph (working-memory or shared-working-memory). Advisory read-only.")]
    public static Task<string> QueryThreatMemory(
        [Description("Target Context Graph id (e.g. ironshroud-security-memory).")] string contextGraphId,
        [Description("Optional case-insensitive indicator substring filter (domain, IP, command, package, or skill).")] string? indicator = null,
        [Description("Memory view: 'shared-working-memory' (default) or 'working-memory'.")] string view = DkgMemoryClient.SharedWorkingMemoryView,
        [Description("Maximum number of matches to return (1..200, default 50).")] int limit = 50) =>
        GuardDkgAsync("ironshroud_query_threat_memory", async client =>
        {
            if (string.IsNullOrWhiteSpace(contextGraphId))
            {
                throw new ArgumentException("contextGraphId is required.", nameof(contextGraphId));
            }

            var result = await client.QueryThreatMemoryAsync(
                    contextGraphId.Trim(),
                    indicatorFilter: string.IsNullOrWhiteSpace(indicator) ? null : indicator.Trim(),
                    view: string.IsNullOrWhiteSpace(view) ? DkgMemoryClient.SharedWorkingMemoryView : view.Trim(),
                    limit: Math.Clamp(limit, 1, 200))
                .ConfigureAwait(false);

            return new
            {
                schemaVersion = SchemaVersion,
                status = result.Success ? "OK" : "UNAVAILABLE",
                contextGraphId = result.ContextGraphId,
                view = result.View,
                statusCode = result.StatusCode,
                matchCount = result.Matches.Count,
                matches = result.Matches,
                enforcesBlock = false,
                detail = result.Detail,
            };
        });

    [McpServerTool(Name = "ironshroud_record_threat_memory_wm")]
    [Description("Record and finalize a privacy-scrubbed PROV-O threat finding into private DKG v10 Working Memory (WM). Never writes on-chain Verifiable Memory.")]
    public static Task<string> RecordThreatMemoryWm(
        [Description("Target Context Graph id (created locally if missing).")] string contextGraphId,
        [Description("Knowledge asset name (1..120 chars matching [a-zA-Z0-9._-]).")] string assetName,
        [Description("Threat indicator (domain, IP, command, package, skill, or process).")] string indicator,
        [Description("Category such as c2-beaconing, suspicious-command, supply-chain, or prompt-injection.")] string category,
        [Description("Short summary describing what Ironshroud observed (auto-redacted for paths/tokens).")] string summary,
        [Description("Indicator type: domain, ip, command, package, skill, or process.")] string indicatorType = "domain",
        [Description("Severity: low, medium, high, or critical.")] string severity = "medium",
        [Description("Firewall/guard action: blocked, alerted, or advised.")] string actionTaken = "advised",
        [Description("Finalize the Working Memory assertion immediately (default true).")] bool finalize = true) =>
        GuardDkgAsync("ironshroud_record_threat_memory_wm", async client =>
        {
            if (string.IsNullOrWhiteSpace(contextGraphId))
            {
                throw new ArgumentException("contextGraphId is required.", nameof(contextGraphId));
            }

            if (string.IsNullOrWhiteSpace(assetName))
            {
                throw new ArgumentException("assetName is required.", nameof(assetName));
            }

            if (string.IsNullOrWhiteSpace(indicator))
            {
                throw new ArgumentException("indicator is required.", nameof(indicator));
            }

            if (string.IsNullOrWhiteSpace(category))
            {
                throw new ArgumentException("category is required.", nameof(category));
            }

            if (string.IsNullOrWhiteSpace(summary))
            {
                throw new ArgumentException("summary is required.", nameof(summary));
            }

            var normType = indicatorType.Trim().ToLowerInvariant();
            if (!AllowedIndicatorTypes.Contains(normType))
            {
                throw new ArgumentException($"Unsupported indicatorType '{indicatorType}'.", nameof(indicatorType));
            }

            var normSeverity = severity.Trim().ToLowerInvariant();
            if (!AllowedSeverities.Contains(normSeverity))
            {
                throw new ArgumentException($"Unsupported severity '{severity}'.", nameof(severity));
            }

            var normAction = actionTaken.Trim().ToLowerInvariant();
            if (!AllowedActions.Contains(normAction))
            {
                throw new ArgumentException($"Unsupported actionTaken '{actionTaken}'.", nameof(actionTaken));
            }

            var cgId = contextGraphId.Trim();
            var asset = assetName.Trim();
            await client.EnsureContextGraphAsync(cgId, cgId, "Ironshroud agent security memory", accessPolicy: 1)
                .ConfigureAwait(false);

            var finding = new DkgThreatFinding(
                FindingId: asset,
                Indicator: indicator.Trim(),
                IndicatorType: normType,
                Category: category.Trim(),
                Severity: normSeverity,
                Summary: summary.Trim(),
                ObservedUtc: DateTimeOffset.UtcNow,
                SourceComponent: "Ironshroud.McpServer",
                ActionTaken: normAction);

            var writeResult = await client.WriteFindingToWorkingMemoryAsync(
                    cgId,
                    asset,
                    finding,
                    finalize: finalize)
                .ConfigureAwait(false);

            return new
            {
                schemaVersion = SchemaVersion,
                status = writeResult.Success ? "OK" : "UNAVAILABLE",
                contextGraphId = writeResult.ContextGraphId,
                assetName = writeResult.AssetName,
                quadCount = writeResult.QuadCount,
                finalized = writeResult.Finalized,
                assertionUri = writeResult.AssertionUri,
                merkleRoot = writeResult.MerkleRoot,
                authorAddress = writeResult.AuthorAddress,
                kaUal = writeResult.KaUal,
                statusCode = writeResult.StatusCode,
                detail = writeResult.Detail,
            };
        });

    [McpServerTool(Name = "ironshroud_share_threat_memory_swm")]
    [Description("Explicitly promote/share a finalized Working Memory finding into Shared Working Memory (SWM) of a bound DKG Context Graph.")]
    public static Task<string> ShareThreatMemorySwm(
        [Description("Target Context Graph id.")] string contextGraphId,
        [Description("Finalized Working Memory knowledge asset name to share.")] string assetName) =>
        GuardDkgAsync("ironshroud_share_threat_memory_swm", async client =>
        {
            if (string.IsNullOrWhiteSpace(contextGraphId))
            {
                throw new ArgumentException("contextGraphId is required.", nameof(contextGraphId));
            }

            if (string.IsNullOrWhiteSpace(assetName))
            {
                throw new ArgumentException("assetName is required.", nameof(assetName));
            }

            var result = await client.ShareFindingToSharedWorkingMemoryAsync(
                    contextGraphId.Trim(),
                    assetName.Trim())
                .ConfigureAwait(false);

            return new
            {
                schemaVersion = SchemaVersion,
                status = result.Success ? "OK" : "UNAVAILABLE",
                contextGraphId = result.ContextGraphId,
                assetName = result.AssetName,
                swmShared = result.SwmShared,
                promotedCount = result.PromotedCount,
                isSealed = result.Sealed,
                publishReady = result.PublishReady,
                shareOperationId = result.ShareOperationId,
                statusCode = result.StatusCode,
                detail = result.Detail,
            };
        });

    private static async Task<string> GuardDkgAsync(string toolName, Func<DkgMemoryClient, Task<object?>> action)
    {
        var started = Stopwatch.GetTimestamp();
        try
        {
            var service = ServiceFactory();
            using var client = service.TryCreateClient();
            if (client is null)
            {
                McpAuditLog.Record(toolName, "UNAVAILABLE", ElapsedMs(started));
                return Serialize(new
                {
                    schemaVersion = SchemaVersion,
                    status = "UNAVAILABLE",
                    error = "Local DKG v10 home not found or IRONSHROUD_DKG_URL not configured.",
                    message = "Local DKG v10 Edge Node is unavailable. No data was fabricated.",
                });
            }

            var payload = await action(client).ConfigureAwait(false);
            var json = Serialize(payload);
            var status = ReadPayloadStatus(json);
            McpAuditLog.Record(toolName, status, ElapsedMs(started));
            return json;
        }
        catch (ArgumentException exception)
        {
            McpAuditLog.Record(toolName, "INVALID_INPUT", ElapsedMs(started));
            return Serialize(new
            {
                schemaVersion = SchemaVersion,
                status = "INVALID_INPUT",
                error = exception.Message,
            });
        }
        catch (Exception exception) when (exception is IOException or JsonException or UnauthorizedAccessException)
        {
            McpAuditLog.Record(toolName, "ERROR", ElapsedMs(started));
            return Serialize(new
            {
                schemaVersion = SchemaVersion,
                status = "ERROR",
                error = exception.Message,
            });
        }
    }

    private static string ReadPayloadStatus(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("status", out var statusProp) &&
                statusProp.ValueKind == JsonValueKind.String &&
                !string.IsNullOrWhiteSpace(statusProp.GetString()))
            {
                return statusProp.GetString()!;
            }
        }
        catch (JsonException)
        {
        }

        return "OK";
    }

    private static long ElapsedMs(long started) =>
        (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;

    private static string Serialize(object? value) =>
        JsonSerializer.Serialize(value, JsonOptions);
}
