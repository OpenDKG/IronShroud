// SPDX-License-Identifier: GPL-3.0-or-later
namespace Ironshroud.Contracts.Ipc;

/// <summary>Digest of a single MCP tool definition reported by Ironshroud.McpGuard.</summary>
public sealed record McpPinToolDigest
{
    public string Name { get; init; } = string.Empty;

    public string DefinitionSha256 { get; init; } = string.Empty;

    public string Description { get; init; } = string.Empty;

    public string InputSchemaSha256 { get; init; } = string.Empty;
}

/// <summary>Request payload for the <c>mcp.verify_pin</c> IPC command.</summary>
public sealed record McpVerifyPinRequest
{
    public string ServerId { get; init; } = string.Empty;

    public string ExecutablePath { get; init; } = string.Empty;

    public string ExecutableSha256 { get; init; } = string.Empty;

    public string ArgsSha256 { get; init; } = string.Empty;

    public string Cwd { get; init; } = string.Empty;

    public IReadOnlyList<string> EnvKeys { get; init; } = [];

    public string ProtocolEra { get; init; } = string.Empty;

    public IReadOnlyList<McpPinToolDigest> Tools { get; init; } = [];
}

/// <summary>Response payload returned by the <c>mcp.verify_pin</c> IPC command.</summary>
public sealed record McpVerifyPinResponse
{
    public int PinRevision { get; init; }

    public IReadOnlyList<string> Approved { get; init; } = [];

    public IReadOnlyList<string> Blocked { get; init; } = [];

    public string Reason { get; init; } = string.Empty;

    public bool RequiresApproval { get; init; }
}
