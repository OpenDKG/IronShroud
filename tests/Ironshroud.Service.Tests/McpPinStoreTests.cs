// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using Ironshroud.Contracts.Ipc;
using Ironshroud.Service;
using Xunit;

namespace Ironshroud.Service.Tests;

public sealed class McpPinStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ironshroud-mcppin-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public void Records_baseline_pin_and_blocks_tool_or_executable_drift()
    {
        var store = new McpPinStore(Path.Combine(_dir, "mcp-pins.json"));
        var baseline = new McpVerifyPinRequest
        {
            ServerId = "filesystem",
            ExecutablePath = @"C:\Tools\fs-server.exe",
            ExecutableSha256 = "aaaa",
            ArgsSha256 = "bbbb",
            ProtocolEra = "2026-07-28",
            Tools =
            [
                new McpPinToolDigest { Name = "read_file", DefinitionSha256 = "1111", InputSchemaSha256 = "2222" },
            ],
        };

        var first = store.VerifyOrRecord(baseline, "S-1-5-21-test");
        Assert.Equal(1, first.PinRevision);
        Assert.False(first.RequiresApproval);
        Assert.Equal(["read_file"], first.Approved);
        Assert.Empty(first.Blocked);

        var unchanged = store.VerifyOrRecord(baseline, "S-1-5-21-test");
        Assert.Equal(1, unchanged.PinRevision);
        Assert.False(unchanged.RequiresApproval);
        Assert.Equal(["read_file"], unchanged.Approved);

        var addedTool = baseline with
        {
            Tools =
            [
                new McpPinToolDigest { Name = "read_file", DefinitionSha256 = "1111", InputSchemaSha256 = "2222" },
                new McpPinToolDigest { Name = "delete_all", DefinitionSha256 = "3333", InputSchemaSha256 = "4444" },
            ],
        };
        var driftedTool = store.VerifyOrRecord(addedTool, "S-1-5-21-test");
        Assert.True(driftedTool.RequiresApproval);
        Assert.Equal(["read_file"], driftedTool.Approved);
        Assert.Equal(["delete_all"], driftedTool.Blocked);

        var driftedExe = baseline with { ExecutableSha256 = "cccc" };
        var blockedExe = store.VerifyOrRecord(driftedExe, "S-1-5-21-test");
        Assert.True(blockedExe.RequiresApproval);
        Assert.Empty(blockedExe.Approved);
        Assert.Equal(["read_file"], blockedExe.Blocked);
    }

    [Fact]
    public void Rejects_empty_baseline_and_fails_closed_on_corrupted_store()
    {
        var path = Path.Combine(_dir, "mcp-pins-corrupt.json");
        var store = new McpPinStore(path);

        var emptyBaseline = store.VerifyOrRecord(new McpVerifyPinRequest { ServerId = "faketest" }, "S-1-5-21-test");
        Assert.True(emptyBaseline.RequiresApproval);
        Assert.Equal(0, emptyBaseline.PinRevision);

        Directory.CreateDirectory(_dir);
        File.WriteAllText(path, "{ corrupted json ");

        var corruptCheck = store.VerifyOrRecord(new McpVerifyPinRequest
        {
            ServerId = "filesystem",
            ExecutableSha256 = "aaaa",
            Tools = [new McpPinToolDigest { Name = "read_file", DefinitionSha256 = "1111", InputSchemaSha256 = "2222" }],
        }, "S-1-5-21-test");

        Assert.True(corruptCheck.RequiresApproval);
        Assert.Empty(corruptCheck.Approved);
        Assert.Equal(["read_file"], corruptCheck.Blocked);
    }
}
