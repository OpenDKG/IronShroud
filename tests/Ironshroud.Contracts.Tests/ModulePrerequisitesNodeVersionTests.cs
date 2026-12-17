// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts.Modules;
using Xunit;

namespace Ironshroud.Contracts.Tests;

/// <summary>
/// Covers the Node.js version discovery/validation helpers added for GitHub issue #69: Node 26 and
/// odd-numbered releases are not LTS and break DKG v10.1.2's installer, so the prerequisite report
/// must surface an actionable warning instead of pretending the toolchain is fine.
/// </summary>
public sealed class ModulePrerequisitesNodeVersionTests
{
    private const string FakePath = "C:\\fake";

    private static bool LooksLikeNode(string path) =>
        path.Contains("node", StringComparison.OrdinalIgnoreCase);

    [Theory]
    [InlineData("v22.14.0\n", 22, 14, 0)]
    [InlineData("v22.14.0\r\n", 22, 14, 0)]
    [InlineData("v10.1.2", 10, 1, 2)]
    [InlineData("22.14.0", 22, 14, 0)]
    [InlineData("v24.0.0", 24, 0, 0)]
    [InlineData("v20.1.0\n", 20, 1, 0)]
    public void ParseNodeVersion_ReadsNodeVersionOutput(string output, int major, int minor, int patch)
    {
        Assert.Equal(new Version(major, minor, patch), ModulePrerequisites.ParseNodeVersion(output));
    }

    [Theory]
    [InlineData("vabc")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    [InlineData("vv1.2.3")]
    [InlineData("not a version")]
    [InlineData("v")]
    public void ParseNodeVersion_ReturnsNullForUnparseableOutput(string? output)
    {
        Assert.Null(ModulePrerequisites.ParseNodeVersion(output));
    }

    [Fact]
    public void ReadNodeVersion_ReturnsNullWhenExecutableIsMissing()
    {
        var missing = Path.Combine(
            Path.GetTempPath(),
            "ironshroud-missing-node-" + Guid.NewGuid().ToString("N"));

        Assert.Null(ModulePrerequisites.ReadNodeVersion(missing));
    }

    [Theory]
    [InlineData(20, true)]
    [InlineData(22, true)]
    [InlineData(24, true)]
    [InlineData(18, false)]
    [InlineData(19, false)]
    [InlineData(21, false)]
    [InlineData(23, false)]
    [InlineData(25, false)]
    [InlineData(26, false)]
    [InlineData(27, false)]
    public void IsNodeLtsVersion_OnlyAcceptsSupportedLtsMajors(int major, bool expected)
    {
        Assert.Equal(expected, ModulePrerequisites.IsNodeLtsVersion(new Version(major, 0, 0)));
    }

    [Fact]
    public void IsNodeLtsVersion_AcceptsConcreteLtsVersions()
    {
        Assert.True(ModulePrerequisites.IsNodeLtsVersion(new Version(20, 1, 0)));
        Assert.True(ModulePrerequisites.IsNodeLtsVersion(new Version(22, 14, 0)));
        Assert.True(ModulePrerequisites.IsNodeLtsVersion(new Version(24, 0, 0)));
    }

    [Fact]
    public void IsNodeLtsVersion_ReturnsFalseForUnknownVersion()
    {
        Assert.False(ModulePrerequisites.IsNodeLtsVersion(null));
    }

    [Fact]
    public void ValidateNodeCompatibility_ReturnsNullForLts()
    {
        Assert.Null(ModulePrerequisites.ValidateNodeCompatibility(new Version(20, 1, 0)));
        Assert.Null(ModulePrerequisites.ValidateNodeCompatibility(new Version(22, 14, 0)));
        Assert.Null(ModulePrerequisites.ValidateNodeCompatibility(new Version(24, 0, 0)));
    }

    [Theory]
    [InlineData(26)]
    [InlineData(27)]
    [InlineData(30)]
    public void ValidateNodeCompatibility_WarnsForNodeTwentySixAndNewer(int major)
    {
        var warning = ModulePrerequisites.ValidateNodeCompatibility(new Version(major, 0, 0));

        Assert.NotNull(warning);
        Assert.Contains($"v{major}.x", warning!);
        Assert.Contains("LTS", warning!);
        Assert.Contains("DKG v10.1.2", warning!);
        Assert.Contains("requires Node.js LTS (20, 22, or 24)", warning!);
    }

    [Theory]
    [InlineData(21)]
    [InlineData(23)]
    [InlineData(25)]
    public void ValidateNodeCompatibility_WarnsForOddNonLtsMajors(int major)
    {
        var warning = ModulePrerequisites.ValidateNodeCompatibility(new Version(major, 0, 0));

        Assert.NotNull(warning);
        Assert.Contains($"v{major}.x", warning!);
        Assert.Contains("LTS", warning!);
    }

    [Theory]
    [InlineData(18)]
    [InlineData(19)]
    [InlineData(16)]
    public void ValidateNodeCompatibility_WarnsForTooOldNode(int major)
    {
        var warning = ModulePrerequisites.ValidateNodeCompatibility(new Version(major, 0, 0));

        Assert.NotNull(warning);
        Assert.Contains($"v{major}.x", warning!);
        Assert.Contains("LTS", warning!);
    }

    [Fact]
    public void ValidateNodeCompatibility_ReturnsNullWhenVersionUnknown()
    {
        var warning = ModulePrerequisites.ValidateNodeCompatibility(null);

        Assert.Null(warning);
    }

    [Fact]
    public void Probe_SurfacesCompatibilityWarningForNonLtsNode()
    {
        var report = ModulePrerequisites.Probe(
            FakePath,
            LooksLikeNode,
            readPythonVersion: null,
            readNodeVersion: _ => new Version(26, 0, 0));

        var node = FindTool(report, ModuleTool.Node);
        Assert.NotNull(node);
        Assert.True(node!.IsAvailable);

        Assert.NotNull(report.NodeCompatibilityWarning);
        Assert.Contains("26", report.NodeCompatibilityWarning!);
        Assert.Contains("LTS", report.NodeCompatibilityWarning!);
    }

    [Fact]
    public void Probe_DoesNotWarnForLtsNode()
    {
        var report = ModulePrerequisites.Probe(
            FakePath,
            LooksLikeNode,
            readPythonVersion: null,
            readNodeVersion: _ => new Version(22, 14, 0));

        var node = FindTool(report, ModuleTool.Node);
        Assert.NotNull(node);
        Assert.True(node!.IsAvailable);

        Assert.Null(report.NodeCompatibilityWarning);
    }

    [Fact]
    public void Probe_WithoutNodeVersionReader_StaysBackwardsCompatible()
    {
        var report = ModulePrerequisites.Probe(FakePath, LooksLikeNode, readPythonVersion: null);

        var node = FindTool(report, ModuleTool.Node);
        Assert.NotNull(node);
        Assert.True(node!.IsAvailable);

        Assert.Null(report.NodeCompatibilityWarning);
    }

    [Fact]
    public void ModulePrerequisiteReport_StillSupportsTheOriginalConstructor()
    {
        var report = new ModulePrerequisiteReport([]);

        Assert.Empty(report.Tools);
        Assert.Empty(report.RejectedPythonVersions);
        Assert.Null(report.NodeCompatibilityWarning);
        Assert.True(report.IsSatisfied);
    }

    private static ModuleToolStatus? FindTool(ModulePrerequisiteReport report, ModuleTool tool)
    {
        foreach (var status in report.Tools)
        {
            if (status.Tool == tool)
            {
                return status;
            }
        }

        return null;
    }
}
