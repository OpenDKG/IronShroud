// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Ironshroud.Contracts.Blackbox;
using Xunit;

namespace Ironshroud.Contracts.Tests;

public sealed class DkgLogPathResolutionTests
{
    private const string FakeLocalAppData = "/fake/appdata";

    private static StringComparer PathComparer =>
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    [Fact]
    public void CandidateLogPaths_PlacesTrimmedDkgHomeEnvironmentFirst()
    {
        var envHome = "/fake/env/dkg";

        var paths = DkgHomeResolver.CandidateLogPaths(
            FakeLocalAppData,
            "  " + envHome + "  ",
            "/fake/user",
            _ => null);

        AssertPathEqual(Path.Combine(envHome, "daemon.log"), paths[0]);
        AssertPathEqual(Path.Combine(envHome, "logs", "daemon.log"), paths[1]);
        AssertPathEqual(Path.Combine(envHome, "dkg-daemon.log"), paths[2]);
        AssertHomeVariantsInOrder(paths, envHome);
    }

    [Fact]
    public void CandidateLogPaths_UsesHermesConfiguredHomeBeforeCandidateHomes()
    {
        var envHome = "/fake/env/dkg";
        var configuredHome = @"C:\cfg\dkg";
        var hermesConfigPath = Path.Combine(FakeLocalAppData, "hermes", "config.yaml");

        var paths = DkgHomeResolver.CandidateLogPaths(
            FakeLocalAppData,
            envHome,
            "/fake/user",
            path => PathComparer.Equals(path, hermesConfigPath)
                ? @"dkg_home: C:\cfg\dkg"
                : null);

        var envLastIndex = IndexOf(paths, Path.Combine(envHome, "dkg-daemon.log"));
        var configuredIndex = IndexOf(paths, Path.Combine(configuredHome, "daemon.log"));
        var bundledIndex = IndexOf(
            paths,
            Path.Combine(DkgHomeResolver.BundledBlackboxHome(FakeLocalAppData), "daemon.log"));

        Assert.True(configuredIndex >= 0, MissingPathMessage(paths, configuredHome));
        Assert.True(configuredIndex > envLastIndex, "Configured home should come after DKG_HOME.");
        Assert.True(configuredIndex < bundledIndex, "Configured home should come before candidate homes.");
        AssertHomeVariantsInOrder(paths, configuredHome);
    }

    [Fact]
    public void CandidateLogPaths_ProducesCandidatesForEveryKnownHome()
    {
        var paths = DkgHomeResolver.CandidateLogPaths(FakeLocalAppData, null, null, _ => null);

        var knownHomes = new[]
        {
            DkgHomeResolver.BundledBlackboxHome(FakeLocalAppData),
            DkgHomeResolver.HermesBlackboxHome(FakeLocalAppData),
            DkgHomeResolver.StandaloneHome(FakeLocalAppData),
            DkgHomeResolver.IronshroudManagedHome(FakeLocalAppData),
        };

        foreach (var home in knownHomes)
        {
            AssertContainsPath(paths, Path.Combine(home, "daemon.log"));
            AssertContainsPath(paths, Path.Combine(home, "logs", "daemon.log"));
            AssertContainsPath(paths, Path.Combine(home, "dkg-daemon.log"));
        }

        foreach (var home in DkgHomeResolver.CandidateHomes(FakeLocalAppData).Distinct(PathComparer))
        {
            AssertHomeVariantsInOrder(paths, home);
        }
    }

    [Fact]
    public void CandidateLogPaths_AppendsStandardDkgV10HomeLast()
    {
        var userProfile = "/fake/user/profile";
        var userHome = Path.Combine(userProfile, ".dkg");

        var paths = DkgHomeResolver.CandidateLogPaths(FakeLocalAppData, null, userProfile, _ => null);

        AssertContainsPath(paths, Path.Combine(userHome, "daemon.log"));
        AssertContainsPath(paths, Path.Combine(userHome, "logs", "daemon.log"));
        AssertContainsPath(paths, Path.Combine(userHome, "dkg-daemon.log"));

        var userIndex = IndexOf(paths, Path.Combine(userHome, "daemon.log"));
        var lastCandidateIndex = DkgHomeResolver.CandidateHomes(FakeLocalAppData)
            .Distinct(PathComparer)
            .Select(home => IndexOf(paths, Path.Combine(home, "dkg-daemon.log")))
            .Max();

        Assert.True(
            userIndex > lastCandidateIndex,
            "The standard ~/.dkg home should appear after every candidate home.");
        AssertHomeVariantsInOrder(paths, userHome);
    }

    [Fact]
    public void CandidateLogPaths_DeduplicatesHomesAndPaths()
    {
        var duplicateHome = DkgHomeResolver.BundledBlackboxHome(FakeLocalAppData);

        var paths = DkgHomeResolver.CandidateLogPaths(
            FakeLocalAppData,
            duplicateHome,
            "/fake/user",
            _ => null);

        var repeatedPaths = paths
            .GroupBy(path => path, PathComparer)
            .Where(group => group.Count() > 1)
            .Select(group => group.Key)
            .ToArray();

        Assert.Empty(repeatedPaths);
        Assert.Single(paths, path => PathComparer.Equals(path, Path.Combine(duplicateHome, "daemon.log")));
        AssertHomeVariantsInOrder(paths, duplicateHome);
        Assert.Contains(
            Path.Combine(FakeLocalAppData, "hermes", "blackbox", "node", ".dkg", "daemon.log"),
            paths,
            PathComparer);
    }

    [Fact]
    public void CandidateLogPaths_EmitsExactlyThreeVariantsPerUniqueHomeInOrder()
    {
        var envHome = "/fake/env/dkg";
        var configuredHome = "/fake/configured/dkg";
        var hermesConfigPath = Path.Combine(FakeLocalAppData, "hermes", "config.yaml");
        var userProfile = "/fake/user/profile";

        var paths = DkgHomeResolver.CandidateLogPaths(
            FakeLocalAppData,
            envHome,
            userProfile,
            path => PathComparer.Equals(path, hermesConfigPath)
                ? "dkg_home: " + configuredHome
                : null);

        var expectedHomes = new List<string> { envHome, configuredHome };
        expectedHomes.AddRange(DkgHomeResolver.CandidateHomes(FakeLocalAppData));
        expectedHomes.Add(Path.Combine(FakeLocalAppData, "hermes", "blackbox", "node", ".dkg"));
        expectedHomes.Add(Path.Combine(userProfile, ".dkg"));

        var uniqueHomes = expectedHomes.Distinct(PathComparer).ToArray();
        Assert.Equal(uniqueHomes.Length * 3, paths.Count);

        foreach (var home in uniqueHomes)
        {
            AssertHomeVariantsInOrder(paths, home);
        }
    }

    [Fact]
    public void CandidateLogPaths_HandlesWhitespaceEnvironmentAndNullUserProfile()
    {
        var firstExpectedPath = Path.Combine(
            DkgHomeResolver.BundledBlackboxHome(FakeLocalAppData),
            "daemon.log");

        var whitespaceEnvPaths = DkgHomeResolver.CandidateLogPaths(
            FakeLocalAppData,
            "   ",
            null,
            _ => null);

        Assert.NotEmpty(whitespaceEnvPaths);
        AssertPathEqual(firstExpectedPath, whitespaceEnvPaths[0]);

        var nullEnvPaths = DkgHomeResolver.CandidateLogPaths(
            FakeLocalAppData,
            null,
            null,
            _ => null);

        Assert.NotEmpty(nullEnvPaths);
        AssertPathEqual(firstExpectedPath, nullEnvPaths[0]);
    }

    private static void AssertHomeVariantsInOrder(IReadOnlyList<string> paths, string home)
    {
        var daemonIndex = IndexOf(paths, Path.Combine(home, "daemon.log"));
        var logsIndex = IndexOf(paths, Path.Combine(home, "logs", "daemon.log"));
        var alternateIndex = IndexOf(paths, Path.Combine(home, "dkg-daemon.log"));
        var message = MissingPathMessage(paths, home);

        Assert.True(daemonIndex >= 0, message);
        Assert.True(logsIndex == daemonIndex + 1, message);
        Assert.True(alternateIndex == daemonIndex + 2, message);
    }

    private static void AssertContainsPath(IReadOnlyList<string> paths, string expected)
    {
        Assert.True(IndexOf(paths, expected) >= 0, $"Expected path '{expected}' in:\n{string.Join("\n", paths)}");
    }

    private static void AssertPathEqual(string expected, string actual)
    {
        Assert.True(
            PathComparer.Equals(expected, actual),
            $"Expected path '{expected}' but got '{actual}'.");
    }

    private static int IndexOf(IReadOnlyList<string> paths, string expected)
    {
        for (var index = 0; index < paths.Count; index++)
        {
            if (PathComparer.Equals(paths[index], expected))
            {
                return index;
            }
        }

        return -1;
    }

    private static string MissingPathMessage(IReadOnlyList<string> paths, string home) =>
        $"Expected log path variants for home '{home}' in:\n{string.Join("\n", paths)}";
}
