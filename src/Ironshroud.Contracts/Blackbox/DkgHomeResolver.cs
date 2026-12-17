// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace Ironshroud.Contracts.Blackbox;

/// <summary>
/// One DKG home for the node, the guard, the CLI and Ironshroud. The vendor installer writes the
/// effective home into the Hermes config; Ironshroud's own module path is only a fallback. Reading the
/// same value everywhere prevents the guard from getting a 401 and losing the local graph.
/// </summary>
public static class DkgHomeResolver
{
    /// <summary>Ironshroud's managed CLI home, used by Ironshroud's own standalone DKG install.</summary>
    public static string IronshroudManagedHome(string localAppData) =>
        Path.Combine(localAppData, "Ironshroud", "modules", "dkg");

    /// <summary>
    /// The DKG home the Blackbox vendor installer actually creates and writes into the Hermes
    /// config. This is the home the node, the guard and the CLI share in a Blackbox install.
    /// </summary>
    public static string BundledBlackboxHome(string localAppData) =>
        Path.Combine(localAppData, "Ironshroud", "modules", "blackbox", "agent-blackbox", ".dkg");

    /// <summary>The home Ironshroud's optional CLI installer passes as <c>DKG_HOME</c>.</summary>
    public static string StandaloneHome(string localAppData) =>
        Path.Combine(localAppData, "Ironshroud", "modules", "dkg-home");

    /// <summary>
    /// The DKG home the Hermes Blackbox vendor installer creates on Windows
    /// (<c>%LOCALAPPDATA%\hermes\blackbox\dkg</c>) or on Unix
    /// (<c>~/.local/share/hermes/blackbox/dkg</c>).
    /// </summary>
    public static string HermesBlackboxHome(string localAppData)
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(localAppData, "hermes", "blackbox", "dkg");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".local", "share", "hermes", "blackbox", "dkg");
    }

    private static IReadOnlyList<string> UnixHermesBlackboxHomes()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(home))
        {
            return [];
        }

        return
        [
            Path.Combine(home, ".local", "share", "hermes", "blackbox", "dkg"),
            Path.Combine(home, ".hermes", "blackbox", "dkg"),
        ];
    }

    /// <summary>Every home an install can legitimately leave behind, most specific first.</summary>
    public static IReadOnlyList<string> CandidateHomes(string localAppData)
    {
        var homes = new List<string>
        {
            BundledBlackboxHome(localAppData),
            HermesBlackboxHome(localAppData),
        };

        if (!OperatingSystem.IsWindows())
        {
            homes.AddRange(UnixHermesBlackboxHomes());
        }

        homes.Add(StandaloneHome(localAppData));
        homes.Add(IronshroudManagedHome(localAppData));
        return homes;
    }

    /// <summary>
    /// Every candidate log file across all known DKG homes, most specific first. Homes and paths
    /// are deduplicated with a platform-appropriate comparer so Windows casing differences do not
    /// emit duplicate diagnostics.
    /// </summary>
    public static IReadOnlyList<string> CandidateLogPaths(
        string localAppData,
        string? dkgHomeEnv,
        string? userProfile,
        Func<string, string?> readConfig)
    {
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var homes = new List<string>();
        var seenHomes = new HashSet<string>(comparer);

        void AddHome(string? home)
        {
            if (string.IsNullOrWhiteSpace(home))
            {
                return;
            }

            var trimmed = home.Trim();
            if (seenHomes.Add(trimmed))
            {
                homes.Add(trimmed);
            }
        }

        AddHome(dkgHomeEnv);

        var configured = ReadConfiguredHome(ReadConfigSafe(localAppData, readConfig) ?? string.Empty);
        AddHome(configured);

        foreach (var home in CandidateHomes(localAppData))
        {
            AddHome(home);
        }

        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            AddHome(Path.Combine(localAppData, "hermes", "blackbox", "node", ".dkg"));
        }

        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            AddHome(Path.Combine(userProfile, ".dkg"));
        }

        var paths = new List<string>();
        var seenPaths = new HashSet<string>(comparer);

        void AddPath(string path)
        {
            if (seenPaths.Add(path))
            {
                paths.Add(path);
            }
        }

        foreach (var home in homes)
        {
            AddPath(Path.Combine(home, "daemon.log"));
            AddPath(Path.Combine(home, "logs", "daemon.log"));
            AddPath(Path.Combine(home, "dkg-daemon.log"));
        }

        return paths;
    }

    /// <summary>True when the DKG home contains the node's <c>config.json</c>.</summary>
    public static bool HasConfigFile(string? home) =>
        !string.IsNullOrWhiteSpace(home) && File.Exists(Path.Combine(home, "config.json"));

    /// <summary>
    /// Reads the API bearer token the DKG node writes to <c>auth.token</c>. The file has a comment
    /// line above the token; a naive trim sends the comment too and the node answers 401/400.
    /// </summary>
    public static string? ReadToken(string? tokenFileContent)
    {
        if (string.IsNullOrWhiteSpace(tokenFileContent))
        {
            return null;
        }

        foreach (var line in tokenFileContent.Split('\n'))
        {
            var value = line.Trim().Trim('\r');
            if (value.Length == 0 || value.StartsWith('#'))
            {
                continue;
            }

            return value;
        }

        return null;
    }

    /// <summary>Reads the node's loopback API port from <c>api.port</c>.</summary>
    public static int? ReadApiPort(string? portText) =>
        int.TryParse(portText?.Trim(), out var port) && port is > 0 and <= 65535 ? port : null;

    /// <summary>
    /// The home that exists on disk: a configured home wins when it is present, otherwise the
    /// bundled Blackbox home, the optional standalone home, or Ironshroud's managed path.
    /// </summary>
    public static string ResolveEffective(
        string localAppData,
        Func<string, string?> readConfig,
        Func<string, bool> directoryExists)
    {
        var configured = ReadConfiguredHome(ReadConfigSafe(localAppData, readConfig) ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(configured) && directoryExists(configured))
        {
            return configured;
        }

        foreach (var home in CandidateHomes(localAppData))
        {
            if (directoryExists(home))
            {
                return home;
            }
        }

        return string.IsNullOrWhiteSpace(configured)
            ? BundledBlackboxHome(localAppData)
            : configured;
    }

    private static string? ReadConfigSafe(string localAppData, Func<string, string?> readConfig)
    {
        foreach (var configPath in HermesConfigPaths(localAppData))
        {
            try
            {
                var content = readConfig(configPath);
                if (content is not null)
                {
                    return content;
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // Try the next platform-specific Hermes config location.
            }
        }

        return null;
    }

    private static List<string> HermesConfigPaths(string localAppData)
    {
        var paths = new List<string>
        {
            Path.Combine(localAppData, "hermes", "config.yaml"),
        };

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            paths.Add(Path.Combine(home, ".hermes", "config.yaml"));
        }

        return paths;
    }

    /// <summary>Extracts <c>dkg_home</c> from a Hermes config, if present.</summary>
    public static string? ReadConfiguredHome(string configYaml)
    {
        if (string.IsNullOrWhiteSpace(configYaml))
        {
            return null;
        }

        var match = Regex.Match(configYaml, @"(?m)^\s*dkg_home:\s*(?<value>.+?)\s*$");
        if (!match.Success)
        {
            return null;
        }

        var value = match.Groups["value"].Value.Trim().Trim('"', '\'');
        return value.Length == 0 ? null : value;
    }

    /// <summary>
    /// Extracts <c>dkg_bin</c> from a Hermes config, if present.
    /// </summary>
    public static string? ReadConfiguredBin(string configYaml)
    {
        if (string.IsNullOrWhiteSpace(configYaml))
        {
            return null;
        }

        var match = Regex.Match(configYaml, @"(?m)^\s*dkg_bin:\s*(?<value>.+?)\s*$");
        if (!match.Success)
        {
            return null;
        }

        var value = match.Groups["value"].Value.Trim().Trim('"', '\'');
        return value.Length == 0 ? null : value;
    }

    /// <summary>
    /// The effective home: the configured value when the Hermes config exists, otherwise Ironshroud's
    /// managed path. The directory itself is not required to exist yet.
    /// </summary>
    public static string Resolve(string localAppData, Func<string, string?> readConfig)
    {
        var configured = ReadConfigSafe(localAppData, readConfig);
        var home = ReadConfiguredHome(configured ?? string.Empty);
        return string.IsNullOrWhiteSpace(home) ? IronshroudManagedHome(localAppData) : home;
    }
}
