// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Dkg;

namespace LockTier.McpServer;

/// <summary>
/// Cross-platform factory and service seam for DKG v10 Working Memory (WM) and
/// Shared Working Memory (SWM) operations exposed via <see cref="DkgMemoryTools"/>.
/// </summary>
internal sealed class DkgMemoryToolService
{
    private readonly Func<DkgMemoryClient?> _clientFactory;

    internal DkgMemoryToolService(Func<DkgMemoryClient?>? clientFactory = null)
    {
        _clientFactory = clientFactory ?? CreateDefaultClient;
    }

    internal DkgMemoryClient? TryCreateClient() => _clientFactory();

    internal static DkgMemoryClient? CreateDefaultClient()
    {
        var envUrl = Environment.GetEnvironmentVariable("LOCKTIER_DKG_URL");
        var envToken = Environment.GetEnvironmentVariable("LOCKTIER_DKG_TOKEN");
        if (!string.IsNullOrWhiteSpace(envUrl) &&
            Uri.TryCreate(envUrl.Trim(), UriKind.Absolute, out var explicitUri) &&
            (string.Equals(explicitUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(explicitUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) &&
            explicitUri.IsLoopback)
        {
            if (string.IsNullOrWhiteSpace(envToken))
            {
                var home = ResolveDkgHome();
                if (!string.IsNullOrWhiteSpace(home))
                {
                    envToken = ReadTokenFromHome(home);
                }
            }

            return new DkgMemoryClient(explicitUri, envToken);
        }

        var dkgHome = ResolveDkgHome();
        if (string.IsNullOrWhiteSpace(dkgHome))
        {
            return null;
        }

        return new DkgMemoryClient(dkgHome);
    }

    internal static string? ResolveDkgHome()
    {
        foreach (var envName in new[] { "LOCKTIER_DKG_HOME", "DKG_HOME" })
        {
            var envPath = Environment.GetEnvironmentVariable(envName);
            if (!string.IsNullOrWhiteSpace(envPath) && Directory.Exists(envPath.Trim()))
            {
                return envPath.Trim();
            }
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var resolved = DkgHomeResolver.ResolveEffective(
                localAppData,
                static path => File.Exists(path) ? File.ReadAllText(path) : null,
                Directory.Exists);

            if (Directory.Exists(resolved))
            {
                return resolved;
            }
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            foreach (var fallback in new[]
                     {
                         Path.Combine(userProfile, ".local", "share", "LockTier", "modules", "dkg-home"),
                         Path.Combine(userProfile, ".local", "share", "hermes", "blackbox", "dkg"),
                         Path.Combine(userProfile, ".hermes", "blackbox", "dkg"),
                         Path.Combine(userProfile, ".dkg"),
                     })
            {
                if (Directory.Exists(fallback))
                {
                    return fallback;
                }
            }
        }

        return null;
    }

    private static string? ReadTokenFromHome(string dkgHome)
    {
        var tokenPath = Path.Combine(dkgHome, "auth.token");
        if (!File.Exists(tokenPath))
        {
            return null;
        }

        try
        {
            return DkgHomeResolver.ReadToken(File.ReadAllText(tokenPath));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
