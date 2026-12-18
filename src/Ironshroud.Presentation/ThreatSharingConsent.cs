// SPDX-License-Identifier: GPL-3.0-or-later
namespace Ironshroud.Presentation;

/// <summary>Per-user permission for Ironshroud's manual reporting UI, independent of the Blackbox report switch.</summary>
public static class ThreatSharingConsent
{
    public const string ReporterTermsUrl =
        "https://github.com/umanitek/agent-blackbox/blob/main/plugins/blackbox/docs/REPORTER_TERMS.md";

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Ironshroud",
        "manual-threat-sharing");

    public static string CommunitySharingPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Ironshroud",
        "community-threat-sharing");

    /// <summary>
    /// Collective ThreatBridge intelligence sharing preference:
    /// ON by default in Community Edition to strengthen the shared graph and protect all users;
    /// OFF by default when an Enterprise license is active for strict corporate privacy.
    /// An explicit user toggle ("on" / "off") always takes precedence.
    /// </summary>
    public static bool IsCommunitySharingEnabled(bool isEnterpriseLicensed, string? path = null)
    {
        try
        {
            var target = path ?? CommunitySharingPath;
            if (File.Exists(target))
            {
                var value = File.ReadAllText(target).Trim();
                if (string.Equals(value, "on", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (string.Equals(value, "off", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }

        return !isEnterpriseLicensed;
    }

    public static bool TrySetCommunitySharing(bool enabled, string? path = null)
    {
        var target = path ?? CommunitySharingPath;
        var temporary = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            if (Path.GetDirectoryName(target) is { Length: > 0 } directory)
            {
                Directory.CreateDirectory(directory);
            }

            File.WriteAllText(temporary, enabled ? "on" : "off");
            File.Move(temporary, target, overwrite: true);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    public static bool HasConsent(string? path = null)
    {
        try
        {
            return string.Equals(File.ReadAllText(path ?? DefaultPath), "manual-v1", StringComparison.Ordinal);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static bool TrySetPermission(bool allowed, string? path = null)
    {
        var target = path ?? DefaultPath;
        var temporary = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            if (Path.GetDirectoryName(target) is { Length: > 0 } directory)
            {
                Directory.CreateDirectory(directory);
            }

            File.WriteAllText(temporary, allowed ? "manual-v1" : "off");
            File.Move(temporary, target, overwrite: true);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }
}
