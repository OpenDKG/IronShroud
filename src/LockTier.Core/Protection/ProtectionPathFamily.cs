// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Core.Protection;

/// <summary>
/// A stable identity for an executable across versioned install folders. Updates move
/// <c>GoogleUpdater\157.0.8089.0\updater.exe</c> to <c>158.x\updater.exe</c> and Codex uses a hash
/// folder, so a path-exact decision asked again after every update. The family key replaces version
/// and hash segments with <c>*</c> while keeping the executable name and the rest of the path.
/// </summary>
public static class ProtectionPathFamily
{
    public static string Key(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var segments = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return path;
        }

        for (var index = 0; index < segments.Length - 1; index++)
        {
            if (IsVersionSegment(segments[index]) ||
                IsHashSegment(segments[index]) ||
                IsPackageSegment(segments[index]))
            {
                segments[index] = "*";
            }
        }

        return string.Join('\\', segments);
    }

    private static bool IsVersionSegment(string segment)
    {
        if (string.IsNullOrWhiteSpace(segment) || segment.Length < 3)
        {
            return false;
        }

        var span = segment.AsSpan();
        // Handle common versioned install folder prefixes: app-1.0.9163 (Squirrel/Discord/Slack),
        // v1.2.3 / v22.14.0, rel-1.2.3, ver-1.2.3, version-1.2.3
        if (span.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
        {
            span = span[4..];
        }
        else if (span.StartsWith("version-", StringComparison.OrdinalIgnoreCase))
        {
            span = span[8..];
        }
        else if (span.StartsWith("ver-", StringComparison.OrdinalIgnoreCase) ||
                 span.StartsWith("rel-", StringComparison.OrdinalIgnoreCase))
        {
            span = span[4..];
        }
        else if ((span[0] == 'v' || span[0] == 'V') && span.Length >= 4 && char.IsAsciiDigit(span[1]))
        {
            span = span[1..];
        }

        // Strip optional semver pre-release/build suffix (e.g. 1.2.3-beta.1 or 1.2.3+build42)
        var suffixIdx = span.IndexOfAny('-', '+');
        if (suffixIdx > 0)
        {
            span = span[..suffixIdx];
        }

        if (span.Length < 3 || !char.IsAsciiDigit(span[0]) || !char.IsAsciiDigit(span[^1]))
        {
            return false;
        }

        var dots = 0;
        var prevDot = false;
        foreach (var character in span)
        {
            if (character == '.')
            {
                if (prevDot)
                {
                    return false;
                }

                dots++;
                prevDot = true;
            }
            else if (char.IsAsciiDigit(character))
            {
                prevDot = false;
            }
            else
            {
                return false;
            }
        }

        return dots >= 1;
    }

    private static bool IsHashSegment(string segment) =>
        segment.Length >= 16 && segment.All(char.IsAsciiHexDigit);

    private static bool IsPackageSegment(string segment) =>
        segment.Contains("_x64__", StringComparison.OrdinalIgnoreCase) ||
        segment.Contains("_arm64__", StringComparison.OrdinalIgnoreCase) ||
        segment.Contains("_x86__", StringComparison.OrdinalIgnoreCase);
}
