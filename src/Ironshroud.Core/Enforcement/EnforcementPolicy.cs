// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Ironshroud.Core.Enforcement;

/// <summary>One ordered rule for a single agent.</summary>
public sealed record EnforcementRule
{
    /// <summary>Stable identifier persisted in audit records.</summary>
    public required string RuleId { get; init; }

    /// <summary>What the rule asks Ironshroud to decide.</summary>
    public required EnforcementRuleEffect Effect { get; init; }

    /// <summary>Kind filter; <c>null</c> matches every kind.</summary>
    public AgentActionKind? Kind { get; init; }

    /// <summary>
    /// Path prefix or host scope. Windows separators are normalised before comparison; a host scope
    /// also matches its subdomains.
    /// </summary>
    public string? TargetScope { get; init; }
}

/// <summary>
/// A resource the user marked as protected. It is never an OS claim: without a real boundary the
/// engine reports the decision as unenforceable.
/// </summary>
public sealed record ProtectedResource
{
    /// <summary>Stable identifier shown in audit records and the UI.</summary>
    public required string ResourceId { get; init; }

    /// <summary>Path prefix or host scope that defines the resource.</summary>
    public required string Scope { get; init; }

    /// <summary>Kinds covered by this resource; empty means every kind.</summary>
    public IReadOnlyList<AgentActionKind> Kinds { get; init; } = [];
}

/// <summary>Per-agent policy. Agents without an entry use monitor mode and inherit no allow rules.</summary>
public sealed record AgentEnforcementPolicy
{
    public required string AgentId { get; init; }

    public EnforcementMode Mode { get; init; } = EnforcementMode.Monitor;

    /// <summary>Rules are evaluated in order; the first matching rule decides.</summary>
    public IReadOnlyList<EnforcementRule> Rules { get; init; } = [];
}

/// <summary>Offline, user-owned policy. It contains no network, reputation or DKG input by design.</summary>
public sealed record EnforcementPolicy
{
    public IReadOnlyList<AgentEnforcementPolicy> Agents { get; init; } = [];

    public IReadOnlyList<ProtectedResource> ProtectedResources { get; init; } = [];

    /// <summary>Policy revision copied into audit records by callers.</summary>
    public string Version { get; init; } = "1";
}

/// <summary>Bounds and consistency checks applied before a policy is used.</summary>
public static class EnforcementPolicyValidator
{
    /// <summary>Upper bound on rules across all agents.</summary>
    public const int MaximumRules = 512;

    /// <summary>Upper bound on any identifier or scope string.</summary>
    public const int MaximumTextLength = 1024;

    /// <summary>Returns human-readable problems; an empty list means the policy is usable.</summary>
    public static IReadOnlyList<string> Validate(EnforcementPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var problems = new List<string>();
        var agentIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ruleIds = new HashSet<string>(StringComparer.Ordinal);
        var resourceIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ruleCount = 0;

        foreach (var agent in policy.Agents)
        {
            if (agent is null)
            {
                problems.Add("Agent entry is null.");
                continue;
            }

            if (string.IsNullOrWhiteSpace(agent.AgentId) || agent.AgentId.Length > MaximumTextLength)
            {
                problems.Add("Agent identifier is empty or too long.");
            }
            else if (!agentIds.Add(agent.AgentId))
            {
                problems.Add($"Duplicate agent identifier '{agent.AgentId}'.");
            }

            foreach (var rule in agent.Rules)
            {
                ruleCount++;
                if (rule is null)
                {
                    problems.Add($"Agent '{agent.AgentId}' contains a null rule.");
                    continue;
                }

                if (string.IsNullOrWhiteSpace(rule.RuleId) || rule.RuleId.Length > MaximumTextLength)
                {
                    problems.Add($"Agent '{agent.AgentId}' has a rule with an empty or oversized identifier.");
                }
                else if (!ruleIds.Add(rule.RuleId))
                {
                    problems.Add($"Duplicate rule identifier '{rule.RuleId}'.");
                }

                if (rule.TargetScope?.Length > MaximumTextLength)
                {
                    problems.Add($"Rule '{rule.RuleId}' scope is too long.");
                }
            }
        }

        foreach (var resource in policy.ProtectedResources)
        {
            if (resource is null)
            {
                problems.Add("Protected resource entry is null.");
                continue;
            }

            if (string.IsNullOrWhiteSpace(resource.ResourceId) || resource.ResourceId.Length > MaximumTextLength)
            {
                problems.Add("Protected resource identifier is empty or too long.");
            }
            else if (!resourceIds.Add(resource.ResourceId))
            {
                problems.Add($"Duplicate protected resource identifier '{resource.ResourceId}'.");
            }

            if (string.IsNullOrWhiteSpace(resource.Scope) || resource.Scope.Length > MaximumTextLength)
            {
                problems.Add($"Protected resource '{resource.ResourceId}' has an empty or oversized scope.");
            }
        }

        if (ruleCount > MaximumRules)
        {
            problems.Add($"Policy contains {ruleCount} rules; the maximum is {MaximumRules}.");
        }

        if (policy.Version.Length > MaximumTextLength)
        {
            problems.Add("Policy version string is too long.");
        }

        return problems;
    }
}

/// <summary>Scope matching shared by rules and protected resources.</summary>
internal static class EnforcementScopeMatcher
{
    internal static bool MatchesTarget(string? scope, AgentActionRequest request) =>
        MatchesScope(scope, request.Target) || MatchesScope(scope, request.ProcessPath);

    internal static bool MatchesScope(string? scope, string? candidate)
    {
        if (string.IsNullOrWhiteSpace(scope) || string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        return LooksLikePath(scope) ? MatchesPath(scope, candidate) : MatchesHost(scope, candidate);
    }

    private static bool LooksLikePath(string scope) =>
        scope.Contains('/', StringComparison.Ordinal)
        || scope.Contains('\\', StringComparison.Ordinal)
        || (scope.Length > 1 && scope[1] == ':');

    private static bool MatchesPath(string scope, string candidate)
    {
        var normalizedScope = NormalizePath(scope);
        var normalizedCandidate = NormalizePath(candidate);

        if (MatchesNormalizedPath(normalizedScope, normalizedCandidate))
        {
            return true;
        }

        // K61: Resolve real filesystem junctions/symlinks and Windows 8.3 short paths when present on disk.
        var resolvedReal = TryResolveRealFilesystemPath(candidate);
        if (!string.IsNullOrWhiteSpace(resolvedReal) &&
            MatchesNormalizedPath(normalizedScope, NormalizePath(resolvedReal)))
        {
            return true;
        }

        // NTFS hard links have no textual relation to the protected path: the same file is reachable
        // from any directory on the volume. Compare file identities when the candidate has more than
        // one link (single-link files, the common case, pay only for one open/info call).
        return IsHardLinkAliasOfScope(normalizedScope, candidate);
    }

    private static bool MatchesNormalizedPath(string normalizedScope, string normalizedCandidate)
    {
        if (normalizedCandidate.Equals(normalizedScope, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var prefix = normalizedScope.EndsWith('/') ? normalizedScope : normalizedScope + "/";
        return normalizedCandidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryResolveRealFilesystemPath(string rawCandidate)
    {
        try
        {
            var expanded = rawCandidate.Trim().Trim('"', '\'');
            if (expanded.Contains('%', StringComparison.Ordinal))
            {
                expanded = Environment.ExpandEnvironmentVariables(expanded);
            }

            // Win32 volume GUID (\\?\Volume{GUID}\...) and GLOBALROOT/Device paths alias a drive
            // path; map them back before the exists/symlink resolution so scopes stay comparable.
            expanded = ResolveWindowsDeviceAlias(expanded) ?? expanded;

            if (string.IsNullOrWhiteSpace(expanded) || !Path.IsPathRooted(expanded))
            {
                return null;
            }

            if (File.Exists(expanded))
            {
                var fi = new FileInfo(expanded);
                var target = fi.ResolveLinkTarget(returnFinalTarget: true);
                return target?.FullName ?? fi.FullName;
            }

            if (Directory.Exists(expanded))
            {
                var di = new DirectoryInfo(expanded);
                var target = di.ResolveLinkTarget(returnFinalTarget: true);
                return target?.FullName ?? di.FullName;
            }

            // Also check parent directory when the target file does not yet exist (e.g. writeFile through a junction).
            var parentDir = Path.GetDirectoryName(expanded);
            var fileName = Path.GetFileName(expanded);
            if (!string.IsNullOrWhiteSpace(parentDir) && !string.IsNullOrWhiteSpace(fileName) && Directory.Exists(parentDir))
            {
                var di = new DirectoryInfo(parentDir);
                var target = di.ResolveLinkTarget(returnFinalTarget: true);
                if (target is not null)
                {
                    return Path.Combine(target.FullName, fileName);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
        }

        return null;
    }

    private static string? ResolveWindowsDeviceAlias(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        return ResolveWindowsDeviceAliasCore(path);
    }

    [SupportedOSPlatform("windows")]
    private static string? ResolveWindowsDeviceAliasCore(string path)
    {
        try
        {
            if (path.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
            {
                var close = path.IndexOf('}');
                if (close > 0 && close + 2 < path.Length && path[close + 1] == '\\')
                {
                    var volumeRoot = path[..(close + 2)];
                    var names = new char[1024];
                    if (GetVolumePathNamesForVolumeNameW(volumeRoot, names, (uint)names.Length, out var nameLength) &&
                        nameLength > 1)
                    {
                        var terminator = Array.IndexOf(names, '\0', 0, (int)Math.Min(nameLength, (uint)names.Length));
                        if (terminator > 0)
                        {
                            var mountPoint = new string(names, 0, terminator).TrimEnd('\\');
                            return mountPoint + "\\" + path[(close + 2)..];
                        }
                    }
                }

                return null;
            }

            string remainder;
            if (path.StartsWith(@"\\?\GLOBALROOT\Device\", StringComparison.OrdinalIgnoreCase))
            {
                remainder = path[@"\\?\GLOBALROOT".Length..];
            }
            else if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            {
                remainder = path;
            }
            else
            {
                return null;
            }

            // remainder = \Device\HarddiskVolumeN\rest; match the device against each drive letter.
            var volumeEnd = remainder.IndexOf('\\', @"\Device\".Length);
            if (volumeEnd < 0)
            {
                return null;
            }

            var volumeDevice = remainder[..volumeEnd];
            var tail = remainder[(volumeEnd + 1)..];
            for (var letter = 'A'; letter <= 'Z'; letter++)
            {
                var drive = string.Concat(letter, ":");
                var buffer = new char[1024];
                var length = QueryDosDeviceW(drive, buffer, (uint)buffer.Length);
                if (length == 0)
                {
                    continue;
                }

                var device = new string(buffer, 0, (int)Math.Min(length, (uint)buffer.Length)).TrimEnd('\0');
                if (string.Equals(device, volumeDevice, StringComparison.OrdinalIgnoreCase))
                {
                    return drive + "\\" + tail;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
        }

        return null;
    }

    private static bool IsHardLinkAliasOfScope(string normalizedScope, string rawCandidate)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(normalizedScope))
        {
            return false;
        }

        return IsHardLinkAliasOfScopeWindows(normalizedScope, rawCandidate);
    }

    [SupportedOSPlatform("windows")]
    private static bool IsHardLinkAliasOfScopeWindows(string normalizedScope, string rawCandidate)
    {
        try
        {
            var expanded = rawCandidate.Trim().Trim('"', '\'');
            if (expanded.Length == 0)
            {
                return false;
            }

            if (expanded.Contains('%', StringComparison.Ordinal))
            {
                expanded = Environment.ExpandEnvironmentVariables(expanded);
            }

            expanded = ResolveWindowsDeviceAliasCore(expanded) ?? expanded;
            if (!File.Exists(expanded))
            {
                return false;
            }

            using var candidateHandle = File.OpenHandle(
                expanded,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            if (!GetFileInformationByHandle(candidateHandle, out var candidateInfo) ||
                candidateInfo.NumberOfLinks <= 1)
            {
                return false;
            }

            var scopePath = normalizedScope.Replace('/', '\\');
            if (File.Exists(scopePath))
            {
                return HasSameFileIdentity(candidateInfo, scopePath);
            }

            if (!Directory.Exists(scopePath))
            {
                return false;
            }

            var scanned = 0;
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint,
                MaxRecursionDepth = 4,
                ReturnSpecialDirectories = false,
            };
            foreach (var file in Directory.EnumerateFiles(scopePath, "*", options))
            {
                if (++scanned > 4096)
                {
                    break;
                }

                if (HasSameFileIdentity(candidateInfo, file))
                {
                    return true;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
        }

        return false;
    }

    [SupportedOSPlatform("windows")]
    private static bool HasSameFileIdentity(ByHandleFileInformation candidateInfo, string scopePath)
    {
        try
        {
            using var scopeHandle = File.OpenHandle(
                scopePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            return GetFileInformationByHandle(scopeHandle, out var scopeInfo) &&
                   scopeInfo.VolumeSerialNumber == candidateInfo.VolumeSerialNumber &&
                   scopeInfo.FileIndexHigh == candidateInfo.FileIndexHigh &&
                   scopeInfo.FileIndexLow == candidateInfo.FileIndexLow;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationTimeLow;
        public uint CreationTimeHigh;
        public uint LastAccessTimeLow;
        public uint LastAccessTimeHigh;
        public uint LastWriteTimeLow;
        public uint LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation fileInformation);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumePathNamesForVolumeNameW(
        string lpszVolumeName,
        [Out] char[] lpszVolumePathNames,
        uint cchBufferLength,
        out uint lpcchReturnLength);

    private static string NormalizePath(string value)
    {
        var raw = value.Trim().Trim('"', '\'');
        // K61: Expand Windows/Unix environment variable tokens (e.g. %USERPROFILE%\.ssh\id_rsa).
        if (raw.Contains('%', StringComparison.Ordinal))
        {
            raw = Environment.ExpandEnvironmentVariables(raw);
        }

        var normalized = raw.Replace('\\', '/');
        if (normalized.StartsWith("file:///", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized["file:///".Length..];
        }
        else if (normalized.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "//" + normalized["file://".Length..];
        }

        if (normalized.StartsWith("//?/UNC/", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "//" + normalized["//?/UNC/".Length..];
        }
        else if (normalized.StartsWith("//?/", StringComparison.Ordinal) ||
                 normalized.StartsWith("//./", StringComparison.Ordinal))
        {
            normalized = normalized[4..];
        }

        // K61: Canonicalize Windows loopback administrative shares (//127.0.0.1/C$/... or //localhost/C$/...) to C:/...
        if (normalized.StartsWith("//127.0.0.1/", StringComparison.OrdinalIgnoreCase))
        {
            var rest = normalized["//127.0.0.1/".Length..];
            if (rest.Length >= 2 && char.IsAsciiLetter(rest[0]) && rest[1] == '$' && (rest.Length == 2 || rest[2] == '/'))
            {
                normalized = $"{rest[0]}:{rest[2..]}";
            }
        }
        else if (normalized.StartsWith("//localhost/", StringComparison.OrdinalIgnoreCase))
        {
            var rest = normalized["//localhost/".Length..];
            if (rest.Length >= 2 && char.IsAsciiLetter(rest[0]) && rest[1] == '$' && (rest.Length == 2 || rest[2] == '/'))
            {
                normalized = $"{rest[0]}:{rest[2..]}";
            }
        }

        var isUnc = normalized.StartsWith("//", StringComparison.Ordinal);
        var isUnixRoot = !isUnc && normalized.StartsWith('/');
        var parts = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return isUnixRoot ? "/" : string.Empty;
        }

        var isDriveRoot = !isUnc && !isUnixRoot && parts[0].Length == 2 && parts[0][1] == ':';
        var anchorCount = isDriveRoot ? 1 : 0;
        var stripStreams = isDriveRoot || isUnc;
        var resolved = new List<string>(parts.Length);

        for (var index = 0; index < parts.Length; index++)
        {
            var part = parts[index];
            // NTFS alternate data streams ("file::$DATA" / "file:stream:$DATA") open the same file;
            // strip the stream suffix so protected-scope matching cannot be bypassed with it.
            if (stripStreams && !(isDriveRoot && index == 0))
            {
                var colon = part.IndexOf(':', StringComparison.Ordinal);
                if (colon >= 0)
                {
                    part = part[..colon];
                    if (part.Length == 0)
                    {
                        continue;
                    }
                }
            }

            if (part == ".")
            {
                continue;
            }

            if (part == "..")
            {
                if (resolved.Count > anchorCount && resolved[^1] != "..")
                {
                    resolved.RemoveAt(resolved.Count - 1);
                }
                else if (!isDriveRoot && !isUnixRoot && !isUnc)
                {
                    resolved.Add(part);
                }

                continue;
            }

            resolved.Add(part);
        }

        var joined = string.Join('/', resolved);
        if (isUnc)
        {
            return "//" + joined;
        }

        return isUnixRoot ? "/" + joined : joined;
    }

    private static bool MatchesHost(string scope, string candidate)
    {
        var host = ExtractHost(candidate);
        if (host.Length == 0)
        {
            return false;
        }

        var expected = scope.Trim().TrimEnd('.');
        if (host.Equals(expected, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return host.EndsWith("." + expected, StringComparison.OrdinalIgnoreCase);
    }

    private static string ExtractHost(string candidate)
    {
        if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
        {
            return uri.IdnHost.TrimEnd('.');
        }

        var host = candidate;
        var slash = host.IndexOf('/', StringComparison.Ordinal);
        if (slash > 0)
        {
            host = host[..slash];
        }

        if (!host.Contains('[', StringComparison.Ordinal))
        {
            var colon = host.LastIndexOf(':');
            if (colon > 0)
            {
                host = host[..colon];
            }
        }

        return host.Trim().TrimEnd('.');
    }
}
