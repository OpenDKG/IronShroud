// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text.Json;

namespace LockTier.Core;

/// <summary>
/// Community Edition managed policy loader for MDM / GPO deployed
/// <c>managed-policy.json</c>. Official LockTier release builds include the commercial
/// policy loader; this implementation still fails closed on deployed but unenforceable,
/// corrupt, oversized, symlinked or ambiguous policy files.
/// </summary>
public sealed record EnterpriseManagedPolicy
{
    private const long MaxPolicyBytes = 64 * 1024;
    private const int MaxStructuredItems = 512;
    private const int MaxStringLength = 512;

    private static readonly JsonDocumentOptions ParseOptions = new() { MaxDepth = 64 };

    public bool IsEnforced { get; init; }
    public bool LockProtectionOn { get; init; }
    public bool LockPrivacyShieldOn { get; init; }
    public bool ForceStrictOffline { get; init; }
    public bool ForceNeuralGuardOn { get; init; }
    public bool SuppressUserPrompts { get; init; }
    public bool EnforceCircuitBreaker { get; init; }
    public int CircuitBreakerMaxDenials { get; init; } = 5;
    public bool ForceOutboundPiiDlp { get; init; }
    public bool ForceInboundPiiDlp { get; init; }
    public bool RequireGatewayAuth { get; init; }
    public bool EnforceApprovedMcpOnly { get; init; }
    public IReadOnlyList<string> ApprovedMcpServers { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ActiveDlpPacks { get; init; } = Array.Empty<string>();
    public string? AllowedRelayHost { get; init; }
    public string? FleetEndpoint { get; init; }
    public string? FleetToken { get; init; }
    public string StatusMessage { get; init; } = "No Enterprise managed policy active.";

    public static EnterpriseManagedPolicy Inactive(string reason = "No Enterprise managed policy active.") =>
        new() { IsEnforced = false, StatusMessage = reason };

    public static string DefaultPolicyPath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockTier", "managed-policy.json")
            : "/etc/locktier/managed-policy.json";

    private static readonly object CacheGate = new();
    private const long CacheTtlMs = 5_000;
    private static long _cachedAtTickMs;
    private static bool _cachedLicenseHasPolicy;
    private static string? _cachedLicenseOrg;
    private static (bool Exists, long Ticks, long Length) _cachedPolicyStamp;
    private static EnterpriseManagedPolicy? _cachedPolicy;

    public static void InvalidateCache()
    {
        lock (CacheGate)
        {
            _cachedPolicy = null;
            _cachedAtTickMs = 0;
        }
    }

    private static (bool Exists, long Ticks, long Length) GetFileStamp(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? (true, info.LastWriteTimeUtc.Ticks, info.Length) : default;
        }
        catch
        {
            return default;
        }
    }

    public static EnterpriseManagedPolicy Load(LockTierLicenseInfo license, string? policyPath = null)
    {
        ArgumentNullException.ThrowIfNull(license);

        var useCache = string.IsNullOrWhiteSpace(policyPath);
        var hasPolicyFeatureForCache = license.IsValid &&
                                       (license.HasFeature("managed-policy") || license.HasFeature("mdm-policy"));
        (bool Exists, long Ticks, long Length) policyStamp = default;
        if (useCache)
        {
            policyStamp = GetFileStamp(DefaultPolicyPath());
            var nowTick = Environment.TickCount64;
            lock (CacheGate)
            {
                if (_cachedPolicy is not null &&
                    nowTick - _cachedAtTickMs < CacheTtlMs &&
                    _cachedLicenseHasPolicy == hasPolicyFeatureForCache &&
                    string.Equals(_cachedLicenseOrg, license.Organization, StringComparison.Ordinal) &&
                    _cachedPolicyStamp == policyStamp)
                {
                    return _cachedPolicy;
                }
            }
        }

        var loaded = LoadUncached(license, policyPath);
        if (useCache)
        {
            lock (CacheGate)
            {
                _cachedPolicy = loaded;
                _cachedAtTickMs = Environment.TickCount64;
                _cachedLicenseHasPolicy = hasPolicyFeatureForCache;
                _cachedLicenseOrg = license.Organization;
                _cachedPolicyStamp = policyStamp;
            }
        }

        return loaded;
    }

    private static EnterpriseManagedPolicy LoadUncached(LockTierLicenseInfo license, string? policyPath)
    {

        string path;
        try
        {
            path = string.IsNullOrWhiteSpace(policyPath) ? DefaultPolicyPath() : Path.GetFullPath(policyPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return FailClosed("Managed policy path is invalid; failing closed with all managed controls locked.");
        }

        try
        {
            var pathAttributes = File.GetAttributes(path);
            if ((pathAttributes & FileAttributes.ReparsePoint) != 0)
            {
                return FailClosed("Managed policy file rejected (reparse point / symlink / directory). Failing closed.");
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            if (IsReparsePointInPath(path))
            {
                return FailClosed("Managed policy path traverses a reparse point / symlink while the policy file is missing. Failing closed.");
            }

            return Inactive(string.IsNullOrWhiteSpace(policyPath)
                ? "No Enterprise managed policy active."
                : $"No managed-policy.json deployed at {path}.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return FailClosed($"Managed policy path could not be inspected ({ex.Message}). Failing closed with all managed controls locked.");
        }

        var hasPolicyFeature = license.IsValid &&
                               (license.HasFeature("managed-policy") || license.HasFeature("mdm-policy"));
        if (!hasPolicyFeature)
        {
            // A policy is deployed on disk, but this build/license cannot enforce it. Never fall
            // back to permissive defaults: lock every managed control.
            return FailClosed("Managed policy is deployed on disk, but the active license lacks the 'managed-policy' / 'mdm-policy' feature. Failing closed with all managed controls locked.");
        }

        try
        {
            var currentAttributes = File.GetAttributes(path);
            if ((currentAttributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 || IsReparsePointInPath(path))
            {
                return FailClosed("Managed policy file rejected (reparse point / symlink / directory). Failing closed.");
            }

            var info = new FileInfo(path);
            if (info.Length == 0 || info.Length > MaxPolicyBytes)
            {
                return FailClosed("Managed policy file rejected (empty or exceeds 64 KB limit). Failing closed.");
            }

            var raw = File.ReadAllBytes(path);
            if (raw.Length == 0 || raw.Length > MaxPolicyBytes)
            {
                return FailClosed("Managed policy file rejected (empty or exceeds 64 KB limit). Failing closed.");
            }

            // Strip optional UTF-8 BOM (EF BB BF) written by Windows Notepad / PowerShell Set-Content.
            ReadOnlyMemory<byte> jsonBytes = raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF
                ? raw.AsMemory(3)
                : raw.AsMemory();
            if (jsonBytes.IsEmpty)
            {
                return FailClosed("Managed policy file rejected (empty after UTF-8 BOM). Failing closed.");
            }

            using var doc = JsonDocument.Parse(jsonBytes, ParseOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !TryReadProperties(root, out var props))
            {
                return FailClosed("Managed policy JSON must be an object with unique property names. Failing closed.");
            }

            if (!TryReadBool(props, "lockProtectionOn", out var lockProtection) ||
                !TryReadBool(props, "lockPrivacyShieldOn", out var lockPrivacy) ||
                !TryReadBool(props, "forceStrictOffline", out var strictOffline) ||
                !TryReadBool(props, "forceNeuralGuardOn", out var forceNeuralGuard) ||
                !TryReadBool(props, "suppressUserPrompts", out var suppressUserPrompts) ||
                !TryReadBool(props, "enforceCircuitBreaker", out var enforceCircuitBreaker) ||
                !TryReadBool(props, "forceOutboundPiiDlp", out var outboundDlp) ||
                !TryReadBool(props, "forceInboundPiiDlp", out var inboundDlp) ||
                !TryReadBool(props, "requireGatewayAuth", out var requireGatewayAuth) ||
                !TryReadBool(props, "enforceApprovedMcpOnly", out var enforceMcp) ||
                !TryReadMaxDenials(props, out var maxDenials) ||
                !TryReadSafeString(props, "allowedRelayHost", out var allowedRelayHost) ||
                !TryReadSafeString(props, "fleetEndpoint", out var fleetEndpoint) ||
                !TryReadSafeString(props, "fleetToken", out var fleetToken) ||
                !TryReadStringArray(props, "approvedMcpServers", out var approvedMcpServers) ||
                !TryReadStringArray(props, "activeDlpPacks", out var activeDlpPacks))
            {
                return FailClosed("Managed policy contains an invalid, out-of-range or ambiguous field. Failing closed.");
            }

            if (allowedRelayHost is not null && !IsSafeHost(allowedRelayHost))
            {
                return FailClosed("Managed policy field 'allowedRelayHost' is invalid. Failing closed.");
            }

            if (fleetEndpoint is not null && !IsSafeFleetEndpoint(fleetEndpoint))
            {
                return FailClosed("Managed policy field 'fleetEndpoint' is invalid. Failing closed.");
            }

            if (fleetToken is not null && !IsSafeToken(fleetToken))
            {
                return FailClosed("Managed policy field 'fleetToken' is invalid. Failing closed.");
            }

            return new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                LockProtectionOn = lockProtection,
                LockPrivacyShieldOn = lockPrivacy,
                ForceStrictOffline = strictOffline,
                ForceNeuralGuardOn = forceNeuralGuard,
                SuppressUserPrompts = suppressUserPrompts,
                EnforceCircuitBreaker = enforceCircuitBreaker,
                CircuitBreakerMaxDenials = maxDenials,
                ForceOutboundPiiDlp = outboundDlp,
                ForceInboundPiiDlp = inboundDlp,
                RequireGatewayAuth = requireGatewayAuth,
                EnforceApprovedMcpOnly = enforceMcp,
                ApprovedMcpServers = approvedMcpServers,
                ActiveDlpPacks = activeDlpPacks,
                AllowedRelayHost = allowedRelayHost,
                FleetEndpoint = fleetEndpoint,
                FleetToken = fleetToken,
                StatusMessage = $"Enterprise managed policy enforced for {license.Organization}.",
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return FailClosed($"Managed policy could not be loaded ({ex.Message}). Failing closed with all managed controls locked.");
        }
    }

    private static EnterpriseManagedPolicy FailClosed(string reason) => new()
    {
        IsEnforced = true,
        LockProtectionOn = true,
        LockPrivacyShieldOn = true,
        ForceStrictOffline = true,
        ForceNeuralGuardOn = true,
        SuppressUserPrompts = true,
        EnforceCircuitBreaker = true,
        CircuitBreakerMaxDenials = 1,
        ForceOutboundPiiDlp = true,
        ForceInboundPiiDlp = true,
        RequireGatewayAuth = true,
        EnforceApprovedMcpOnly = true,
        ApprovedMcpServers = Array.Empty<string>(),
        ActiveDlpPacks = Array.Empty<string>(),
        AllowedRelayHost = null,
        FleetEndpoint = null,
        FleetToken = null,
        StatusMessage = reason,
    };

    private static bool TryReadProperties(JsonElement root, out Dictionary<string, JsonElement> properties)
    {
        properties = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in root.EnumerateObject())
        {
            if (!properties.TryAdd(property.Name, property.Value))
            {
                properties.Clear();
                return false;
            }
        }

        return true;
    }

    private static bool TryReadBool(Dictionary<string, JsonElement> props, string name, out bool value)
    {
        value = false;
        if (!props.TryGetValue(name, out var element))
        {
            return true;
        }

        if (element.ValueKind == JsonValueKind.True)
        {
            value = true;
            return true;
        }

        return element.ValueKind == JsonValueKind.False;
    }

    private static bool TryReadMaxDenials(Dictionary<string, JsonElement> props, out int value)
    {
        value = 5;
        if (!props.TryGetValue("circuitBreakerMaxDenials", out var element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt32(out var parsed) || parsed < 1 || parsed > 100)
        {
            return false;
        }

        value = parsed;
        return true;
    }

    private static bool TryReadSafeString(Dictionary<string, JsonElement> props, string name, out string? value)
    {
        value = null;
        if (!props.TryGetValue(name, out var element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var text = element.GetString();
        if (text is null)
        {
            return true;
        }

        if (text.Length > MaxStringLength || text.Any(char.IsControl))
        {
            return false;
        }

        text = text.Trim();
        value = text.Length == 0 ? null : text;
        return true;
    }

    private static bool TryReadStringArray(Dictionary<string, JsonElement> props, string name, out string[] values)
    {
        values = Array.Empty<string>();
        if (!props.TryGetValue(name, out var element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.Array || element.GetArrayLength() > MaxStructuredItems)
        {
            return false;
        }

        var items = new List<string>();
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var text = item.GetString()?.Trim();
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            if (text.Length > 128 || text.Any(ch => char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format))
            {
                return false;
            }

            items.Add(text);
        }

        values = items.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(v => v, StringComparer.OrdinalIgnoreCase).ToArray();
        return true;
    }

    private static bool IsSafeHost(string host) =>
        host.Length <= 253 &&
        host.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-');

    private static bool IsSafeFleetEndpoint(string endpoint)
    {
        if (endpoint.Length > 200 || !Uri.TryCreate(endpoint, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return !string.IsNullOrWhiteSpace(uri.Host);
        }

        return string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
               uri.IsLoopback &&
               !string.IsNullOrWhiteSpace(uri.Host);
    }

    private static bool IsSafeToken(string token)
    {
        if (token.Length < 16 || token.Length > MaxStringLength)
        {
            return false;
        }

        foreach (var ch in token)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsReparsePointInPath(string path)
    {
        try
        {
            var current = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(current))
            {
                if (!IsMacOsSystemRootSymlink(current))
                {
                    FileAttributes attributes;
                    try
                    {
                        attributes = File.GetAttributes(current);
                    }
                    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                    {
                        // Component is absent; keep walking ancestors so a dangling reparse point
                        // higher in the path is still detected instead of looking like "no policy".
                        attributes = default;
                    }

                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }

                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                current = parent;
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return true;
        }
    }

    private static bool IsMacOsSystemRootSymlink(string path) =>
        OperatingSystem.IsMacOS() &&
        (string.Equals(path, "/etc", StringComparison.Ordinal) ||
         string.Equals(path, "/var", StringComparison.Ordinal) ||
         string.Equals(path, "/tmp", StringComparison.Ordinal));
}
