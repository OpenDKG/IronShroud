// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.Contracts.Neural;

public enum NeuralGuardMode
{
    ShadowAdvisory = 0,
    HighConfidenceAlert = 1,
}

public sealed record NormalizedBehaviorEvent(
    string EntityId,
    string Surface,
    string AppFamily,
    string ParentClass,
    string Text,
    double DeltaTMs = 1000.0,
    int EventsInLast10s = 1,
    int EventsInLast60s = 2,
    bool IsSignedBinary = true,
    bool IsSystemDir = false,
    bool IsTempOrDownloads = false,
    bool IsLolbin = false,
    bool ElevatedFlag = false,
    bool DestIsPublic = false,
    bool DestIsNewEndpoint = false,
    int DestPort = 0,
    string Domain = "",
    bool IsProtectedInfraDomain = false,
    bool DeterministicRuleHit = false,
    double DeterministicConfidence = 0.0,
    bool McpSchemaPinned = false,
    bool TouchesSensitivePath = false,
    bool PaymentIntentFlag = false,
    int DlpHitCount = 0,
    bool ClipboardClearedRecently = false,
    bool UserTrustedApp = false);

/// <summary>
/// Strictly numeric, zero-PII quantized behavioral embedding sequence (1..12 steps x 128 int8)
/// produced by local Stage-1 EventEncoder ONLY for suspicious events (~0.1%) to verify
/// against the private Cloudflare Edge Neural Judge without ever sending text, paths, or user data.
/// </summary>
public sealed record NeuralEscalationPayload(
    string EncoderVersion,
    string EmbeddingsBase64,
    IReadOnlyList<float> Scales,
    IReadOnlyList<float> Dts);

public sealed record NeuralScoreResult(
    float RiskScore,
    bool Advisory,
    bool HighConfidence,
    string Family,
    IReadOnlyList<string> Concepts,
    float LatencyMs,
    NeuralEscalationPayload? EscalationPayload = null,
    bool EdgeVerified = false,
    string? EdgeJudgeVersion = null,
    string? EdgeTier = null);

public sealed record NeuralGuardHealth(
    bool Running,
    string ModelVersion,
    long EventsScored,
    int TrackedEntities,
    float P50LatencyMs,
    string StatusMessage);

public sealed record NeuralGuardSettings(
    bool Enabled = false,
    bool StartWithWindows = false,
    NeuralGuardMode Mode = NeuralGuardMode.ShadowAdvisory,
    string? ModelDirectory = null,
    string? SidecarPath = null,
    IReadOnlyList<string>? AllowlistedAppFamilies = null,
    bool CommunitySharingEnabled = false,
    bool AutoSyncModel = true,
    bool EdgeJudgeEnabled = false,
    bool PreExecutionAgentGuardEnabled = true,
    string PreExecutionMode = "block",
    bool HybridClickFixEscalationEnabled = true);

/// <summary>
/// Loopback endpoint descriptor written atomically with user-only permissions so
/// <c>locktier mcp-wrap</c> and AI agent hooks can reuse a single warm <c>locktier-neurald</c>
/// process (~2 ms per tool call, zero duplicated ONNX RAM).
/// </summary>
public sealed record NeuralEndpointDescriptor(
    int Port,
    string Token,
    int ProcessId,
    string StartedUtc);

/// <summary>
/// Strict enum-only anonymous behavioral telemetry payload sent ONLY when the user
/// explicitly opts into Neural Community Sharing (OFF by default, blocked in Strict Offline).
/// Carries ZERO user paths, commands, domains, IPs, app names, secrets, or device IDs.
/// </summary>
public sealed record NeuralAnonymousSignal(
    string Family,
    IReadOnlyList<string> Concepts,
    string Surface,
    string ModelVersion,
    string ConfidenceBucket);

public static class NeuralTelemetrySanitizer
{
    public static readonly HashSet<string> AllowedFamilies = new(StringComparer.Ordinal)
    {
        "clickfix_lure",
        "credential_theft",
        "webshell_aof",
        "mcp_tool_abuse",
        "prompt_exfil",
        "c2_beacon_dga",
        "ransomware_staging",
    };

    public static readonly HashSet<string> AllowedSurfaces = new(StringComparer.Ordinal)
    {
        "process_spawn",
        "network_flow",
        "dns_query",
        "clipboard_event",
        "mcp_agent_tool",
        "gateway_dlp",
    };

    public static readonly HashSet<string> AllowedConcepts = new(StringComparer.Ordinal)
    {
        "clickfix_pipe_or_lure",
        "obfuscated_shell",
        "hidden_exec",
        "credential_harvest",
        "sensitive_path_access",
        "secret_exfiltration",
        "webshell_chain",
        "reverse_shell",
        "mcp_schema_tamper",
        "mcp_privilege_escalation",
        "tool_abuse",
        "prompt_injection",
        "prompt_exfil",
        "c2_beacon",
        "dga_or_dns_tunnel",
        "ransomware_prep",
        "shadow_copy_delete",
        "mass_file_staging",
        "lolbin_chain",
        "temp_staging",
        "behavioral_sequence",
    };

    public static NeuralAnonymousSignal? TryCreateSanitized(
        string? family,
        IEnumerable<string>? concepts,
        string? surface,
        string? modelVersion,
        bool highConfidence)
    {
        var fam = (family ?? string.Empty).Trim().ToLowerInvariant();
        if (!AllowedFamilies.Contains(fam))
        {
            return null;
        }

        var surf = (surface ?? string.Empty).Trim().ToLowerInvariant();
        if (!AllowedSurfaces.Contains(surf))
        {
            surf = "process_spawn";
        }

        var safeConcepts = new List<string>(4);
        if (concepts is not null)
        {
            foreach (var c in concepts)
            {
                var norm = (c ?? string.Empty).Trim().ToLowerInvariant();
                if (AllowedConcepts.Contains(norm) && !safeConcepts.Contains(norm, StringComparer.Ordinal))
                {
                    safeConcepts.Add(norm);
                    if (safeConcepts.Count >= 4) break;
                }
            }
        }

        if (safeConcepts.Count == 0)
        {
            safeConcepts.Add("behavioral_sequence");
        }

        var ver = (modelVersion ?? "1.1.0").Trim();
        if (!IsSafeModelVersion(ver))
        {
            ver = "1.1.0";
        }

        return new NeuralAnonymousSignal(
            Family: fam,
            Concepts: safeConcepts,
            Surface: surf,
            ModelVersion: ver,
            ConfidenceBucket: highConfidence ? "high" : "advisory");
    }

    // Only strict numeric "major.minor.patch" versions are permitted. This rejects
    // IPv4 literals (4 dot-separated octets) and arbitrary free text from the outbound payload.
    private static bool IsSafeModelVersion(string version)
    {
        if (version.Length == 0 || version.Length > 16)
        {
            return false;
        }

        var parts = version.Split('.');
        if (parts.Length != 3)
        {
            return false;
        }

        foreach (var part in parts)
        {
            if (part.Length == 0 || part.Length > 4 || !part.All(char.IsAsciiDigit))
            {
                return false;
            }
        }

        return true;
    }
}

public sealed record NeuralBundleVerificationResult(
    bool IsValid,
    string ModelVersion,
    string Summary,
    long TotalBytes = 0);

/// <summary>
/// Fail-closed ECDSA P-256 + SHA-256 verifier for LockTier Neural Guard ONNX model bundles.
/// Refuses symlinked/reparse paths, missing required files, expired manifests, size/hash
/// mismatches, or invalid signatures before loading any model artifact.
/// </summary>
public static class NeuralModelVerifier
{
    public const string MinimumSupportedModelVersion = "1.1.0";
    private const long MaxManifestBytes = 256 * 1024;

    public const string EmbeddedPublicKeyPem =
        "-----BEGIN PUBLIC KEY-----\n" +
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIT0SW1rPB7+/ywMWpbjoP0NfCu/m\n" +
        "5cXqdqaBuz8NXfmde9nGtszBp7cY/CMjReeINjclzoL/p4djzAqivxDjIg==\n" +
        "-----END PUBLIC KEY-----";

    private static readonly string[] RequiredFiles =
    [
        "event_encoder_int8.onnx",
        "entity_state_int8.onnx",
        "tokenizer.json",
        "calibration.json",
    ];

    public static NeuralBundleVerificationResult VerifyBundle(
        string bundleDirectory,
        string? publicKeyPemOverride = null,
        DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(bundleDirectory))
        {
            return new NeuralBundleVerificationResult(false, "", "Model directory is not configured.");
        }

        string fullDir;
        try
        {
            fullDir = Path.GetFullPath(bundleDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new NeuralBundleVerificationResult(false, "", "Model directory path is invalid.");
        }

        if (!Directory.Exists(fullDir))
        {
            return new NeuralBundleVerificationResult(false, "", "Neural Guard model bundle is not installed.");
        }

        if (IsReparsePointInPath(fullDir))
        {
            return new NeuralBundleVerificationResult(false, "", "Refused symlinked or junctioned model directory.");
        }

        var manifestPath = Path.Combine(fullDir, "manifest.json");
        if (!File.Exists(manifestPath) || IsReparsePointInPath(manifestPath))
        {
            return new NeuralBundleVerificationResult(false, "", "Signed manifest.json is missing or unsafe.");
        }

        try
        {
            if (new FileInfo(manifestPath).Length > MaxManifestBytes)
            {
                return new NeuralBundleVerificationResult(false, "", "manifest.json exceeds maximum supported size.");
            }

            var raw = File.ReadAllText(manifestPath, Encoding.UTF8);
            using var doc = JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 32 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("payload", out var payloadEl) ||
                payloadEl.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("signatureAlg", out var algEl) ||
                algEl.ValueKind != JsonValueKind.String ||
                !string.Equals(algEl.GetString(), "ECDSA-P256-SHA256", StringComparison.Ordinal) ||
                !root.TryGetProperty("signatureBase64", out var sigEl) ||
                sigEl.ValueKind != JsonValueKind.String)
            {
                return new NeuralBundleVerificationResult(false, "", "manifest.json is malformed or uses an unsupported signature algorithm.");
            }

            var sigB64 = sigEl.GetString();
            if (string.IsNullOrWhiteSpace(sigB64))
            {
                return new NeuralBundleVerificationResult(false, "", "manifest.json signature is empty.");
            }

            var canonicalBytes = Encoding.UTF8.GetBytes(CanonicalizeJson(payloadEl));
            var sigBytes = Convert.FromBase64String(sigB64.Trim());

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem((publicKeyPemOverride ?? EmbeddedPublicKeyPem).AsSpan());
            if (!ecdsa.VerifyData(canonicalBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return new NeuralBundleVerificationResult(false, "", "ECDSA P-256 signature verification FAILED (tampered manifest).");
            }

            if (!payloadEl.TryGetProperty("schemaVersion", out var schemaEl) ||
                !string.Equals(schemaEl.GetString(), "1", StringComparison.Ordinal))
            {
                return new NeuralBundleVerificationResult(false, "", "Unsupported Neural Guard schemaVersion.");
            }

            var modelVersion = payloadEl.TryGetProperty("modelVersion", out var verEl) &&
                               verEl.ValueKind == JsonValueKind.String
                ? (verEl.GetString() ?? "unknown")
                : "unknown";

            if (!IsSupportedModelVersion(modelVersion))
            {
                return new NeuralBundleVerificationResult(false, modelVersion, "Unsupported or downgraded modelVersion.");
            }

            if (!payloadEl.TryGetProperty("expiresUtc", out var expEl) ||
                expEl.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(
                    expEl.GetString(),
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var expiresUtc))
            {
                return new NeuralBundleVerificationResult(false, modelVersion, "manifest.json is missing a valid expiresUtc timestamp.");
            }

            var checkNow = nowUtc ?? DateTimeOffset.UtcNow;
            if (checkNow > expiresUtc)
            {
                return new NeuralBundleVerificationResult(false, modelVersion, $"Model bundle manifest expired at {expiresUtc:O}.");
            }

            if (!payloadEl.TryGetProperty("files", out var filesEl) || filesEl.ValueKind != JsonValueKind.Object)
            {
                return new NeuralBundleVerificationResult(false, modelVersion, "manifest.json missing files inventory.");
            }

            long totalBytes = 0;
            foreach (var fileName in RequiredFiles)
            {
                if (!filesEl.TryGetProperty(fileName, out var entry) ||
                    entry.ValueKind != JsonValueKind.Object ||
                    !entry.TryGetProperty("sha256", out var hashEl) ||
                    hashEl.ValueKind != JsonValueKind.String ||
                    !entry.TryGetProperty("bytes", out var bytesEl) ||
                    bytesEl.ValueKind != JsonValueKind.Number ||
                    !bytesEl.TryGetInt64(out var expectedBytes))
                {
                    return new NeuralBundleVerificationResult(false, modelVersion, $"manifest.json missing or invalid entry for {fileName}.");
                }

                var expectedHex = (hashEl.GetString() ?? string.Empty).Trim();
                var targetPath = Path.Combine(fullDir, fileName);
                if (!File.Exists(targetPath) || IsReparsePointInPath(targetPath))
                {
                    return new NeuralBundleVerificationResult(false, modelVersion, $"Missing or symlinked bundle file: {fileName}.");
                }

                var actualLen = new FileInfo(targetPath).Length;
                if (actualLen != expectedBytes)
                {
                    return new NeuralBundleVerificationResult(false, modelVersion, $"Size mismatch for {fileName}.");
                }

                using var fs = new FileStream(targetPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                var actualHash = SHA256.HashData(fs);
                var expectedHash = Convert.FromHexString(expectedHex);
                if (actualHash.Length != expectedHash.Length ||
                    !CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                {
                    return new NeuralBundleVerificationResult(false, modelVersion, $"SHA-256 mismatch for {fileName} (corrupted or tampered).");
                }

                totalBytes += actualLen;
            }

            return new NeuralBundleVerificationResult(
                true,
                modelVersion,
                $"Verified v{modelVersion} (ECDSA P-256 + SHA-256, {totalBytes / (1024.0 * 1024.0):F2} MB).",
                totalBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or FormatException or CryptographicException or InvalidOperationException or OverflowException)
        {
            return new NeuralBundleVerificationResult(false, "", $"Bundle verification failed: {ex.Message}");
        }
    }

    private static bool IsSupportedModelVersion(string modelVersion)
    {
        if (string.IsNullOrEmpty(modelVersion) || modelVersion.Length > 16)
        {
            return false;
        }

        var parts = modelVersion.Split('.');
        if (parts.Length != 3)
        {
            return false;
        }

        var numbers = new int[3];
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length == 0 || part.Length > 5 || !part.All(char.IsAsciiDigit) ||
                !int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]))
            {
                return false;
            }
        }

        var minimum = MinimumSupportedModelVersion.Split('.').Select(p => int.Parse(p, CultureInfo.InvariantCulture)).ToArray();
        for (var i = 0; i < 3; i++)
        {
            if (numbers[i] > minimum[i])
            {
                return true;
            }

            if (numbers[i] < minimum[i])
            {
                return false;
            }
        }

        return true;
    }

    public static string CanonicalizeJson(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
            {
                var props = element.EnumerateObject()
                    .OrderBy(p => p.Name, StringComparer.Ordinal)
                    .Select(p => $"{JsonSerializer.Serialize(p.Name)}:{CanonicalizeJson(p.Value)}");
                return "{" + string.Join(",", props) + "}";
            }
            case JsonValueKind.Array:
            {
                var items = element.EnumerateArray().Select(CanonicalizeJson);
                return "[" + string.Join(",", items) + "]";
            }
            case JsonValueKind.String:
                return JsonSerializer.Serialize(element.GetString());
            case JsonValueKind.Number:
                return element.GetRawText();
            case JsonValueKind.True:
                return "true";
            case JsonValueKind.False:
                return "false";
            default:
                return "null";
        }
    }

    private static bool IsReparsePointInPath(string path)
    {
        try
        {
            var current = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(current))
            {
                if ((File.Exists(current) || Directory.Exists(current)) &&
                    (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    if (OperatingSystem.IsMacOS() &&
                        current is "/var" or "/tmp" or "/etc" or "/private/var" or "/private/tmp")
                    {
                        break;
                    }

                    return true;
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
        catch
        {
            return true;
        }
    }
}
