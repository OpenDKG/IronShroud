// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Threat;
using LockTier.Core;

namespace LockTier.Service;

public sealed record LockTierGuardLookupResult(
    string Indicator,
    string Verdict,
    string? Identifier = null,
    string? Severity = null,
    string? PolicyCategory = null,
    string? Source = null,
    bool FromBloomNegative = false);

/// <summary>
/// Lightweight Bloom-first + Cloudflare Thin Relay client for LockTier.
///
/// Keeps ordinary user PCs fast and private:
/// 1. Checks the in-memory <see cref="LockTierGuardBloomFilter"/> (~307 KB, ~0.01 ms).
///    99.9% of clean indicators return <c>unknown</c> immediately with ZERO network calls.
/// 2. Only on a Bloom hit (~0.1%) calls <c>GET /v1/check?indicator=...</c> on the
///    configured Thin Relay (HTTPS Cloudflare Worker or loopback LockTierGuard) to get
///    the exact <c>block</c> / <c>flag</c> / <c>unknown</c> verdict.
/// </summary>
public sealed class LockTierGuardRelayClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly Uri? _baseUri;
    private readonly string? _token;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private volatile LockTierGuardBloomFilter? _bloom;

    public LockTierGuardRelayClient(
        string? relayUrl = null,
        string? token = null,
        LockTierGuardBloomFilter? initialBloom = null,
        HttpClient? httpClient = null)
    {
        string? enforcedAllowedRelayHost = null;
        try
        {
            var managed = EnterpriseManagedPolicy.Load(LockTierLicenseVerifier.LoadFromMachineOrEnvironment());
            if (managed.IsEnforced && !string.IsNullOrWhiteSpace(managed.AllowedRelayHost))
            {
                enforcedAllowedRelayHost = managed.AllowedRelayHost.Trim();
            }
        }
        catch
        {
        }

        var raw = (relayUrl
            ?? (!string.IsNullOrWhiteSpace(enforcedAllowedRelayHost) ? $"https://{enforcedAllowedRelayHost}" : null)
            ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_URL")
            ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_RELAY_URL")
            ?? LockTierGuardPushClient.DefaultBaseUrl).Trim();
        _baseUri = TryParseAllowedUri(raw, enforcedAllowedRelayHost);
        _token = string.IsNullOrWhiteSpace(token)
            ? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_API_TOKEN")
            : token;
        _bloom = initialBloom;

        if (httpClient is null)
        {
            var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectTimeout = TimeSpan.FromSeconds(2),
            };
            _http = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = TimeSpan.FromSeconds(4),
            };
            _ownsHttp = true;
        }
        else
        {
            _http = httpClient;
            _ownsHttp = false;
        }
    }

    public bool IsConfigured => !IsOfflineEnvActive() && _baseUri is not null;

    public bool HasBloom => _bloom is not null;

    public void SetBloom(LockTierGuardBloomFilter bloom) => _bloom = bloom;

    private static bool IsOfflineEnvActive() => LockTier.Contracts.StrictOfflineGate.IsActive();

    private const string PinnedFeedSpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==";

    private const int MaxResponseBytes = 2 * 1024 * 1024;

    private static async Task<byte[]?> TryReadBoundedContentAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is > MaxResponseBytes)
        {
            return null;
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var buffer = new byte[16 * 1024];
        using var ms = new MemoryStream();
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            if (ms.Length + read > MaxResponseBytes)
            {
                return null;
            }

            ms.Write(buffer, 0, read);
        }

        return ms.ToArray();
    }

    public async Task<bool> RefreshBloomAsync(CancellationToken cancellationToken = default)
    {
        if (!IsConfigured)
        {
            return false;
        }

        try
        {
            // The ECDSA P-256 signed TUF trust manifest (/v1/trust/manifest.json) is mandatory: the
            // unsigned index.json fallback let a compromised relay/CDN pick the Bloom filter without
            // any signature, and a manifest without a valid expiry or sequence defeated anti-freeze
            // and anti-rollback checks.
            using var trustReq = BuildGet("/v1/trust/manifest.json");
            using var trustResp = await _http.SendAsync(trustReq, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!trustResp.IsSuccessStatusCode)
            {
                return false;
            }

            var trustBytes = await TryReadBoundedContentAsync(trustResp.Content, cancellationToken).ConfigureAwait(false);
            if (trustBytes is null)
            {
                return false;
            }

            var trustJson = Encoding.UTF8.GetString(trustBytes);
            if (!TryVerifyTufBloomSha256(trustJson, out var expectedSha256, out var sequence) ||
                string.IsNullOrWhiteSpace(expectedSha256))
            {
                return false;
            }

            if (sequence < ReadLastAcceptedSequence())
            {
                return false;
            }

            using var binReq = BuildGet("/v1/index/bloom.bin");
            using var binResp = await _http.SendAsync(binReq, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!binResp.IsSuccessStatusCode)
            {
                return false;
            }

            var raw = await TryReadBoundedContentAsync(binResp.Content, cancellationToken).ConfigureAwait(false);
            if (raw is null)
            {
                return false;
            }

            var actual = Convert.ToHexStringLower(SHA256.HashData(raw));
            if (!string.Equals(actual, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            _bloom = LockTierGuardBloomFilter.FromBytes(raw);
            WriteLastAcceptedSequence(sequence);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string SequenceStatePath
    {
        get
        {
            var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(baseDir))
            {
                baseDir = Path.GetTempPath();
            }

            return Path.Combine(baseDir, "LockTier", "locktierguard-relay-sequence.txt");
        }
    }

    private static long ReadLastAcceptedSequence()
    {
        try
        {
            var path = SequenceStatePath;
            if (File.Exists(path) && long.TryParse(File.ReadAllText(path).Trim(), out var value) && value > 0)
            {
                return value;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }

        return 0;
    }

    private static void WriteLastAcceptedSequence(long sequence)
    {
        try
        {
            var path = SequenceStatePath;
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var temp = path + ".tmp";
            File.WriteAllText(temp, sequence.ToString(System.Globalization.CultureInfo.InvariantCulture));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static bool TryVerifyTufBloomSha256(string rawJson, out string? bloomSha256, out long sequence)
    {
        bloomSha256 = null;
        sequence = 0;
        if (string.IsNullOrEmpty(rawJson) || rawJson.Length > 1024 * 1024)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("payload", out var payloadEl) || payloadEl.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("signature_b64", out var sigEl) || sigEl.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var sigText = sigEl.GetString() ?? string.Empty;
            if (sigText.Length is 0 or > 512)
            {
                return false;
            }

            var sigBytes = Convert.FromBase64String(sigText);
            if (sigBytes.Length is 0 or > 256)
            {
                return false;
            }
            var canonical = CanonicalizeJsonElement(payloadEl);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(PinnedFeedSpkiBase64), out _);
            if (!ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return false;
            }

            if (!payloadEl.TryGetProperty("sequence", out var seqEl) ||
                !seqEl.TryGetInt64(out var seq) || seq <= 0)
            {
                return false;
            }

            if (!payloadEl.TryGetProperty("expires_utc", out var expEl) ||
                expEl.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(
                    expEl.GetString(),
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var expUtc) ||
                expUtc < DateTimeOffset.UtcNow ||
                expUtc > DateTimeOffset.UtcNow.AddDays(366))
            {
                return false;
            }

            if (payloadEl.TryGetProperty("targets", out var targets) &&
                targets.ValueKind == JsonValueKind.Object &&
                targets.TryGetProperty("bloom.bin", out var bloomTarget) &&
                bloomTarget.ValueKind == JsonValueKind.Object &&
                bloomTarget.TryGetProperty("sha256", out var shaEl) &&
                shaEl.ValueKind == JsonValueKind.String)
            {
                var sha = (shaEl.GetString() ?? string.Empty).Trim();
                if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                {
                    return false;
                }

                bloomSha256 = sha;
                sequence = seq;
                return true;
            }

            return false;
        }
        catch
        {
            return false;
        }
    }

    private static string CanonicalizeJsonElement(JsonElement el)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                var props = el.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal).ToList();
                var sb = new StringBuilder("{");
                for (var i = 0; i < props.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append(JsonSerializer.Serialize(props[i].Name));
                    sb.Append(':');
                    sb.Append(CanonicalizeJsonElement(props[i].Value));
                }
                sb.Append('}');
                return sb.ToString();
            case JsonValueKind.Array:
                var arr = new StringBuilder("[");
                var idx = 0;
                foreach (var item in el.EnumerateArray())
                {
                    if (idx++ > 0) arr.Append(',');
                    arr.Append(CanonicalizeJsonElement(item));
                }
                arr.Append(']');
                return arr.ToString();
            default:
                return el.GetRawText();
        }
    }

    public async Task<LockTierGuardLookupResult> CheckAsync(
        string indicator,
        CancellationToken cancellationToken = default)
    {
        var id = (indicator ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(id))
        {
            return new LockTierGuardLookupResult(id, "unknown", FromBloomNegative: true);
        }

        var bloom = _bloom;
        if (bloom is not null && !MightMatchBloom(bloom, id))
        {
            // Fast negative: 99.9% of clean checks finish here with ZERO network I/O.
            return new LockTierGuardLookupResult(id, "unknown", FromBloomNegative: true);
        }

        if (!IsConfigured)
        {
            return new LockTierGuardLookupResult(id, "unknown");
        }

        try
        {
            var path = $"/v1/check?indicator={Uri.EscapeDataString(id)}";
            using var req = BuildGet(path);
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new LockTierGuardLookupResult(id, "unknown");
            }

            var bodyBytes = await TryReadBoundedContentAsync(resp.Content, cancellationToken).ConfigureAwait(false);
            if (bodyBytes is null)
            {
                return new LockTierGuardLookupResult(id, "unknown");
            }

            var text = Encoding.UTF8.GetString(bodyBytes);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            return new LockTierGuardLookupResult(
                Indicator: id,
                Verdict: root.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown",
                Identifier: root.TryGetProperty("identifier", out var ident) ? ident.GetString() : id,
                Severity: root.TryGetProperty("severity", out var sev) ? sev.GetString() : null,
                PolicyCategory: root.TryGetProperty("policy_category", out var cat) ? cat.GetString() : null,
                Source: root.TryGetProperty("source", out var src) ? src.GetString() : null,
                FromBloomNegative: false);
        }
        catch
        {
            // Fail-open when offline
            return new LockTierGuardLookupResult(id, "unknown");
        }
    }

    private static bool MightMatchBloom(LockTierGuardBloomFilter bloom, string id)
    {
        if (bloom.MightContain(id))
        {
            return true;
        }

        // Package wildcard fallback: dep:npm:evil@1.0.0 -> dep:npm:evil@*
        if (id.StartsWith("dep:", StringComparison.OrdinalIgnoreCase) &&
            !id.EndsWith("@*", StringComparison.Ordinal))
        {
            var at = id.LastIndexOf('@');
            if (at > 4 && bloom.MightContain(string.Concat(id.AsSpan(0, at), "@*")))
            {
                return true;
            }
        }

        return false;
    }

    private HttpRequestMessage BuildGet(string relativePath)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, new Uri(_baseUri!, relativePath));
        if (!string.IsNullOrWhiteSpace(_token))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token.Trim());
        }

        return req;
    }

    internal static Uri? TryParseAllowedUri(string raw, string? enforcedAllowedRelayHost = null)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (uri.IsLoopback || string.Equals(uri.Host, "127.0.0.1", StringComparison.Ordinal))
        {
            return uri.Scheme is "http" or "https" ? uri : null;
        }

        // H18: Remote Thin Relay MUST be HTTPS AND pinned to official OpenDKG hosts (or MDM allowedRelayHost)
        // unless LOCKTIER_GUARD_ALLOW_CUSTOM_HOST=1 is explicitly set by the operator.
        if (uri.Scheme != "https")
        {
            return null;
        }

        var host = uri.Host;
        if (!string.IsNullOrWhiteSpace(enforcedAllowedRelayHost))
        {
            // When MDM pins a private VPC relay host, strictly allow ONLY that host (reject even public OpenDKG).
            return host.Equals(enforcedAllowedRelayHost.Trim(), StringComparison.OrdinalIgnoreCase)
                ? uri
                : null;
        }

        var isPinnedOfficialHost =
            host.Equals("locktierguard-thin-relay.opendkg.workers.dev", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("opendkg.org", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".opendkg.org", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".opendkg.workers.dev", StringComparison.OrdinalIgnoreCase);

        if (isPinnedOfficialHost)
        {
            return uri;
        }

        var allowCustom = Environment.GetEnvironmentVariable("LOCKTIER_GUARD_ALLOW_CUSTOM_HOST");
        return string.Equals(allowCustom, "1", StringComparison.Ordinal) ||
               string.Equals(allowCustom, "true", StringComparison.OrdinalIgnoreCase)
            ? uri
            : null;
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
