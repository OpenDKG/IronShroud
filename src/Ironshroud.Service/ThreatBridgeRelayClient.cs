// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ironshroud.Contracts.Threat;

namespace Ironshroud.Service;

public sealed record ThreatBridgeLookupResult(
    string Indicator,
    string Verdict,
    string? Identifier = null,
    string? Severity = null,
    string? PolicyCategory = null,
    string? Source = null,
    bool FromBloomNegative = false);

/// <summary>
/// Lightweight Bloom-first + Cloudflare Thin Relay client for Ironshroud.
///
/// Keeps ordinary user PCs fast and private:
/// 1. Checks the in-memory <see cref="ThreatBridgeBloomFilter"/> (~307 KB, ~0.01 ms).
///    99.9% of clean indicators return <c>unknown</c> immediately with ZERO network calls.
/// 2. Only on a Bloom hit (~0.1%) calls <c>GET /v1/check?indicator=...</c> on the
///    configured Thin Relay (HTTPS Cloudflare Worker or loopback ThreatBridge) to get
///    the exact <c>block</c> / <c>flag</c> / <c>unknown</c> verdict.
/// </summary>
public sealed class ThreatBridgeRelayClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly Uri? _baseUri;
    private readonly string? _token;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private volatile ThreatBridgeBloomFilter? _bloom;

    public ThreatBridgeRelayClient(
        string? relayUrl = null,
        string? token = null,
        ThreatBridgeBloomFilter? initialBloom = null,
        HttpClient? httpClient = null)
    {
        var raw = (relayUrl
            ?? Environment.GetEnvironmentVariable("THREATBRIDGE_URL")
            ?? Environment.GetEnvironmentVariable("THREATBRIDGE_RELAY_URL")
            ?? ThreatBridgePushClient.DefaultBaseUrl).Trim();
        _baseUri = TryParseAllowedUri(raw);
        _token = string.IsNullOrWhiteSpace(token)
            ? Environment.GetEnvironmentVariable("THREATBRIDGE_API_TOKEN")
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

    public void SetBloom(ThreatBridgeBloomFilter bloom) => _bloom = bloom;

    private static bool IsOfflineEnvActive()
    {
        var env = Environment.GetEnvironmentVariable("IRONSHROUD_OFFLINE");
        return string.Equals(env, "1", StringComparison.Ordinal) ||
               string.Equals(env, "true", StringComparison.OrdinalIgnoreCase);
    }

    private const string PinnedFeedSpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==";

    public async Task<bool> RefreshBloomAsync(CancellationToken cancellationToken = default)
    {
        if (!IsConfigured)
        {
            return false;
        }

        try
        {
            string? expectedSha256 = null;

            // Prefer the ECDSA P-256 signed TUF trust manifest (/v1/trust/manifest.json) as the
            // authoritative bloom.bin hash so the service does not rely solely on unsigned index.json.
            using (var trustReq = BuildGet("/v1/trust/manifest.json"))
            using (var trustResp = await _http.SendAsync(trustReq, cancellationToken).ConfigureAwait(false))
            {
                if (trustResp.IsSuccessStatusCode)
                {
                    var trustJson = await trustResp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                    if (!TryVerifyTufBloomSha256(trustJson, out var tufBloomSha))
                    {
                        // Trust manifest was served but failed signature/expiry verification -> fail closed.
                        return false;
                    }

                    expectedSha256 = tufBloomSha;
                }
            }

            if (string.IsNullOrWhiteSpace(expectedSha256))
            {
                using var metaReq = BuildGet("/v1/index/index.json");
                using var metaResp = await _http.SendAsync(metaReq, cancellationToken).ConfigureAwait(false);
                if (metaResp.IsSuccessStatusCode)
                {
                    var metaJson = await metaResp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(metaJson);
                    if (doc.RootElement.TryGetProperty("bloom", out var bloomObj) &&
                        bloomObj.TryGetProperty("sha256", out var shaProp))
                    {
                        expectedSha256 = shaProp.GetString();
                    }
                }
            }

            using var binReq = BuildGet("/v1/index/bloom.bin");
            using var binResp = await _http.SendAsync(binReq, cancellationToken).ConfigureAwait(false);
            if (!binResp.IsSuccessStatusCode)
            {
                return false;
            }

            var raw = await binResp.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(expectedSha256))
            {
                var actual = Convert.ToHexStringLower(SHA256.HashData(raw));
                if (!string.Equals(actual, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            _bloom = ThreatBridgeBloomFilter.FromBytes(raw);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryVerifyTufBloomSha256(string rawJson, out string? bloomSha256)
    {
        bloomSha256 = null;
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (!root.TryGetProperty("payload", out var payloadEl) || payloadEl.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("signature_b64", out var sigEl) || sigEl.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var sigBytes = Convert.FromBase64String(sigEl.GetString() ?? string.Empty);
            var canonical = CanonicalizeJsonElement(payloadEl);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(PinnedFeedSpkiBase64), out _);
            if (!ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return false;
            }

            if (payloadEl.TryGetProperty("expires_utc", out var expEl) &&
                DateTimeOffset.TryParse(expEl.GetString(), out var expUtc) &&
                expUtc < DateTimeOffset.UtcNow)
            {
                return false;
            }

            if (payloadEl.TryGetProperty("targets", out var targets) &&
                targets.ValueKind == JsonValueKind.Object &&
                targets.TryGetProperty("bloom.bin", out var bloomTarget) &&
                bloomTarget.TryGetProperty("sha256", out var shaEl))
            {
                bloomSha256 = shaEl.GetString();
                return !string.IsNullOrWhiteSpace(bloomSha256);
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

    public async Task<ThreatBridgeLookupResult> CheckAsync(
        string indicator,
        CancellationToken cancellationToken = default)
    {
        var id = (indicator ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(id))
        {
            return new ThreatBridgeLookupResult(id, "unknown", FromBloomNegative: true);
        }

        var bloom = _bloom;
        if (bloom is not null && !MightMatchBloom(bloom, id))
        {
            // Fast negative: 99.9% of clean checks finish here with ZERO network I/O.
            return new ThreatBridgeLookupResult(id, "unknown", FromBloomNegative: true);
        }

        if (!IsConfigured)
        {
            return new ThreatBridgeLookupResult(id, "unknown");
        }

        try
        {
            var path = $"/v1/check?indicator={Uri.EscapeDataString(id)}";
            using var req = BuildGet(path);
            using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new ThreatBridgeLookupResult(id, "unknown");
            }

            var text = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            return new ThreatBridgeLookupResult(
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
            return new ThreatBridgeLookupResult(id, "unknown");
        }
    }

    private static bool MightMatchBloom(ThreatBridgeBloomFilter bloom, string id)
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

    internal static Uri? TryParseAllowedUri(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (uri.IsLoopback || string.Equals(uri.Host, "127.0.0.1", StringComparison.Ordinal))
        {
            return uri.Scheme is "http" or "https" ? uri : null;
        }

        // H18: Remote Thin Relay MUST be HTTPS AND pinned to official OpenDKG hosts unless
        // THREATBRIDGE_ALLOW_CUSTOM_HOST=1 is explicitly set by the operator.
        if (uri.Scheme != "https")
        {
            return null;
        }

        var host = uri.Host;
        var isPinnedOfficialHost =
            host.Equals("threatbridge-thin-relay.opendkg.workers.dev", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("opendkg.org", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".opendkg.org", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".opendkg.workers.dev", StringComparison.OrdinalIgnoreCase);

        if (isPinnedOfficialHost)
        {
            return uri;
        }

        var allowCustom = Environment.GetEnvironmentVariable("THREATBRIDGE_ALLOW_CUSTOM_HOST");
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
