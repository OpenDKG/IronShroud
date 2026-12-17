// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Ironshroud.Contracts.Threat;

namespace Ironshroud.Service;

/// <summary>
/// Non-blocking realtime push bridge from Ironshroud's verified/observed
/// <see cref="ThreatShareController"/> queue into a local ThreatBridge instance or the
/// pinned OpenDKG ThreatBridge Thin Relay (<c>POST /v1/observations</c> and
/// <c>POST /v1/observations/withdraw</c>).
///
/// Strict anti-echo &amp; safety guarantees:
/// - Loopback (127.0.0.1 / localhost / ::1) or pinned OpenDKG HTTPS relay only (custom remote
///   hosts require explicit <c>THREATBRIDGE_ALLOW_CUSTOM_HOST=1</c>).
/// - Never forwards <see cref="ThreatShareEvidenceClass.PublicFeedMatch"/>,
///   <see cref="ThreatShareEvidenceClass.LocalObservation"/>, or
///   <see cref="ThreatSharePublicationEligibility.LocalOnly"/> candidates.
/// - Submits strictly FLAG-only kinds (<c>candidate</c>, <c>phishing</c>, <c>skill</c>)
///   under <c>source_id = "ironshroud"</c>.
/// - Fail-open: if ThreatBridge is not reachable, returns false so callers can mark the candidate
///   deferred for retry without ever throwing or blocking Ironshroud.
/// </summary>
public sealed class ThreatBridgePushClient : IDisposable
{
    public const string DefaultBaseUrl = "https://threatbridge-thin-relay.opendkg.workers.dev";
    public const string LocalLoopbackUrl = "http://127.0.0.1:8787";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly Uri? _baseUri;
    private readonly string? _token;
    private readonly bool _enabled;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    public ThreatBridgePushClient(
        string? baseUrl = null,
        string? token = null,
        bool? enabled = null,
        HttpClient? httpClient = null)
    {
        // K14/K22: Strict opt-in for service realtime push (disabled by default unless explicitly
        // enabled by caller or THREATBRIDGE_REALTIME_PUSH=1/true), and always disabled under IRONSHROUD_OFFLINE=1.
        var offlineEnv = Environment.GetEnvironmentVariable("IRONSHROUD_OFFLINE");
        var isOffline = string.Equals(offlineEnv, "1", StringComparison.Ordinal) ||
                        string.Equals(offlineEnv, "true", StringComparison.OrdinalIgnoreCase);
        var envEnabled = Environment.GetEnvironmentVariable("THREATBRIDGE_REALTIME_PUSH");
        _enabled = !isOffline && (enabled ?? (string.Equals(envEnabled, "1", StringComparison.Ordinal) ||
            string.Equals(envEnabled, "true", StringComparison.OrdinalIgnoreCase)));

        var rawUrl = (baseUrl
            ?? Environment.GetEnvironmentVariable("THREATBRIDGE_URL")
            ?? Environment.GetEnvironmentVariable("THREATBRIDGE_RELAY_URL")
            ?? DefaultBaseUrl).Trim();
        _baseUri = ThreatBridgeRelayClient.TryParseAllowedUri(rawUrl);
        _token = string.IsNullOrWhiteSpace(token)
            ? Environment.GetEnvironmentVariable("THREATBRIDGE_API_TOKEN")
            : token;

        if (httpClient is null)
        {
            var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectTimeout = TimeSpan.FromSeconds(1),
            };
            _http = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = TimeSpan.FromSeconds(2),
            };
            _ownsHttp = true;
        }
        else
        {
            _http = httpClient;
            _ownsHttp = false;
        }
    }

    public bool IsConfigured => _enabled && _baseUri is not null;

    public static bool IsEligibleForPush(ThreatShareCandidate candidate)
    {
        if (candidate is null || string.IsNullOrWhiteSpace(candidate.Id))
        {
            return false;
        }

        // Strict anti-echo: never push public-list matches or local-only rows back.
        if (candidate.EvidenceClass is ThreatShareEvidenceClass.PublicFeedMatch or
                ThreatShareEvidenceClass.LocalObservation ||
            candidate.PublicationEligibility == ThreatSharePublicationEligibility.LocalOnly)
        {
            return false;
        }

        return candidate.Source is ThreatShareSource.AiAnalyst or ThreatShareSource.Operator;
    }

    public static string MapKind(ThreatShareCandidate candidate)
    {
        var reason = (candidate.Reason ?? string.Empty).Trim().ToLowerInvariant();
        if (reason.Contains("phish", StringComparison.Ordinal))
        {
            return "phishing";
        }

        if (candidate.Id.StartsWith("skill:", StringComparison.OrdinalIgnoreCase) ||
            reason.Contains("mcp", StringComparison.Ordinal) ||
            reason.Contains("skill", StringComparison.Ordinal))
        {
            return "skill";
        }

        return "candidate";
    }

    public async Task<bool> TryPushCandidateAsync(
        ThreatShareCandidate candidate,
        CancellationToken cancellationToken = default)
    {
        if (!IsConfigured || !IsEligibleForPush(candidate))
        {
            return false;
        }

        var payload = new
        {
            identifier = candidate.Id,
            source_id = "ironshroud",
            kind = MapKind(candidate),
            severity = string.IsNullOrWhiteSpace(candidate.Severity) ? "high" : candidate.Severity,
            license = "private",
            redistribution = "local-only",
            source_item_id = $"ironshroud:{candidate.Id}",
            first_seen = candidate.ObservedUtc.ToUniversalTime().ToString("O"),
            last_seen = DateTimeOffset.UtcNow.ToString("O"),
            evidence = new
            {
                source = candidate.Source.ToString(),
                reason = candidate.Reason,
                context = candidate.Context,
                evidence_class = candidate.EvidenceClass.ToString(),
                proof_grade = candidate.ProofGrade.ToString(),
                eligibility = candidate.PublicationEligibility.ToString(),
                summary = candidate.Detail,
            },
        };

        return await PostJsonAsync("/v1/observations", payload, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> TryWithdrawCandidateAsync(
        string identifier,
        string? reason = null,
        CancellationToken cancellationToken = default)
    {
        if (!IsConfigured || string.IsNullOrWhiteSpace(identifier))
        {
            return false;
        }

        var payload = new
        {
            identifier = identifier.Trim(),
            source_id = "ironshroud",
            reason = string.IsNullOrWhiteSpace(reason) ? "retracted in Ironshroud" : reason.Trim(),
        };

        return await PostJsonAsync("/v1/observations/withdraw", payload, cancellationToken).ConfigureAwait(false);
    }

    private async Task<bool> PostJsonAsync(string path, object body, CancellationToken cancellationToken)
    {
        if (_baseUri is null)
        {
            return false;
        }

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(_baseUri, path));
            if (!string.IsNullOrWhiteSpace(_token))
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token.Trim());
            }

            req.Content = new StringContent(
                JsonSerializer.Serialize(body, JsonOptions),
                Encoding.UTF8,
                "application/json");

            using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            // Fail-open: ThreatBridge is optional and must never disrupt Ironshroud.
            return false;
        }
    }

    private static Uri? TryParseLoopbackUri(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (uri.Scheme is not ("http" or "https"))
        {
            return null;
        }

        if (!uri.IsLoopback && !string.Equals(uri.Host, "127.0.0.1", StringComparison.Ordinal))
        {
            return null;
        }

        return uri;
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
