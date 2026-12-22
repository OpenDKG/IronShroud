// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LockTier.Contracts.Dkg;

public sealed record OpenDkgRelayFindingRequest
{
    public string ContextGraphId { get; init; } = "locktier-security-memory";

    public string Indicator { get; init; } = string.Empty;

    public string IndicatorType { get; init; } = "domain";

    public string Category { get; init; } = "ai-analyst-triage";

    public string Severity { get; init; } = "medium";

    public string Summary { get; init; } = string.Empty;

    public string SourceComponent { get; init; } = "LockTier.AiAnalyst";

    public string ObservedUtc { get; init; } = string.Empty;
}

public sealed record OpenDkgRelayNetworkStats
{
    public string ContextGraphId { get; init; } = string.Empty;

    public int GraphAssets { get; init; }

    public long DownloadedTriples { get; init; }

    public int VerifiedRules { get; init; }

    public int CommunityThreats { get; init; }

    public int FindingsLogged { get; init; }

    public string SyncedAtUtc { get; init; } = string.Empty;
}

public sealed record OpenDkgRelayHealthResult
{
    public bool Ok { get; init; }

    public string Service { get; init; } = string.Empty;

    public string Version { get; init; } = string.Empty;

    public int FindingsCount { get; init; }

    public int QueuedCount { get; init; }

    public OpenDkgRelayNetworkStats? NetworkStats { get; init; }
}

public sealed record OpenDkgRelayFindingItem
{
    public string Id { get; init; } = string.Empty;

    [JsonPropertyName("context_graph_id")]
    public string ContextGraphId { get; init; } = string.Empty;

    public string Indicator { get; init; } = string.Empty;

    [JsonPropertyName("indicator_type")]
    public string IndicatorType { get; init; } = string.Empty;

    public string Category { get; init; } = string.Empty;

    public string Severity { get; init; } = string.Empty;

    public string Summary { get; init; } = string.Empty;

    [JsonPropertyName("source_component")]
    public string SourceComponent { get; init; } = string.Empty;

    [JsonPropertyName("observed_utc")]
    public string ObservedUtc { get; init; } = string.Empty;

    [JsonPropertyName("received_utc")]
    public string ReceivedUtc { get; init; } = string.Empty;

    [JsonPropertyName("dkg_status")]
    public string DkgStatus { get; init; } = string.Empty;
}

public sealed record OpenDkgRelayFindingsResult
{
    public bool Ok { get; init; }

    public int Count { get; init; }

    public IReadOnlyList<OpenDkgRelayFindingItem> Items { get; init; } = [];
}

public sealed record OpenDkgRelaySubmitResult
{
    public bool Ok { get; init; }

    public string Id { get; init; } = string.Empty;

    public string Status { get; init; } = string.Empty;

    public string? Ual { get; init; }

    public bool Deduplicated { get; init; }

    public string? Error { get; init; }
}

/// <summary>
/// Lightweight HTTPS client for the OpenDKG Community Relay (<c>https://relay.opendkg.org</c>).
/// Allows users to opt-in share sanitized findings without running a heavy local DKG node.
/// Strictly opt-in (only called on explicit user action), HTTPS-only, and never follows redirects.
/// </summary>
public sealed class OpenDkgRelayClient : IDisposable
{
    public const string DefaultRelayUrl = "https://relay.opendkg.org";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = true,
    };

    private const int MaxResponseBytes = 2 * 1024 * 1024;

    private static async Task<string?> TryReadBoundedStringAsync(HttpContent content, CancellationToken cancellationToken)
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

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private readonly Uri _baseUri;
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;

    public OpenDkgRelayClient(Uri? baseUri = null, HttpClient? httpClient = null)
    {
        var resolved = baseUri ?? new Uri(DefaultRelayUrl, UriKind.Absolute);
        if (!string.Equals(resolved.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) && !resolved.IsLoopback)
        {
            throw new ArgumentException("OpenDKG Relay URL must use HTTPS (or loopback for tests).", nameof(baseUri));
        }

        _baseUri = resolved;
        _ownsHttpClient = httpClient is null;
        _http = httpClient ?? CreateSafeClient();
    }

    private static HttpClient CreateSafeClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
        };
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    private static bool IsOfflineEnvActive() => StrictOfflineGate.IsActive();

    public async Task<OpenDkgRelayHealthResult> GetHealthAsync(CancellationToken cancellationToken = default)
    {
        if (IsOfflineEnvActive())
        {
            return new OpenDkgRelayHealthResult { Ok = false };
        }

        var version = typeof(OpenDkgRelayClient).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
        using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_baseUri, "/v1/health"));
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        message.Headers.UserAgent.ParseAdd($"LockTier/{version}");

        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            return new OpenDkgRelayHealthResult { Ok = false };
        }

        var body = await TryReadBoundedStringAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return new OpenDkgRelayHealthResult { Ok = false };
        }

        return JsonSerializer.Deserialize<OpenDkgRelayHealthResult>(body, JsonOptions)
               ?? new OpenDkgRelayHealthResult { Ok = false };
    }

    public async Task<OpenDkgRelayFindingsResult> GetFindingsAsync(
        int limit = 100,
        CancellationToken cancellationToken = default)
    {
        if (IsOfflineEnvActive())
        {
            return new OpenDkgRelayFindingsResult { Ok = false };
        }

        var bounded = Math.Clamp(limit, 1, 500);
        var version = typeof(OpenDkgRelayClient).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
        using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_baseUri, $"/v1/findings?limit={bounded}"));
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        message.Headers.UserAgent.ParseAdd($"LockTier/{version}");

        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            return new OpenDkgRelayFindingsResult { Ok = false };
        }

        var body = await TryReadBoundedStringAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return new OpenDkgRelayFindingsResult { Ok = false };
        }

        return JsonSerializer.Deserialize<OpenDkgRelayFindingsResult>(body, JsonOptions)
               ?? new OpenDkgRelayFindingsResult { Ok = false };
    }

    public async Task<OpenDkgRelaySubmitResult> SubmitFindingAsync(
        OpenDkgRelayFindingRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (IsOfflineEnvActive())
        {
            return new OpenDkgRelaySubmitResult { Ok = false, Error = "offline_mode" };
        }

        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri(_baseUri, "/v1/findings"));
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        message.Headers.UserAgent.ParseAdd("LockTier/1.6");
        message.Content = new StringContent(
            JsonSerializer.Serialize(request, JsonOptions),
            Encoding.UTF8,
            "application/json");

        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        var body = await TryReadBoundedStringAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return new OpenDkgRelaySubmitResult
            {
                Ok = false,
                Error = "response_too_large",
            };
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<OpenDkgRelaySubmitResult>(body, JsonOptions);
            if (parsed is not null)
            {
                return parsed;
            }
        }
        catch (JsonException)
        {
        }

        return new OpenDkgRelaySubmitResult
        {
            Ok = false,
            Error = $"HTTP {(int)response.StatusCode}",
        };
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
