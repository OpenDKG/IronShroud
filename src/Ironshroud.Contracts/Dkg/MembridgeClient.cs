// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ironshroud.Contracts.Dkg;

/// <summary>Health snapshot returned by <c>GET /v1/health</c> on local <c>membridged</c>.</summary>
public sealed record MembridgeHealthDto
{
    public string Version { get; init; } = string.Empty;

    public bool NodeConfigured { get; init; }

    public bool WorkerEnabled { get; init; }

    public MembridgeSnapshotSummaryDto? Snapshots { get; init; }
}

public sealed record MembridgeSnapshotSummaryDto
{
    public int? ActiveVersion { get; init; }

    public string? Kind { get; init; }

    public string? ExpiresAt { get; init; }

    public string? RulesStatus { get; init; }
}

public sealed record MembridgeRememberRequest
{
    public string Namespace { get; init; } = "ironshroud-workspace";

    public string Type { get; init; } = "finding";

    public string Title { get; init; } = string.Empty;

    public IReadOnlyList<string> Tags { get; init; } = [];

    public string Visibility { get; init; } = "local";

    public object Data { get; init; } = new { };
}

public sealed record MembridgeRememberResponse
{
    public string Id { get; init; } = string.Empty;

    public string Visibility { get; init; } = string.Empty;

    public string ContentHash { get; init; } = string.Empty;

    public string CreatedAt { get; init; } = string.Empty;
}

public sealed record MembridgeFindRequest
{
    public string? Namespace { get; init; }

    public string? Type { get; init; }

    public IReadOnlyList<string>? Tags { get; init; }

    public string? Text { get; init; }

    public bool IncludeSnapshots { get; init; } = true;

    public int Limit { get; init; } = 20;
}

public sealed record MembridgeMemoryItem
{
    public string Id { get; init; } = string.Empty;

    public string Namespace { get; init; } = string.Empty;

    public string Type { get; init; } = string.Empty;

    public string Title { get; init; } = string.Empty;

    public string Source { get; init; } = "local";

    public string Visibility { get; init; } = "local";

    public IReadOnlyList<string> Tags { get; init; } = [];

    public JsonElement Data { get; init; }
}

public sealed record MembridgeFindResponse
{
    public IReadOnlyList<MembridgeMemoryItem> Items { get; init; } = [];

    public string RulesStatus { get; init; } = "stale";

    public int Total { get; init; }
}

public sealed record MembridgeUpliftRequest
{
    public string MemoryId { get; init; } = string.Empty;

    public string ContextGraphId { get; init; } = string.Empty;

    public string ExpectedAccessPolicy { get; init; } = "private";
}

public sealed record MembridgeJobStateDto
{
    public string Code { get; init; } = string.Empty;

    public string Message { get; init; } = string.Empty;

    public bool Retryable { get; init; }
}

public sealed record MembridgeJobAcceptedResponse
{
    public string JobId { get; init; } = string.Empty;

    public string Operation { get; init; } = string.Empty;

    public string Status { get; init; } = string.Empty;

    public MembridgeJobStateDto? State { get; init; }

    public bool Deduplicated { get; init; }
}

public sealed record MembridgeJobResponse
{
    public string JobId { get; init; } = string.Empty;

    public string MemoryId { get; init; } = string.Empty;

    public string Operation { get; init; } = string.Empty;

    public string ContextGraphId { get; init; } = string.Empty;

    public string Stage { get; init; } = string.Empty;

    public string Status { get; init; } = string.Empty;

    public string? Ual { get; init; }

    public string? ErrorCode { get; init; }

    public string? ErrorMessage { get; init; }

    public bool Retryable { get; init; }

    public int Attempts { get; init; }

    public string UpdatedAt { get; init; } = string.Empty;
}

/// <summary>
/// Loopback-only HTTP client for the <c>membridged</c> (DKG Edge Lite) five-call contract
/// (<c>remember</c>, <c>find</c>, <c>share</c>, <c>publish</c>, <c>getJob</c>) plus <c>/v1/health</c>.
/// Never opens SQLite directly, never follows redirects, and never uses system proxies.
/// </summary>
public sealed class MembridgeClient : IDisposable
{
    public const int DefaultPort = 47192;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = true,
    };

    private readonly Uri _baseUri;
    private readonly string _token;
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;

    public MembridgeClient(Uri baseUri, string token, HttpClient? httpClient = null)
    {
        ArgumentNullException.ThrowIfNull(baseUri);
        if (!baseUri.IsLoopback || !string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("membridged baseUri must be a loopback http:// URL.", nameof(baseUri));
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            throw new ArgumentException("membridged session token must not be empty.", nameof(token));
        }

        _baseUri = baseUri;
        _token = token.Trim();
        _ownsHttpClient = httpClient is null;
        _http = httpClient ?? CreateLoopbackClient();
    }

    private static HttpClient CreateLoopbackClient()
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
        };
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    public Task<MembridgeHealthDto> GetHealthAsync(CancellationToken cancellationToken = default) =>
        SendAsync<MembridgeHealthDto>(HttpMethod.Get, "/v1/health", payload: null, cancellationToken);

    public Task<MembridgeRememberResponse> RememberAsync(
        MembridgeRememberRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync<MembridgeRememberResponse>(HttpMethod.Post, "/v1/remember", request, cancellationToken);
    }

    public Task<MembridgeFindResponse> FindAsync(
        MembridgeFindRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync<MembridgeFindResponse>(HttpMethod.Post, "/v1/find", request, cancellationToken);
    }

    public Task<MembridgeJobAcceptedResponse> ShareAsync(
        MembridgeUpliftRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync<MembridgeJobAcceptedResponse>(HttpMethod.Post, "/v1/share", request, cancellationToken);
    }

    public Task<MembridgeJobAcceptedResponse> PublishAsync(
        MembridgeUpliftRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync<MembridgeJobAcceptedResponse>(HttpMethod.Post, "/v1/publish", request, cancellationToken);
    }

    public Task<MembridgeJobResponse> GetJobAsync(
        string jobId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jobId);
        return SendAsync<MembridgeJobResponse>(
            HttpMethod.Get,
            $"/v1/jobs/{Uri.EscapeDataString(jobId)}",
            payload: null,
            cancellationToken);
    }

    private async Task<T> SendAsync<T>(
        HttpMethod method,
        string path,
        object? payload,
        CancellationToken cancellationToken)
    {
        using var message = new HttpRequestMessage(method, new Uri(_baseUri, path));
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);

        if (payload is not null)
        {
            var json = JsonSerializer.Serialize(payload, JsonOptions);
            message.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseContentRead, cancellationToken)
            .ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"membridged returned HTTP {(int)response.StatusCode}: {body}",
                inner: null,
                response.StatusCode);
        }

        return JsonSerializer.Deserialize<T>(body, JsonOptions)
               ?? throw new InvalidDataException("membridged returned an empty JSON response.");
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
