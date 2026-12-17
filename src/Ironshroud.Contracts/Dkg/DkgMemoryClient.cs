// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Ironshroud.Contracts.Blackbox;

namespace Ironshroud.Contracts.Dkg;

/// <summary>
/// Loopback-only HTTP client for the local OriginTrail DKG v10 Edge Node public API.
/// Exercises Working Memory (WM), Shared Working Memory (SWM), Context Graphs, and scoped
/// SPARQL queries without importing internal DKG packages or performing on-chain VM writes.
/// </summary>
public sealed partial class DkgMemoryClient : IDisposable
{
    public const string WorkingMemoryView = "working-memory";
    public const string SharedWorkingMemoryView = "shared-working-memory";

    private const string ThreatNamespace = "https://ironshroud.opendkg.org/ns/threat#";
    private const string ProvGeneratedAtTime = "http://www.w3.org/ns/prov#generatedAtTime";
    private const string ProvWasAttributedTo = "http://www.w3.org/ns/prov#wasAttributedTo";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly Uri _baseUri;
    private readonly string _home;
    private readonly string? _authToken;
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;

    /// <summary>
    /// Creates a client bound to a local DKG home directory, reading <c>api.port</c> and <c>auth.token</c>.
    /// </summary>
    public DkgMemoryClient(string dkgHome, HttpClient? httpClient = null)
        : this(ResolveLoopbackUri(dkgHome), ReadHomeToken(dkgHome), httpClient, dkgHome)
    {
    }

    /// <summary>
    /// Creates a client targeting an explicit loopback DKG HTTP base URI.
    /// </summary>
    public DkgMemoryClient(Uri baseUri, string? authToken = null, HttpClient? httpClient = null)
        : this(baseUri, authToken, httpClient, baseUri?.ToString() ?? string.Empty)
    {
    }

    private DkgMemoryClient(Uri baseUri, string? authToken, HttpClient? httpClient, string homeLabel)
    {
        ArgumentNullException.ThrowIfNull(baseUri);

        if (!baseUri.IsAbsoluteUri ||
            (!string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("DKG memory base URI must be an absolute http/https URI.", nameof(baseUri));
        }

        if (!IsLoopbackHost(baseUri.Host))
        {
            throw new ArgumentException(
                $"DKG memory client only allows local loopback hosts (got '{baseUri.Host}').",
                nameof(baseUri));
        }

        var raw = baseUri.AbsoluteUri;
        _baseUri = raw.EndsWith('/') ? baseUri : new Uri(raw + "/", UriKind.Absolute);
        _home = string.IsNullOrWhiteSpace(homeLabel) ? _baseUri.AbsoluteUri : homeLabel;
        _authToken = string.IsNullOrWhiteSpace(authToken) ? null : authToken.Trim();
        _ownsHttpClient = httpClient is null;
        _http = httpClient ?? new HttpClient(new HttpClientHandler { UseProxy = false }, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(60),
        };
    }

    public Uri BaseUri => _baseUri;

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }

    /// <summary>Queries <c>GET /api/agent/identity</c> on the local DKG node.</summary>
    public async Task<DkgIdentity> GetIdentityAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendJsonAsync(HttpMethod.Get, "api/agent/identity", payload: null, cancellationToken)
            .ConfigureAwait(false);
        if (!response.Reachable)
        {
            return new DkgIdentity(false, null, _home, null, null, response.ErrorDetail);
        }

        if (response.StatusCode == (int)HttpStatusCode.Unauthorized)
        {
            return new DkgIdentity(
                false,
                response.StatusCode,
                _home,
                null,
                null,
                "401 Unauthorized from /api/agent/identity (check auth.token alignment).");
        }

        if (!response.IsSuccessStatusCode)
        {
            return new DkgIdentity(
                false,
                response.StatusCode,
                _home,
                null,
                null,
                $"HTTP {response.StatusCode} from /api/agent/identity.");
        }

        try
        {
            using var doc = JsonDocument.Parse(response.Body);
            var root = doc.RootElement;
            var agentAddress = ReadOptionalString(root, "agentAddress");
            var agentDid = ReadOptionalString(root, "agentDid");
            var verified = !string.IsNullOrWhiteSpace(agentAddress) || !string.IsNullOrWhiteSpace(agentDid);
            var detail = verified
                ? $"Verified identity {(agentDid ?? agentAddress)}."
                : "GET /api/agent/identity returned an empty agent payload.";
            return new DkgIdentity(verified, response.StatusCode, _home, agentAddress, agentDid, detail);
        }
        catch (JsonException exception)
        {
            return new DkgIdentity(
                false,
                response.StatusCode,
                _home,
                null,
                null,
                $"Invalid JSON from /api/agent/identity: {exception.Message}");
        }
    }

    /// <summary>Lists Context Graphs known to the local DKG node via <c>GET /api/context-graph/list</c>.</summary>
    public async Task<List<DkgContextGraphInfo>> ListContextGraphsAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendJsonAsync(HttpMethod.Get, "api/context-graph/list", payload: null, cancellationToken)
            .ConfigureAwait(false);
        if (!response.Reachable || !response.IsSuccessStatusCode || string.IsNullOrWhiteSpace(response.Body))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(response.Body);
            var root = doc.RootElement;
            JsonElement arrayElement;
            if (root.ValueKind == JsonValueKind.Array)
            {
                arrayElement = root;
            }
            else if (root.ValueKind == JsonValueKind.Object &&
                     TryGetPropertyIgnoreCase(root, "contextGraphs", out var graphsProp) &&
                     graphsProp.ValueKind == JsonValueKind.Array)
            {
                arrayElement = graphsProp;
            }
            else
            {
                return [];
            }

            var list = new List<DkgContextGraphInfo>();
            foreach (var item in arrayElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var id = ReadOptionalString(item, "id") ?? ReadOptionalString(item, "contextGraphId");
                if (string.IsNullOrWhiteSpace(id))
                {
                    continue;
                }

                var name = ReadOptionalString(item, "name") ?? id;
                var description = ReadOptionalString(item, "description");
                var accessPolicy = ReadOptionalInt(item, "accessPolicy");
                list.Add(new DkgContextGraphInfo(id, name, description, accessPolicy));
            }

            return list;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>Checks whether <paramref name="contextGraphId"/> exists via <c>GET /api/context-graph/exists</c>.</summary>
    public async Task<bool> ContextGraphExistsAsync(
        string contextGraphId,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(contextGraphId, nameof(contextGraphId));
        var response = await SendJsonAsync(
                HttpMethod.Get,
                $"api/context-graph/exists?id={Uri.EscapeDataString(contextGraphId)}",
                payload: null,
                cancellationToken)
            .ConfigureAwait(false);
        if (!response.Reachable || !response.IsSuccessStatusCode || string.IsNullOrWhiteSpace(response.Body))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(response.Body);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.True)
            {
                return true;
            }

            if (root.ValueKind == JsonValueKind.False)
            {
                return false;
            }

            return root.ValueKind == JsonValueKind.Object &&
                   TryGetPropertyIgnoreCase(root, "exists", out var existsProp) &&
                   existsProp.ValueKind == JsonValueKind.True;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Ensures <paramref name="contextGraphId"/> exists locally, creating it with <c>POST /api/context-graph/create</c>
    /// (defaulting to private accessPolicy=1) if missing.
    /// </summary>
    public async Task<bool> EnsureContextGraphAsync(
        string contextGraphId,
        string name,
        string? description = null,
        int accessPolicy = 1,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(contextGraphId, nameof(contextGraphId));
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Context graph name cannot be empty.", nameof(name));
        }

        if (await ContextGraphExistsAsync(contextGraphId, cancellationToken).ConfigureAwait(false))
        {
            return true;
        }

        var response = await SendJsonAsync(
                HttpMethod.Post,
                "api/context-graph/create",
                new CreateContextGraphRequest(contextGraphId, name.Trim(), description, accessPolicy),
                cancellationToken)
            .ConfigureAwait(false);
        if (!response.Reachable)
        {
            return false;
        }

        if (response.IsSuccessStatusCode || response.StatusCode == (int)HttpStatusCode.Conflict)
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Writes a sanitized PROV-O threat finding into private Working Memory (WM) and optionally finalizes it
    /// via <c>POST /api/knowledge-assets</c> (with 409 fallback to <c>wm/write</c>) and <c>wm/finalize</c>.
    /// </summary>
    public async Task<DkgWmWriteResult> WriteFindingToWorkingMemoryAsync(
        string contextGraphId,
        string assetName,
        DkgThreatFinding finding,
        bool finalize = true,
        string? subGraphName = null,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(contextGraphId, nameof(contextGraphId));
        ValidateIdentifier(assetName, nameof(assetName));
        ArgumentNullException.ThrowIfNull(finding);

        var quads = DkgThreatQuadBuilder.BuildQuads(finding);
        var normalizedSubGraph = string.IsNullOrWhiteSpace(subGraphName) ? null : subGraphName.Trim();

        var createResponse = await SendJsonAsync(
                HttpMethod.Post,
                "api/knowledge-assets",
                new CreateKnowledgeAssetRequest(contextGraphId, assetName, normalizedSubGraph, quads, Finalize: false),
                cancellationToken)
            .ConfigureAwait(false);

        if (!createResponse.Reachable)
        {
            return new DkgWmWriteResult(
                false,
                contextGraphId,
                assetName,
                quads.Count,
                false,
                null,
                null,
                null,
                null,
                0,
                createResponse.ErrorDetail);
        }

        var writeStatus = createResponse.StatusCode;
        var writeSuccess = createResponse.IsSuccessStatusCode;

        if (createResponse.StatusCode == (int)HttpStatusCode.Conflict)
        {
            var writeResponse = await SendJsonAsync(
                    HttpMethod.Post,
                    $"api/knowledge-assets/{Uri.EscapeDataString(assetName)}/wm/write",
                    new WmWriteRequest(contextGraphId, quads, normalizedSubGraph),
                    cancellationToken)
                .ConfigureAwait(false);

            if (!writeResponse.Reachable)
            {
                return new DkgWmWriteResult(
                    false,
                    contextGraphId,
                    assetName,
                    quads.Count,
                    false,
                    null,
                    null,
                    null,
                    null,
                    0,
                    writeResponse.ErrorDetail);
            }

            writeStatus = writeResponse.StatusCode;
            writeSuccess = writeResponse.IsSuccessStatusCode;
        }

        if (!writeSuccess)
        {
            return new DkgWmWriteResult(
                false,
                contextGraphId,
                assetName,
                quads.Count,
                false,
                null,
                null,
                null,
                null,
                writeStatus,
                $"WM write returned HTTP {writeStatus}.");
        }

        if (!finalize)
        {
            return new DkgWmWriteResult(
                true,
                contextGraphId,
                assetName,
                quads.Count,
                false,
                null,
                null,
                null,
                null,
                writeStatus,
                $"Wrote {quads.Count} quads to Working Memory draft '{assetName}'.");
        }

        var finalizeResponse = await SendJsonAsync(
                HttpMethod.Post,
                $"api/knowledge-assets/{Uri.EscapeDataString(assetName)}/wm/finalize",
                new WmFinalizeRequest(contextGraphId, normalizedSubGraph),
                cancellationToken)
            .ConfigureAwait(false);

        if (!finalizeResponse.Reachable)
        {
            return new DkgWmWriteResult(
                false,
                contextGraphId,
                assetName,
                quads.Count,
                false,
                null,
                null,
                null,
                null,
                0,
                finalizeResponse.ErrorDetail);
        }

        if (!finalizeResponse.IsSuccessStatusCode)
        {
            return new DkgWmWriteResult(
                false,
                contextGraphId,
                assetName,
                quads.Count,
                false,
                null,
                null,
                null,
                null,
                finalizeResponse.StatusCode,
                $"wm/finalize returned HTTP {finalizeResponse.StatusCode}.");
        }

        TryParseJson(finalizeResponse.Body, out var finRoot);
        var assertionUri = ReadOptionalString(finRoot, "assertionUri");
        var merkleRoot = ReadOptionalString(finRoot, "merkleRoot");
        var authorAddress = ReadOptionalString(finRoot, "authorAddress");
        var kaUal = ReadOptionalString(finRoot, "kaUal");

        return new DkgWmWriteResult(
            true,
            contextGraphId,
            assetName,
            quads.Count,
            true,
            assertionUri,
            merkleRoot,
            authorAddress,
            kaUal,
            finalizeResponse.StatusCode,
            $"Finalized {quads.Count} quads in Working Memory for '{assetName}'.");
    }

    /// <summary>Reads back Working Memory quads via <c>GET /api/knowledge-assets/{name}/wm/quads</c>.</summary>
    public async Task<List<DkgQuad>> ReadWorkingMemoryQuadsAsync(
        string contextGraphId,
        string assetName,
        string? subGraphName = null,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(contextGraphId, nameof(contextGraphId));
        ValidateIdentifier(assetName, nameof(assetName));

        var path = $"api/knowledge-assets/{Uri.EscapeDataString(assetName)}/wm/quads?contextGraphId={Uri.EscapeDataString(contextGraphId)}";
        if (!string.IsNullOrWhiteSpace(subGraphName))
        {
            path += $"&subGraphName={Uri.EscapeDataString(subGraphName.Trim())}";
        }

        var response = await SendJsonAsync(HttpMethod.Get, path, payload: null, cancellationToken).ConfigureAwait(false);
        if (!response.Reachable || !response.IsSuccessStatusCode || string.IsNullOrWhiteSpace(response.Body))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(response.Body);
            var root = doc.RootElement;
            if (!TryGetPropertyIgnoreCase(root, "quads", out var quadsProp) || quadsProp.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var quads = new List<DkgQuad>();
            foreach (var item in quadsProp.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var subject = ReadOptionalString(item, "subject");
                var predicate = ReadOptionalString(item, "predicate");
                var obj = ReadOptionalString(item, "object");
                if (subject is not null && predicate is not null && obj is not null)
                {
                    quads.Add(new DkgQuad(subject, predicate, obj));
                }
            }

            return quads;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>
    /// Promotes a finalized Working Memory asset into Shared Working Memory (SWM) of the bound Context Graph
    /// via <c>POST /api/knowledge-assets/{name}/swm/share</c>.
    /// </summary>
    public async Task<DkgSwmShareResult> ShareFindingToSharedWorkingMemoryAsync(
        string contextGraphId,
        string assetName,
        string? subGraphName = null,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(contextGraphId, nameof(contextGraphId));
        ValidateIdentifier(assetName, nameof(assetName));

        var normalizedSubGraph = string.IsNullOrWhiteSpace(subGraphName) ? null : subGraphName.Trim();
        var response = await SendJsonAsync(
                HttpMethod.Post,
                $"api/knowledge-assets/{Uri.EscapeDataString(assetName)}/swm/share",
                new SwmShareRequest(contextGraphId, normalizedSubGraph, Entities: "all", SkipSeal: false),
                cancellationToken)
            .ConfigureAwait(false);

        if (!response.Reachable)
        {
            return new DkgSwmShareResult(
                false,
                contextGraphId,
                assetName,
                false,
                0,
                false,
                false,
                null,
                0,
                response.ErrorDetail);
        }

        if (!response.IsSuccessStatusCode)
        {
            return new DkgSwmShareResult(
                false,
                contextGraphId,
                assetName,
                false,
                0,
                false,
                false,
                null,
                response.StatusCode,
                $"swm/share returned HTTP {response.StatusCode}.");
        }

        TryParseJson(response.Body, out var root);
        var swmShared = ReadOptionalBool(root, "swmShared") ?? true;
        var promotedCount = ReadOptionalInt(root, "promotedCount") ?? 0;
        var isSealed = ReadOptionalBool(root, "sealed") ?? false;
        var publishReady = ReadOptionalBool(root, "publishReady") ?? false;
        var shareOperationId = ReadOptionalString(root, "shareOperationId");

        return new DkgSwmShareResult(
            swmShared,
            contextGraphId,
            assetName,
            swmShared,
            promotedCount,
            isSealed,
            publishReady,
            shareOperationId,
            response.StatusCode,
            $"Shared '{assetName}' to Shared Working Memory (promoted={promotedCount}, sealed={isSealed}).");
    }

    /// <summary>
    /// Queries threat findings in Working Memory or Shared Working Memory via <c>POST /api/query</c>.
    /// </summary>
    public async Task<DkgMemoryQueryResult> QueryThreatMemoryAsync(
        string contextGraphId,
        string? indicatorFilter = null,
        string view = SharedWorkingMemoryView,
        string? agentAddress = null,
        int limit = 50,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(contextGraphId, nameof(contextGraphId));
        if (!string.Equals(view, WorkingMemoryView, StringComparison.Ordinal) &&
            !string.Equals(view, SharedWorkingMemoryView, StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"View must be '{WorkingMemoryView}' or '{SharedWorkingMemoryView}' (got '{view}').",
                nameof(view));
        }

        var resolvedAgentAddress = string.IsNullOrWhiteSpace(agentAddress) ? null : agentAddress.Trim();
        if (string.Equals(view, WorkingMemoryView, StringComparison.Ordinal) && resolvedAgentAddress is null)
        {
            var identity = await GetIdentityAsync(cancellationToken).ConfigureAwait(false);
            if (!identity.Verified || string.IsNullOrWhiteSpace(identity.AgentAddress))
            {
                return new DkgMemoryQueryResult(
                    false,
                    contextGraphId,
                    view,
                    [],
                    identity.StatusCode ?? 0,
                    $"Could not resolve agentAddress for working-memory query: {identity.Detail}");
            }

            resolvedAgentAddress = identity.AgentAddress;
        }

        var sparql = DkgThreatQuadBuilder.BuildThreatQuerySparql(indicatorFilter, limit);
        var response = await SendJsonAsync(
                HttpMethod.Post,
                "api/query",
                new QueryRequest(sparql, contextGraphId, view, resolvedAgentAddress),
                cancellationToken)
            .ConfigureAwait(false);

        if (!response.Reachable)
        {
            return new DkgMemoryQueryResult(false, contextGraphId, view, [], 0, response.ErrorDetail);
        }

        if (!response.IsSuccessStatusCode)
        {
            return new DkgMemoryQueryResult(
                false,
                contextGraphId,
                view,
                [],
                response.StatusCode,
                $"POST /api/query returned HTTP {response.StatusCode}.");
        }

        try
        {
            var matches = ParseQueryMatches(response.Body);
            return new DkgMemoryQueryResult(
                true,
                contextGraphId,
                view,
                matches,
                response.StatusCode,
                $"Returned {matches.Count} threat match(es) from {view}.");
        }
        catch (JsonException exception)
        {
            return new DkgMemoryQueryResult(
                false,
                contextGraphId,
                view,
                [],
                response.StatusCode,
                $"Invalid JSON from /api/query: {exception.Message}");
        }
    }

    private async Task<HttpCallResult> SendJsonAsync(
        HttpMethod method,
        string relativePath,
        object? payload,
        CancellationToken cancellationToken)
    {
        var uri = new Uri(_baseUri, relativePath);
        using var request = new HttpRequestMessage(method, uri);
        if (!string.IsNullOrWhiteSpace(_authToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _authToken);
        }

        if (payload is not null)
        {
            var json = JsonSerializer.Serialize(payload, JsonOptions);
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        try
        {
            using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return new HttpCallResult(true, (int)response.StatusCode, response.IsSuccessStatusCode, body, string.Empty);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or IOException)
        {
            return new HttpCallResult(false, 0, false, string.Empty, $"DKG node unreachable: {exception.Message}");
        }
    }

    private static List<DkgMemoryQueryMatch> ParseQueryMatches(string responseBody)
    {
        if (string.IsNullOrWhiteSpace(responseBody))
        {
            return [];
        }

        using var doc = JsonDocument.Parse(responseBody);
        var root = doc.RootElement;
        var resultElement = root.ValueKind == JsonValueKind.Object &&
                            TryGetPropertyIgnoreCase(root, "result", out var wrapped)
            ? wrapped
            : root;

        if (resultElement.ValueKind == JsonValueKind.Object &&
            TryGetPropertyIgnoreCase(resultElement, "results", out var sparqlResults) &&
            sparqlResults.ValueKind == JsonValueKind.Object &&
            TryGetPropertyIgnoreCase(sparqlResults, "bindings", out var bindingsProp) &&
            bindingsProp.ValueKind == JsonValueKind.Array)
        {
            return ParseSparqlBindings(bindingsProp);
        }

        if (resultElement.ValueKind == JsonValueKind.Object &&
            TryGetPropertyIgnoreCase(resultElement, "bindings", out var directBindingsProp) &&
            directBindingsProp.ValueKind == JsonValueKind.Array)
        {
            return ParseSparqlBindings(directBindingsProp);
        }

        if (resultElement.ValueKind == JsonValueKind.Object &&
            TryGetPropertyIgnoreCase(resultElement, "quads", out var directQuadsProp) &&
            directQuadsProp.ValueKind == JsonValueKind.Array)
        {
            return ParseQuadArray(directQuadsProp);
        }

        if (resultElement.ValueKind == JsonValueKind.Array)
        {
            return ParseQuadArray(resultElement);
        }

        return [];
    }

    private static List<DkgMemoryQueryMatch> ParseSparqlBindings(JsonElement bindingsArray)
    {
        var matches = new List<DkgMemoryQueryMatch>();
        foreach (var row in bindingsArray.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var subject = ReadSparqlBindingValue(row, "subject") ?? string.Empty;
            var indicator = ReadSparqlBindingValue(row, "indicator") ?? string.Empty;
            if (subject.Length == 0 && indicator.Length == 0)
            {
                continue;
            }

            var indicatorType = ReadSparqlBindingValue(row, "indicatorType") ?? "unknown";
            var category = ReadSparqlBindingValue(row, "category") ?? string.Empty;
            var severity = ReadSparqlBindingValue(row, "severity") ?? string.Empty;
            var summary = ReadSparqlBindingValue(row, "summary") ?? string.Empty;
            var sourceComponent = ReadSparqlBindingValue(row, "sourceComponent");
            var actionTaken = ReadSparqlBindingValue(row, "actionTaken");
            var observedRaw = ReadSparqlBindingValue(row, "observedUtc");
            var assertionUri = ReadSparqlBindingValue(row, "assertionUri");
            var publisher = ReadSparqlBindingValue(row, "publisher");

            DateTimeOffset? observedUtc = DateTimeOffset.TryParse(
                observedRaw,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal,
                out var parsedDate)
                ? parsedDate
                : null;

            matches.Add(new DkgMemoryQueryMatch(
                subject,
                indicator,
                indicatorType,
                category,
                severity,
                summary,
                sourceComponent,
                actionTaken,
                observedUtc,
                assertionUri,
                publisher));
        }

        return matches;
    }

    private static List<DkgMemoryQueryMatch> ParseQuadArray(JsonElement quadArray)
    {
        var grouped = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        var subjectGraphs = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var item in quadArray.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var subject = ReadOptionalString(item, "subject");
            var predicate = ReadOptionalString(item, "predicate");
            var obj = ReadOptionalString(item, "object");
            if (string.IsNullOrEmpty(subject) || string.IsNullOrEmpty(predicate) || obj is null)
            {
                continue;
            }

            if (!grouped.TryGetValue(subject, out var predicates))
            {
                predicates = new Dictionary<string, string>(StringComparer.Ordinal);
                grouped[subject] = predicates;
            }

            predicates[predicate] = UnquoteRdfTerm(obj);

            var graph = ReadOptionalString(item, "graph");
            if (!string.IsNullOrWhiteSpace(graph) && !subjectGraphs.ContainsKey(subject))
            {
                subjectGraphs[subject] = graph;
            }
        }

        var matches = new List<DkgMemoryQueryMatch>(grouped.Count);
        foreach (var (subject, predicates) in grouped)
        {
            predicates.TryGetValue(ThreatNamespace + "indicator", out var indicator);
            if (string.IsNullOrEmpty(indicator))
            {
                continue;
            }

            predicates.TryGetValue(ThreatNamespace + "indicatorType", out var indicatorType);
            predicates.TryGetValue(ThreatNamespace + "category", out var category);
            predicates.TryGetValue(ThreatNamespace + "severity", out var severity);
            predicates.TryGetValue(ThreatNamespace + "summary", out var summary);
            predicates.TryGetValue(ThreatNamespace + "sourceComponent", out var sourceComponent);
            predicates.TryGetValue(ThreatNamespace + "actionTaken", out var actionTaken);
            predicates.TryGetValue(ProvGeneratedAtTime, out var observedRaw);
            predicates.TryGetValue(ProvWasAttributedTo, out var attributed);

            DateTimeOffset? observedUtc = DateTimeOffset.TryParse(
                observedRaw,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal,
                out var parsedDate)
                ? parsedDate
                : null;

            subjectGraphs.TryGetValue(subject, out var assertionUri);
            matches.Add(new DkgMemoryQueryMatch(
                subject,
                indicator,
                indicatorType ?? "unknown",
                category ?? string.Empty,
                severity ?? string.Empty,
                summary ?? string.Empty,
                sourceComponent ?? attributed,
                actionTaken,
                observedUtc,
                assertionUri,
                attributed));
        }

        return matches;
    }

    private static string UnquoteRdfTerm(string term)
    {
        if (string.IsNullOrEmpty(term))
        {
            return term;
        }

        if (term.Length >= 2 && term[0] == '"' && term[^1] == '"')
        {
            return UnescapeRdfLiteral(term[1..^1]);
        }

        var typedIndex = term.IndexOf("\"^^<", StringComparison.Ordinal);
        if (term[0] == '"' && typedIndex > 0)
        {
            return UnescapeRdfLiteral(term[1..typedIndex]);
        }

        return term;
    }

    private static string UnescapeRdfLiteral(string literalBody) =>
        literalBody
            .Replace("\\\"", "\"", StringComparison.Ordinal)
            .Replace("\\\\", "\\", StringComparison.Ordinal)
            .Replace("\\n", "\n", StringComparison.Ordinal)
            .Replace("\\r", "\r", StringComparison.Ordinal)
            .Replace("\\t", "\t", StringComparison.Ordinal);

    private static Uri ResolveLoopbackUri(string dkgHome)
    {
        if (string.IsNullOrWhiteSpace(dkgHome))
        {
            throw new ArgumentException("DKG home path cannot be empty.", nameof(dkgHome));
        }

        var portFile = Path.Combine(dkgHome, "api.port");
        var port = File.Exists(portFile)
            ? DkgHomeResolver.ReadApiPort(ReadFileSafe(portFile)) ?? DkgIdentityProbe.DefaultPort
            : DkgIdentityProbe.DefaultPort;
        return new Uri($"http://127.0.0.1:{port}/", UriKind.Absolute);
    }

    private static string? ReadHomeToken(string dkgHome)
    {
        if (string.IsNullOrWhiteSpace(dkgHome))
        {
            return null;
        }

        var tokenFile = Path.Combine(dkgHome, "auth.token");
        return File.Exists(tokenFile)
            ? DkgHomeResolver.ReadToken(ReadFileSafe(tokenFile))
            : null;
    }

    private static string? ReadFileSafe(string path)
    {
        try
        {
            return File.ReadAllText(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool IsLoopbackHost(string host) =>
        string.Equals(host, "127.0.0.1", StringComparison.Ordinal) ||
        string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(host, "::1", StringComparison.Ordinal) ||
        string.Equals(host, "[::1]", StringComparison.Ordinal);

    private static void ValidateIdentifier(string identifier, string paramName)
    {
        if (string.IsNullOrWhiteSpace(identifier) || !IdentifierRegex().IsMatch(identifier))
        {
            throw new ArgumentException(
                $"Invalid DKG identifier '{identifier}'; must match ^[a-zA-Z0-9._-]{{1,120}}$.",
                paramName);
        }
    }

    private static void TryParseJson(string body, out JsonElement root)
    {
        if (!string.IsNullOrWhiteSpace(body))
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                root = doc.RootElement.Clone();
                return;
            }
            catch (JsonException)
            {
            }
        }

        root = default;
    }

    private static string? ReadSparqlBindingValue(JsonElement row, string variable)
    {
        if (!TryGetPropertyIgnoreCase(row, variable, out var binding))
        {
            return null;
        }

        return binding.ValueKind switch
        {
            JsonValueKind.String => UnquoteRdfTerm(binding.GetString() ?? string.Empty),
            JsonValueKind.Object => ReadOptionalString(binding, "value"),
            _ => null,
        };
    }

    private static string? ReadOptionalString(JsonElement obj, string property)
    {
        if (obj.ValueKind != JsonValueKind.Object || !TryGetPropertyIgnoreCase(obj, property, out var prop))
        {
            return null;
        }

        return prop.ValueKind == JsonValueKind.String ? prop.GetString() : null;
    }

    private static int? ReadOptionalInt(JsonElement obj, string property)
    {
        if (obj.ValueKind != JsonValueKind.Object || !TryGetPropertyIgnoreCase(obj, property, out var prop))
        {
            return null;
        }

        return prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out var val) ? val : null;
    }

    private static bool? ReadOptionalBool(JsonElement obj, string property)
    {
        if (obj.ValueKind != JsonValueKind.Object || !TryGetPropertyIgnoreCase(obj, property, out var prop))
        {
            return null;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null,
        };
    }

    private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.ValueKind == JsonValueKind.Object)
        {
            if (obj.TryGetProperty(name, out value))
            {
                return true;
            }

            foreach (var prop in obj.EnumerateObject())
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    value = prop.Value;
                    return true;
                }
            }
        }

        value = default;
        return false;
    }

    [GeneratedRegex(@"^[a-zA-Z0-9._-]{1,120}$")]
    private static partial Regex IdentifierRegex();

    private sealed record HttpCallResult(
        bool Reachable,
        int StatusCode,
        bool IsSuccessStatusCode,
        string Body,
        string ErrorDetail);

    private sealed record CreateContextGraphRequest(
        string Id,
        string Name,
        string? Description,
        int AccessPolicy);

    private sealed record CreateKnowledgeAssetRequest(
        string ContextGraphId,
        string Name,
        string? SubGraphName,
        IReadOnlyList<DkgQuad> Quads,
        bool Finalize);

    private sealed record WmWriteRequest(
        string ContextGraphId,
        IReadOnlyList<DkgQuad> Quads,
        string? SubGraphName);

    private sealed record WmFinalizeRequest(
        string ContextGraphId,
        string? SubGraphName);

    private sealed record SwmShareRequest(
        string ContextGraphId,
        string? SubGraphName,
        string Entities,
        bool SkipSeal);

    private sealed record QueryRequest(
        string Sparql,
        string ContextGraphId,
        string View,
        string? AgentAddress);
}
