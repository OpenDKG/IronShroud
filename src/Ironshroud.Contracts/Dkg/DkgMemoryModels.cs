// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Ironshroud.Contracts.Dkg;

/// <summary>
/// One RDF quad in the shape the DKG v10 HTTP API accepts and returns: plain
/// <c>subject</c> / <c>predicate</c> / <c>object</c> strings, N-Triples compatible.
/// </summary>
/// <param name="Subject">The subject IRI (or blank-node label) of the quad.</param>
/// <param name="Predicate">The predicate IRI of the quad.</param>
/// <param name="ObjectValue">The object term: an IRI, or a quoted string literal such as <c>"value"</c>.</param>
public sealed record DkgQuad(
    string Subject,
    string Predicate,
    [property: JsonPropertyName("object")] string ObjectValue);

/// <summary>
/// A single, privacy-scrubbed threat finding that Ironshroud projects into local DKG working memory.
/// The indicator, summary and optional context are redacted before quads are generated.
/// </summary>
/// <param name="FindingId">Stable identifier for the finding (used as the RDF subject suffix).</param>
/// <param name="Indicator">The raw indicator (a domain, IP, command line, package, skill or process).</param>
/// <param name="IndicatorType">One of <c>domain</c>, <c>ip</c>, <c>command</c>, <c>package</c>, <c>skill</c> or <c>process</c>.</param>
/// <param name="Category">Free-form detection category, for example <c>prompt-injection</c>.</param>
/// <param name="Severity">One of <c>low</c>, <c>medium</c>, <c>high</c> or <c>critical</c>.</param>
/// <param name="Summary">Short human-readable description of what was detected.</param>
/// <param name="ObservedUtc">When the finding was observed, in UTC.</param>
/// <param name="SourceComponent">The Ironshroud component that produced the finding.</param>
/// <param name="ActionTaken">One of <c>blocked</c>, <c>alerted</c> or <c>advised</c>.</param>
/// <param name="RedactedContext">Optional extra context, already redacted, that is safe to publish.</param>
public sealed record DkgThreatFinding(
    string FindingId,
    string Indicator,
    string IndicatorType,
    string Category,
    string Severity,
    string Summary,
    DateTimeOffset ObservedUtc,
    string SourceComponent,
    string ActionTaken,
    string? RedactedContext = null);

/// <summary>
/// A context graph as reported by <c>GET /api/context-graph/list</c>.
/// </summary>
/// <param name="Id">The context graph identifier used in every subsequent API call.</param>
/// <param name="Name">The human-readable display name.</param>
/// <param name="Description">Optional description supplied when the graph was created.</param>
/// <param name="AccessPolicy">Optional access policy: <c>0</c> = open, <c>1</c> = private.</param>
public sealed record DkgContextGraphInfo(
    string Id,
    string Name,
    string? Description = null,
    int? AccessPolicy = null);

/// <summary>
/// Outcome of writing (and optionally finalizing) a finding into DKG working memory.
/// </summary>
/// <param name="Success">True when every HTTP step of the write succeeded.</param>
/// <param name="ContextGraphId">The context graph the quads were written to.</param>
/// <param name="AssetName">The knowledge asset name used for the write.</param>
/// <param name="QuadCount">How many quads were generated and sent.</param>
/// <param name="Finalized">True when <c>wm/finalize</c> was requested and returned success.</param>
/// <param name="AssertionUri">The assertion URI returned by finalize, when available.</param>
/// <param name="MerkleRoot">The Merkle root returned by finalize, when available.</param>
/// <param name="AuthorAddress">The author address returned by finalize, when available.</param>
/// <param name="KaUal">The knowledge asset UAL returned by finalize, when available.</param>
/// <param name="StatusCode">The most relevant HTTP status code observed, or 0 when the node was unreachable.</param>
/// <param name="Detail">A token-free diagnostic message safe to log.</param>
public sealed record DkgWmWriteResult(
    bool Success,
    string ContextGraphId,
    string AssetName,
    int QuadCount,
    bool Finalized,
    string? AssertionUri,
    string? MerkleRoot,
    string? AuthorAddress,
    string? KaUal,
    int StatusCode,
    string Detail);

/// <summary>
/// Outcome of sharing an asset's working memory into the DKG shared working memory.
/// </summary>
/// <param name="Success">True when the share call returned success.</param>
/// <param name="ContextGraphId">The context graph the asset belongs to.</param>
/// <param name="AssetName">The knowledge asset name that was shared.</param>
/// <param name="SwmShared">The <c>swmShared</c> flag reported by the node.</param>
/// <param name="PromotedCount">How many entities the node promoted into shared working memory.</param>
/// <param name="Sealed">The <c>sealed</c> flag reported by the node.</param>
/// <param name="PublishReady">The <c>publishReady</c> flag reported by the node (informational only — Ironshroud never publishes).</param>
/// <param name="ShareOperationId">Optional operation id the node assigned to the share.</param>
/// <param name="StatusCode">The HTTP status code observed, or 0 when the node was unreachable.</param>
/// <param name="Detail">A token-free diagnostic message safe to log.</param>
public sealed record DkgSwmShareResult(
    bool Success,
    string ContextGraphId,
    string AssetName,
    bool SwmShared,
    int PromotedCount,
    bool Sealed,
    bool PublishReady,
    string? ShareOperationId,
    int StatusCode,
    string Detail);

/// <summary>
/// One threat match returned by a SPARQL/quad-array memory query against working or shared working memory.
/// </summary>
/// <param name="Subject">The RDF subject the match was bound to.</param>
/// <param name="Indicator">The indicator literal, when the query bound one.</param>
/// <param name="IndicatorType">The indicator type literal, when bound.</param>
/// <param name="Category">The category literal, when bound.</param>
/// <param name="Severity">The severity literal, when bound.</param>
/// <param name="Summary">The summary literal, when bound.</param>
/// <param name="SourceComponent">The attributed source component, when bound.</param>
/// <param name="ActionTaken">The action taken, when bound.</param>
/// <param name="ObservedUtc">The parsed observation timestamp, when bound and parseable.</param>
/// <param name="AssertionUri">The assertion URI the match came from, when bound.</param>
/// <param name="Publisher">The publisher/author address the match was attributed to, when bound.</param>
public sealed record DkgMemoryQueryMatch(
    string Subject,
    string Indicator,
    string IndicatorType,
    string Category,
    string Severity,
    string Summary,
    string? SourceComponent,
    string? ActionTaken,
    DateTimeOffset? ObservedUtc,
    string? AssertionUri,
    string? Publisher);

/// <summary>
/// Outcome of a threat-memory query against DKG working memory or shared working memory.
/// </summary>
/// <param name="Success">True when the query endpoint answered and the payload was parsed.</param>
/// <param name="ContextGraphId">The context graph that was queried.</param>
/// <param name="View">The view that was queried: <c>working-memory</c> or <c>shared-working-memory</c>.</param>
/// <param name="Matches">The parsed matches; empty when nothing matched or the node was unreachable.</param>
/// <param name="StatusCode">The HTTP status code observed, or 0 when the node was unreachable.</param>
/// <param name="Detail">A token-free diagnostic message safe to log.</param>
public sealed record DkgMemoryQueryResult(
    bool Success,
    string ContextGraphId,
    string View,
    IReadOnlyList<DkgMemoryQueryMatch> Matches,
    int StatusCode,
    string Detail);
