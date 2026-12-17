// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Ironshroud.Contracts.Dkg;

/// <summary>
/// Builds deterministic N-Triples-compatible PROV-O threat quads for DKG working memory and
/// builds SPARQL queries against that memory. Free-text values are redacted before they leave
/// this process, so home paths, bearer/API tokens and PEM blocks never reach the graph.
/// </summary>
public static partial class DkgThreatQuadBuilder
{
    private const string ThreatNamespace = "https://ironshroud.opendkg.org/ns/threat#";
    private const string RdfType = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    private const string ProvGeneratedAtTime = "http://www.w3.org/ns/prov#generatedAtTime";
    private const string ProvWasAttributedTo = "http://www.w3.org/ns/prov#wasAttributedTo";
    private const string XsdDateTime = "http://www.w3.org/2001/XMLSchema#dateTime";

    /// <summary>
    /// Redacts user home directories, bearer/API tokens and PEM blocks from the finding's
    /// indicator, summary and optional redacted context.
    /// </summary>
    /// <param name="finding">The finding to sanitize.</param>
    /// <returns>A copy of <paramref name="finding"/> with sensitive values redacted.</returns>
    public static DkgThreatFinding Sanitize(DkgThreatFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        var redactedContext = finding.RedactedContext is null
            ? null
            : Redact(finding.RedactedContext);

        return finding with
        {
            Indicator = Redact(finding.Indicator),
            Summary = Redact(finding.Summary),
            RedactedContext = redactedContext,
        };
    }

    /// <summary>
    /// Produces deterministic N-Triples-compatible RDF quads for a finding after redaction.
    /// </summary>
    /// <param name="finding">The finding to convert into RDF quads.</param>
    /// <returns>The ordered quads that represent the finding.</returns>
    public static IReadOnlyList<DkgQuad> BuildQuads(DkgThreatFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        var sanitized = Sanitize(finding);
        var subject = ThreatNamespace + "finding/" + Uri.EscapeDataString(sanitized.FindingId);

        var quads = new List<DkgQuad>(12)
        {
            new(subject, RdfType, ThreatNamespace + "ThreatFinding"),
            new(subject, ThreatNamespace + "findingId", Literal(sanitized.FindingId)),
            new(subject, ThreatNamespace + "indicator", Literal(sanitized.Indicator)),
            new(subject, ThreatNamespace + "indicatorType", Literal(sanitized.IndicatorType)),
            new(subject, ThreatNamespace + "category", Literal(sanitized.Category)),
            new(subject, ThreatNamespace + "severity", Literal(sanitized.Severity)),
            new(subject, ThreatNamespace + "summary", Literal(sanitized.Summary)),
            new(subject, ThreatNamespace + "actionTaken", Literal(sanitized.ActionTaken)),
            new(subject, ProvGeneratedAtTime, TypedDateTimeLiteral(sanitized.ObservedUtc)),
            new(subject, ProvWasAttributedTo, ThreatNamespace + "component/" + Uri.EscapeDataString(sanitized.SourceComponent)),
            new(subject, ThreatNamespace + "sourceComponent", Literal(sanitized.SourceComponent)),
        };

        if (!string.IsNullOrEmpty(sanitized.RedactedContext))
        {
            quads.Add(new DkgQuad(subject, ThreatNamespace + "context", Literal(sanitized.RedactedContext)));
        }

        return quads;
    }

    /// <summary>
    /// Escapes a value for safe embedding inside a SPARQL quoted string literal.
    /// </summary>
    /// <param name="value">The raw value to escape; <see langword="null"/> becomes an empty string.</param>
    /// <returns>The escaped value without the surrounding quotes.</returns>
    public static string EscapeSparqlLiteral(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return EscapeLiteral(value);
    }

    /// <summary>
    /// Builds a bounded SPARQL query over the threat predicates emitted by <see cref="BuildQuads"/>.
    /// </summary>
    /// <param name="indicatorFilter">Optional case-insensitive substring applied to the indicator.</param>
    /// <param name="limit">The maximum number of results; values outside 1..200 fall back to 50.</param>
    /// <returns>A complete SPARQL SELECT query.</returns>
    public static string BuildThreatQuerySparql(string? indicatorFilter, int limit)
    {
        var boundedLimit = limit is < 1 or > 200 ? 50 : limit;
        var builder = new StringBuilder(512);
        builder.Append("PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>\n");
        builder.Append("PREFIX prov: <http://www.w3.org/ns/prov#>\n");
        builder.Append("PREFIX threat: <").Append(ThreatNamespace).Append(">\n");
        builder.Append("SELECT ?subject ?indicator ?indicatorType ?category ?severity ?summary ?sourceComponent ?actionTaken ?observedUtc\n");
        builder.Append("WHERE {\n");
        builder.Append("  ?subject threat:indicator ?indicator ;\n");
        builder.Append("    threat:indicatorType ?indicatorType ;\n");
        builder.Append("    threat:category ?category ;\n");
        builder.Append("    threat:severity ?severity ;\n");
        builder.Append("    threat:summary ?summary ;\n");
        builder.Append("    threat:sourceComponent ?sourceComponent ;\n");
        builder.Append("    threat:actionTaken ?actionTaken ;\n");
        builder.Append("    prov:generatedAtTime ?observedUtc .\n");

        if (!string.IsNullOrWhiteSpace(indicatorFilter))
        {
            builder.Append("  FILTER (CONTAINS(LCASE(STR(?indicator)), LCASE(\"")
                .Append(EscapeSparqlLiteral(indicatorFilter))
                .Append("\")))\n");
        }

        builder.Append("}\nLIMIT ").Append(boundedLimit.ToString(CultureInfo.InvariantCulture));
        return builder.ToString();
    }

    private static string Redact(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }

        var result = PemBlockRegex().Replace(value, "<REDACTED_PEM>");
        result = BearerTokenRegex().Replace(result, "<REDACTED_TOKEN>");
        result = OpenAiTokenRegex().Replace(result, "<REDACTED_TOKEN>");
        result = GitHubTokenRegex().Replace(result, "<REDACTED_TOKEN>");
        result = GoogleApiKeyRegex().Replace(result, "<REDACTED_TOKEN>");
        result = WindowsHomeRegex().Replace(result, "${1}<USER_HOME>");
        result = UnixHomeRegex().Replace(result, "/$1/<USER_HOME>");
        return result;
    }

    private static string Literal(string value) => "\"" + EscapeLiteral(value) + "\"";

    private static string TypedDateTimeLiteral(DateTimeOffset value) =>
        "\"" + value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture) +
        "\"^^<" + XsdDateTime + ">";

    private static string EscapeLiteral(string value)
    {
        StringBuilder? builder = null;
        for (var index = 0; index < value.Length; index++)
        {
            string? escape = value[index] switch
            {
                '\\' => "\\\\",
                '"' => "\\\"",
                '\r' => "\\r",
                '\n' => "\\n",
                '\t' => "\\t",
                _ => null,
            };

            if (escape is null)
            {
                builder?.Append(value[index]);
                continue;
            }

            builder ??= new StringBuilder(value.Length + 8).Append(value, 0, index);
            builder.Append(escape);
        }

        return builder?.ToString() ?? value;
    }

    [GeneratedRegex("""-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----""", RegexOptions.Singleline)]
    private static partial Regex PemBlockRegex();

    [GeneratedRegex("""Bearer\s+[A-Za-z0-9._-]{8,}""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BearerTokenRegex();

    [GeneratedRegex("""sk-[A-Za-z0-9_-]{8,}""")]
    private static partial Regex OpenAiTokenRegex();

    [GeneratedRegex("""ghp_[A-Za-z0-9]{20,}""")]
    private static partial Regex GitHubTokenRegex();

    [GeneratedRegex("""AIza[0-9A-Za-z_-]{10,}""")]
    private static partial Regex GoogleApiKeyRegex();

    [GeneratedRegex("""([A-Z]:\\Users\\)[^\\/\s"']+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WindowsHomeRegex();

    [GeneratedRegex("""/(Users|home)/[^/\s"']+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UnixHomeRegex();
}
