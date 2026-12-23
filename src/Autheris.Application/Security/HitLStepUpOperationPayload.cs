using System;
using System.Collections.Generic;
using System.Text;

namespace Autheris.Application.Security;

/// <summary>
/// Canonical step-up payloads for the surfaces that bind one ticket to a whole operation (a GraphQL request, a SQL statement) instead of
/// a single read: every part that changes what the operation returns is part of the payload, so an approval cannot be redeemed for a
/// different document, variable value, parameter value, data source or output form.
/// </summary>
public static class HitLStepUpOperationPayload
{
    /// <summary>The surface every read of one GraphQL request is bound to.</summary>
    public const string GraphQlSurface = "http:graphql";

    /// <summary>
    /// The payload of one GraphQL request: the normalised document text, the operation name and the variable values of every variable
    /// set (name and printed literal), both sorted by name.
    /// </summary>
    public static string ForGraphQl(
        string normalizedDocument,
        string? operationName,
        IReadOnlyList<IReadOnlyList<KeyValuePair<string, string>>>? variableSets)
    {
        ArgumentNullException.ThrowIfNull(normalizedDocument);
        var sb = new StringBuilder(normalizedDocument.Length + 128);
        sb.Append("gql1|doc=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, normalizedDocument);
        sb.Append("|op=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, string.IsNullOrWhiteSpace(operationName) ? null : operationName);
        sb.Append("|vars=");
        var sets = variableSets ?? [];
        sb.Append(sets.Count).Append(':');
        foreach (var set in sets)
        {
            var sorted = new List<KeyValuePair<string, string>>(set);
            sorted.Sort(static (x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));
            sb.Append('{').Append(sorted.Count).Append(':');
            foreach (var (name, literal) in sorted)
            {
                StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, name);
                sb.Append('=');
                StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, literal);
                sb.Append(';');
            }

            sb.Append('}');
        }

        return sb.ToString();
    }

    /// <summary>The surface every other HTTP request is bound to (an entry point may replace it with a more specific operation).</summary>
    public const string HttpSurface = "http:request";

    /// <summary>
    /// The payload of one HTTP request: method, path, the query parameters (sorted by name and value) and the digest of the body. Every
    /// read the request performs, however many layers it runs through, is covered by the approval of exactly this request.
    /// </summary>
    public static string ForHttp(string method, string path, IEnumerable<KeyValuePair<string, string>> query, string? bodyDigest)
    {
        var sorted = new List<KeyValuePair<string, string>>(query);
        sorted.Sort(static (x, y) =>
        {
            var c = StringComparer.Ordinal.Compare(x.Key, y.Key);
            return c != 0 ? c : StringComparer.Ordinal.Compare(x.Value, y.Value);
        });
        var sb = new StringBuilder(path.Length + 96);
        sb.Append("http1|m=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, method.ToUpperInvariant());
        sb.Append("|p=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, path);
        sb.Append("|q=").Append(sorted.Count).Append(':');
        foreach (var (name, value) in sorted)
        {
            StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, name);
            sb.Append('=');
            StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, value);
            sb.Append(';');
        }

        sb.Append("|b=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, bodyDigest);
        return sb.ToString();
    }

    /// <summary>
    /// The payload of one SQL statement: the text, the client parameters and the gateway-generated parameters (sorted by name, values
    /// type-tagged), the data source, the transport and the output kind. A job also states the row limit it runs with
    /// (<paramref name="rowLimit"/>), so an approval does not cover the same statement under another limit. A statement that returns masked
    /// aggregates as NULL (<paramref name="maskedAggregatesAsNull"/>) states it; the payload of every other statement is unchanged.
    /// </summary>
    public static string ForSql(
        string sql,
        IReadOnlyDictionary<string, object?>? parameters,
        IReadOnlyDictionary<string, object?>? gatewayParameters,
        string? dataSource,
        string? transport,
        string? outputKind,
        long? rowLimit = null,
        bool maskedAggregatesAsNull = false)
    {
        ArgumentNullException.ThrowIfNull(sql);
        var sb = new StringBuilder(sql.Length + 128);
        sb.Append("sql2|text=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, sql);
        sb.Append("|ds=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, string.IsNullOrWhiteSpace(dataSource) ? null : dataSource.Trim());
        sb.Append("|tr=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, string.IsNullOrWhiteSpace(transport) ? null : transport.Trim());
        sb.Append("|out=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, string.IsNullOrWhiteSpace(outputKind) ? "rows" : outputKind.Trim());
        sb.Append("|p=");
        StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sb, parameters);
        sb.Append("|gp=");
        StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sb, gatewayParameters);
        if (rowLimit is { } rows)
        {
            sb.Append("|rows=").Append(rows.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        if (maskedAggregatesAsNull)
        {
            sb.Append("|ma=null");
        }

        return sb.ToString();
    }
}
