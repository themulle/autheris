namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// <c>$skiptoken</c>: server-driven paging over the declared key order. A page read in the caller's default order (no <c>$orderby</c>) whose
/// key the caller reads in clear text continues with a signed keyset cursor instead of an offset; the cursor is bound to the caller, the
/// entity set, the key with its directions and the request shape (<c>$filter</c>, <c>$select</c>), the same rules as the REST
/// data API cursor under its own surface tag.
/// </summary>
public sealed partial class ODataHandler
{
    /// <summary>The one answer to every token that is not honoured; it names no reason, column or value.</summary>
    internal const string InvalidSkipTokenMessage = "The skip token is invalid or expired.";

    /// <summary>The signed keyset cursor codec. Without it no token is issued and every <c>$skiptoken</c> is refused.</summary>
    internal IKeysetCursorEncoder? CursorEncoder { get; init; }

    /// <summary>The key a token seeks on and the seek predicate past the token row.</summary>
    private sealed record SkipTokenPlan(BulkStreamKey Key, TableFilterClause Seek)
    {
        /// <summary>True while the key is still readable in clear text and still the caller's default read order (same columns, same directions).</summary>
        public bool Matches(TableMetadata metadata, TableAccessDecision decision)
        {
            var current = GovernedDataQueryService.ResolveKeysetKey(metadata, decision);
            if (current is null || current.Columns.Count != Key.Columns.Count)
            {
                return false;
            }

            for (var i = 0; i < current.Columns.Count; i++)
            {
                if (!string.Equals(current.Columns[i], Key.Columns[i], StringComparison.OrdinalIgnoreCase) ||
                    current.IsDescending(i) != Key.IsDescending(i))
                {
                    return false;
                }
            }

            return true;
        }
    }

    private static ODataQueryResult InvalidSkipToken() => Error(400, ODataErrorCodes.InvalidQueryOption, InvalidSkipTokenMessage);

    private KeysetCursorContext? SkipTokenContext(ClaimsPrincipal? principal, TableMetadata metadata, BulkStreamKey key, string? filterText, IReadOnlyList<string>? select)
    {
        if (principal?.Identity?.IsAuthenticated != true ||
            principal.GetUserSid()?.Value is not { Length: > 0 } sid)
        {
            return null;
        }

        return KeysetCursorContextFactory.ForOData(metadata, key.Columns, sid, filterText, select, key.Directions);
    }

    /// <summary>A continuation by key is a condition on the key, which only a database applies. Every other source continues by offset.</summary>
    private static bool ContinuesByKey(TableMetadata metadata) => metadata.Table.DataSourceType == DataSourceType.Sql;

    /// <summary>
    /// The seek of a <c>$skiptoken</c>, or null when it is not honoured (no codec, unknown table, no key, anonymous caller,
    /// or a token that does not verify for this caller and request). The signature is verified before any value is used.
    /// </summary>
    private SkipTokenPlan? DecodeSkipToken(ClaimsPrincipal? principal, TableMetadata? metadata, string token, string? filterText, IReadOnlyList<string>? select)
    {
        if (CursorEncoder is not { } encoder || metadata is null || !ContinuesByKey(metadata) || string.IsNullOrWhiteSpace(token) ||
            BulkStreamKey.TryResolve(metadata) is not { Columns.Count: > 0 } key ||
            SkipTokenContext(principal, metadata, key, filterText, select) is not { } context)
        {
            return null;
        }

        try
        {
            var values = encoder.DecodeCursor(token, metadata, context);
            return new SkipTokenPlan(key, GovernedDataQueryService.BuildSeek(metadata, key, values));
        }
        catch (ArgumentException ex)
        {
            // InvalidCursorException and KeysetStreamingUnavailableException: the reason stays in the debug log of the codec.
            _logger.LogInformation("OData $skiptoken for {Table} refused ({ExceptionType}).", metadata.Identifier, ex.GetType().Name);
            return null;
        }
    }

    /// <summary>
    /// The token continuing after <paramref name="lastRow"/>, or null when the page cannot be continued by key (no codec, the key is not clear
    /// or not the caller's read order, or the projection does not carry every key value).
    /// </summary>
    private string? IssueSkipToken(
        ClaimsPrincipal? principal,
        TableMetadata metadata,
        TableAccessDecision decision,
        string? filterText,
        IReadOnlyList<string>? select,
        IReadOnlyDictionary<string, object?> lastRow)
    {
        if (CursorEncoder is not { } encoder || !ContinuesByKey(metadata) ||
            GovernedDataQueryService.ResolveKeysetKey(metadata, decision) is not { } key ||
            SkipTokenContext(principal, metadata, key, filterText, select) is not { } context)
        {
            return null;
        }

        var values = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in key.Columns)
        {
            if (!TryGetValueIgnoreCase(lastRow, column, out var value) || value is null or DBNull)
            {
                return null;
            }

            values[column] = value;
        }

        return encoder.EncodeCursor(values, context);
    }

    /// <summary>The total of a token page: the same governed read without the seek (the seek only positions the page).</summary>
    private async Task<long?> CountWithoutSeekAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        IReadOnlyList<string>? requestedFields,
        TableFilterClause? filter,
        IReadOnlyDictionary<string, string[]>? headers,
        CancellationToken ct)
    {
        var page = await _executionService.ExecuteTablePageAsync(
            principal,
            table,
            new TablePageRequest(First: 1, After: 0, RequestedFields: requestedFields, Filter: filter, IncludeTotalCount: true, RequestHeaders: headers),
            ct).ConfigureAwait(false);
        return page.Decision.IsAllowed ? page.TotalCount : null;
    }

    private static bool TryGetValueIgnoreCase(IReadOnlyDictionary<string, object?> row, string column, out object? value)
    {
        if (row.TryGetValue(column, out value))
        {
            return true;
        }

        foreach (var (name, candidate) in row)
        {
            if (string.Equals(name, column, StringComparison.OrdinalIgnoreCase))
            {
                value = candidate;
                return true;
            }
        }

        value = null;
        return false;
    }
}
