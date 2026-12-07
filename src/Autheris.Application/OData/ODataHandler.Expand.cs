namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.DataSources.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Single-level <c>$expand</c> over declared catalog relations. The navigation properties of a table are its relations as parent, named by
/// the relation name, whose target is in the caller's authorized table set. The related rows are read through the governed page read of the
/// target table (its decision, row filter, masking and consent apply) with a parameterized key predicate built from the page's join values.
/// </summary>
public sealed partial class ODataHandler
{
    /// <summary>Upper bound of the related rows one request may inline; more is refused, never cut.</summary>
    internal const int MaxExpandedRows = 5000;

    /// <summary>Join values per related read (keeps the parameter count of a composite key well below every dialect limit).</summary>
    internal const int ExpandKeyBatchSize = 100;

    /// <summary>Upper bound of navigation properties in one <c>$expand</c>.</summary>
    internal const int MaxExpandItems = 8;

    internal const string ExpandTooLargeMessage = "The expanded result exceeds the row limit of '$expand'. Reduce '$top' or narrow '$filter'.";

    /// <summary>The declared relations. Without it every <c>$expand</c> is answered with 501.</summary>
    internal ITableRelationRepository? RelationRepository { get; init; }

    /// <summary>A resolved navigation property: the relation, its target metadata and the canonical join columns of both sides.</summary>
    private sealed record ODataExpansion(
        string Name, TableMetadata Child, IReadOnlyList<string> ParentColumns, IReadOnlyList<string> ChildColumns, bool IsList);

    private static ODataQueryResult NavigationNotAvailable(string name) =>
        Error(400, ODataErrorCodes.InvalidQueryOption, $"The navigation property '{Truncate(name)}' is not available.");

    private static ODataQueryResult RelationKeyMasked() =>
        Error(403, CrossSourceRelationErrorCodes.RelationKeyMasked, CrossSourceRelationErrorCodes.FixedMessage(CrossSourceRelationErrorCodes.RelationKeyMasked));

    /// <summary>
    /// Splits <c>$expand</c> into navigation property names. Nested options, paths (multi-level), <c>*</c> and <c>$ref</c> are 501; an
    /// empty item, an invalid name or a repeated name is 400.
    /// </summary>
    internal static ODataQueryResult? TryParseExpand(string expand, out IReadOnlyList<string>? names)
    {
        names = null;
        var items = expand.Split(',', StringSplitOptions.TrimEntries);
        if (items.Length == 0 || items.Any(string.IsNullOrEmpty))
        {
            return Error(400, ODataErrorCodes.InvalidQueryOption, "The query option '$expand' must list at least one navigation property.");
        }

        if (items.Length > MaxExpandItems)
        {
            return Error(400, ODataErrorCodes.InvalidQueryOption, $"The query option '$expand' must not list more than {MaxExpandItems} navigation properties.");
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
        {
            if (item.IndexOfAny(['(', ')', '/', '*', '$']) >= 0)
            {
                return Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage);
            }

            if (!SqlIdentifierGuard.IsValidIdentifier(item, maxLength: 128))
            {
                return Error(400, ODataErrorCodes.InvalidQueryOption, "The query option '$expand' contains an invalid navigation property.");
            }

            if (!seen.Add(item))
            {
                return Error(400, ODataErrorCodes.InvalidQueryOption, $"The navigation property '{item}' appears more than once in '$expand'.");
            }
        }

        names = items;
        return null;
    }

    /// <summary>
    /// Resolves the requested navigation properties of <paramref name="parent"/>. A name that is not a usable declared relation and a relation
    /// whose target the caller cannot see answer alike. An unknown parent table resolves nothing (the page read then answers as for any read);
    /// a parent outside the caller's authorized table set answers like a denied read.
    /// </summary>
    private async Task<(IReadOnlyList<ODataExpansion>? Expansions, ODataQueryResult? Error)> ResolveExpansionsAsync(
        ClaimsPrincipal? principal, TableMetadata? parent, IReadOnlyList<string> names, CancellationToken ct)
    {
        if (RelationRepository is not { } relationRepository)
        {
            return (null, Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage));
        }

        if (parent is null)
        {
            return ([], null);
        }

        // The relations of a table the caller cannot see are never consulted: the answer is the one of a denied read, so a navigation
        // name cannot tell an existing hidden table (or its relation names) from an unknown one.
        var (authorized, _, _) = await GetAuthorizedTablesCoreAsync(principal, ct).ConfigureAwait(false);
        if (!authorized.Any(t => t.Identifier.Equals(parent.Identifier)))
        {
            return (null, Error(403, "ACCESS_DENIED", GenericDenied));
        }

        var relations = await relationRepository.GetRelationsForTableAsync(parent.Identifier, ct).ConfigureAwait(false);
        var byName = new Dictionary<string, List<TableRelation>>(StringComparer.OrdinalIgnoreCase);
        foreach (var relation in relations ?? [])
        {
            if (!relation.ParentTableIdentifier.Equals(parent.Identifier))
            {
                continue;
            }

            if (!byName.TryGetValue(relation.RelationName, out var list))
            {
                byName[relation.RelationName] = list = [];
            }

            list.Add(relation);
        }

        var expansions = new List<ODataExpansion>(names.Count);
        foreach (var name in names)
        {
            // An ambiguous name or one that equals a column is never a navigation property (no guess which one is meant).
            if (!byName.TryGetValue(name, out var candidates) || candidates.Count != 1 || parent.GetColumn(name) is not null)
            {
                return (null, NavigationNotAvailable(name));
            }

            var relation = candidates[0];
            if (!authorized.Any(t => t.Identifier.Equals(relation.ChildTableIdentifier)))
            {
                return (null, NavigationNotAvailable(name));
            }

            var child = await _metadataRepo.GetTableMetadataAsync(relation.ChildTableIdentifier, ct).ConfigureAwait(false);
            if (child is null || !child.Table.IsActive || !IsExposableObjectKind(child.Table.ObjectKind) ||
                RelationKeyRules.Validate(relation.JoinKeysParent, relation.JoinKeysChild) is not null ||
                !Autheris.Application.Sql.Tree.Federation.RelationExecutability.IsExecutable(relation, parent, child, crossSourceEnabled: false) ||
                Canonical(parent, relation.JoinKeysParent) is not { } parentColumns ||
                Canonical(child, relation.JoinKeysChild) is not { } childColumns)
            {
                return (null, NavigationNotAvailable(name));
            }

            expansions.Add(new ODataExpansion(name, child, parentColumns, childColumns, relation.Cardinality == RelationCardinality.OneToMany));
        }

        return (expansions, null);
    }

    private static IReadOnlyList<string>? Canonical(TableMetadata table, IReadOnlyList<string> columns)
    {
        var result = new string[columns.Count];
        for (var i = 0; i < columns.Count; i++)
        {
            if (table.GetColumn(columns[i]) is not { } column)
            {
                return null;
            }

            result[i] = column.ColumnName;
        }

        return result;
    }

    /// <summary>The page projection with the join columns of every expansion, and the columns added only for the join.</summary>
    private static (IReadOnlyList<string>? Fields, IReadOnlyList<string> Added) WithJoinColumns(
        IReadOnlyList<string>? requestedFields, IReadOnlyList<ODataExpansion>? expansions)
    {
        if (requestedFields is null || expansions is not { Count: > 0 })
        {
            return (requestedFields, []);
        }

        var fields = new List<string>(requestedFields);
        var added = new List<string>();
        foreach (var column in expansions.SelectMany(e => e.ParentColumns))
        {
            if (!fields.Contains(column, StringComparer.OrdinalIgnoreCase))
            {
                fields.Add(column);
                added.Add(column);
            }
        }

        return (fields, added);
    }

    private static IReadOnlyList<IReadOnlyDictionary<string, object?>> WithoutColumns(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows, IReadOnlyList<string> columns)
    {
        if (columns.Count == 0)
        {
            return rows;
        }

        var result = new List<IReadOnlyDictionary<string, object?>>(rows.Count);
        foreach (var row in rows)
        {
            var copy = new Dictionary<string, object?>(row.Count, StringComparer.Ordinal);
            foreach (var (key, value) in row)
            {
                if (!columns.Contains(key, StringComparer.OrdinalIgnoreCase))
                {
                    copy[key] = value;
                }
            }

            result.Add(copy);
        }

        return result;
    }

    /// <summary>
    /// Inlines the related rows of every expansion into <paramref name="rows"/>. The join columns must be readable in clear text on both sides
    /// (a masked value would match nothing or reveal by matching); the target decision is checked before its key is used in a predicate and
    /// again on the governed read. Join values travel as parameters.
    /// </summary>
    private async Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>>? Rows, ODataQueryResult? Error)> ExpandAsync(
        ClaimsPrincipal? principal,
        TableMetadata parent,
        TableAccessDecision parentDecision,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        IReadOnlyList<ODataExpansion> expansions,
        IReadOnlyDictionary<string, string[]>? headers,
        CancellationToken ct)
    {
        var related = new Dictionary<string, Dictionary<string, List<IReadOnlyDictionary<string, object?>>>>(StringComparer.OrdinalIgnoreCase);
        var remaining = MaxExpandedRows;
        foreach (var expansion in expansions)
        {
            if (expansion.ParentColumns.Any(c => parentDecision.GetEffectiveColumnAccess(c, parent) != ColumnAccessLevel.Clear))
            {
                return (null, RelationKeyMasked());
            }

            var childDecision = principal is null
                ? null
                : await _policyEnforcer.EnforceAsync(principal, expansion.Child, requestedColumns: null, ct).ConfigureAwait(false);
            if (childDecision is not { IsAllowed: true })
            {
                return (null, NavigationNotAvailable(expansion.Name));
            }

            if (expansion.ChildColumns.Any(c => childDecision.GetEffectiveColumnAccess(c, expansion.Child) != ColumnAccessLevel.Clear))
            {
                return (null, RelationKeyMasked());
            }

            var keys = new Dictionary<string, object?[]>(StringComparer.Ordinal);
            foreach (var row in rows)
            {
                if (JoinValues(row, expansion.ParentColumns) is { } values)
                {
                    keys.TryAdd(KeyOf(values), values);
                }
            }

            var groups = new Dictionary<string, List<IReadOnlyDictionary<string, object?>>>(StringComparer.Ordinal);
            foreach (var batch in keys.Values.Chunk(ExpandKeyBatchSize))
            {
                var page = await _executionService.ExecuteTablePageAsync(
                    principal,
                    expansion.Child.Identifier,
                    new TablePageRequest(
                        First: Math.Min(remaining, MaxPageRowsOfExpansion) + 1,
                        After: 0,
                        Filter: KeyPredicate(expansion.ChildColumns, batch),
                        IncludeTotalCount: true,
                        RequestHeaders: headers,
                        RequireTotalCount: false),
                    ct).ConfigureAwait(false);
                if (!page.Decision.IsAllowed)
                {
                    return (null, NavigationNotAvailable(expansion.Name));
                }

                // Without an exact count a capped read cannot be told from a complete one: refuse instead of inlining a partial set.
                if (page.TotalCount is not { } total)
                {
                    return (null, Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage));
                }

                if (total > remaining || total != page.Rows.Count)
                {
                    return (null, Error(400, ODataErrorCodes.InvalidQueryOption, ExpandTooLargeMessage));
                }

                remaining -= page.Rows.Count;
                foreach (var childRow in page.Rows)
                {
                    if (JoinValues(childRow, expansion.ChildColumns) is not { } values)
                    {
                        continue;
                    }

                    var key = KeyOf(values);
                    if (!groups.TryGetValue(key, out var list))
                    {
                        groups[key] = list = [];
                    }

                    list.Add(childRow);
                }
            }

            related[expansion.Name] = groups;
        }

        var result = new List<IReadOnlyDictionary<string, object?>>(rows.Count);
        foreach (var row in rows)
        {
            var copy = new Dictionary<string, object?>(row.Count + expansions.Count, StringComparer.Ordinal);
            foreach (var (key, value) in row)
            {
                copy[key] = value;
            }

            foreach (var expansion in expansions)
            {
                List<IReadOnlyDictionary<string, object?>>? children = null;
                if (JoinValues(row, expansion.ParentColumns) is { } values)
                {
                    related[expansion.Name].TryGetValue(KeyOf(values), out children);
                }

                copy[expansion.Name] = expansion.IsList
                    ? (object)(children ?? [])
                    : children is { Count: > 0 } ? children[0] : null;
            }

            result.Add(copy);
        }

        return (result, null);
    }

    /// <summary>Rows one related read may return; the executor's own ceiling is never above it by default.</summary>
    private const int MaxPageRowsOfExpansion = 999;

    /// <summary>The join values of a row in column order, or null when one is missing or null (a null key joins nothing).</summary>
    private static object?[]? JoinValues(IReadOnlyDictionary<string, object?> row, IReadOnlyList<string> columns)
    {
        var values = new object?[columns.Count];
        for (var i = 0; i < columns.Count; i++)
        {
            if (!TryGetValueIgnoreCase(row, columns[i], out var value) || value is null or DBNull)
            {
                return null;
            }

            values[i] = value;
        }

        return values;
    }

    /// <summary>A type-tolerant identity of a join value tuple (an int parent key matches a long child key).</summary>
    private static string KeyOf(object?[] values)
    {
        var sb = new StringBuilder();
        foreach (var value in values)
        {
            var text = value switch
            {
                DateTime dt => dt.ToString("o", CultureInfo.InvariantCulture),
                DateTimeOffset dto => dto.ToString("o", CultureInfo.InvariantCulture),
                Guid g => g.ToString("D"),
                IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
                _ => value?.ToString() ?? string.Empty
            };
            sb.Append(text.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(text).Append('|');
        }

        return sb.ToString();
    }

    /// <summary>
    /// <c>"k" IN (@od_exp_0, ...)</c> for a single key, <c>("k1" = @od_exp_0_0 AND "k2" = @od_exp_0_1) OR ...</c> for a composite key. The
    /// column names come from the catalog, the values are parameters.
    /// </summary>
    private static TableFilterClause KeyPredicate(IReadOnlyList<string> columns, IReadOnlyList<object?[]> keys)
    {
        var parameters = new Dictionary<string, object?>(StringComparer.Ordinal);
        var quoted = columns.Select(DataApiFilterTranslator.QuoteIdentifier).ToArray();
        var sb = new StringBuilder();
        if (columns.Count == 1)
        {
            sb.Append(quoted[0]).Append(" IN (");
            for (var i = 0; i < keys.Count; i++)
            {
                var name = "@od_exp_" + i.ToString(CultureInfo.InvariantCulture);
                parameters[name] = keys[i][0];
                sb.Append(i > 0 ? ", " : string.Empty).Append(name);
            }

            sb.Append(')');
        }
        else
        {
            for (var i = 0; i < keys.Count; i++)
            {
                sb.Append(i > 0 ? " OR (" : "(");
                for (var j = 0; j < columns.Count; j++)
                {
                    var name = "@od_exp_" + i.ToString(CultureInfo.InvariantCulture) + "_" + j.ToString(CultureInfo.InvariantCulture);
                    parameters[name] = keys[i][j];
                    sb.Append(j > 0 ? " AND " : string.Empty).Append(quoted[j]).Append(" = ").Append(name);
                }

                sb.Append(')');
            }
        }

        var predicate = sb.ToString();
        return new TableFilterClause(predicate, parameters, columns.ToArray())
        {
            TrinoSqlFactory = _ => predicate,
            // Server-built join values never satisfy a required filter of the target (same rule as the keyset seek and the federated key set).
            ConstrainedColumns = Array.Empty<string>()
        };
    }
}
