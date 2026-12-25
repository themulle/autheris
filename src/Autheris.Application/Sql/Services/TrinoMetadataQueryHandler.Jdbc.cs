namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;

/// <summary>
/// The sources of a metadata listing: the caller's discovery visible set, the single decision point and the host's
/// individual grant limits (read-time clamp of the consents that hide Deny columns).
/// </summary>
public sealed record TrinoMetadataVisibility(IDiscoveryService Discovery, IAccessDecisionPoint DecisionPoint, IIndividualGrantLimits GrantLimits);

public static partial class TrinoMetadataQueryHandler
{
    private const int MaxDiscoveryPages = 1000;

    /// <summary>The rows of a <c>system.jdbc</c> view; names the filter excludes are dropped before the catalog is read and access is decided.</summary>
    private static async Task<IEnumerable<object?[]>> JdbcRowsAsync(SelectPlan plan, ReadContext context)
    {
        var relation = plan.Relation!;
        var catalogs = plan.Query.KeysOf(relation.CatalogColumn);
        var schemas = plan.Query.KeysOf(relation.SchemaColumn);
        var tables = plan.Query.KeysOf(relation.TableColumn);

        // system.jdbc.schemas synthesizes an information_schema row for every visible catalog,
        // so filtering discovery by schema when information_schema is requested would drop catalogs.
        if (relation.Source == TrinoMetadataSource.JdbcSchemas && schemas?.Contains(TrinoJdbcMetadataShapes.InformationSchema) == true)
        {
            schemas = null;
        }

        var discovered = (await LoadVisibleObjectsAsync(context.Visibility, context.User, context.Ct).ConfigureAwait(false))
            .Where(p => catalogs?.Contains(p.Value.Domain) != false && schemas?.Contains(p.Value.Schema) != false && tables?.Contains(p.Value.Name) != false)
            .ToDictionary(StringComparer.Ordinal);
        var entries = await BuildEntriesAsync(context.Visibility, context.User, context.MetadataRepository, discovered, context.Ct).ConfigureAwait(false);
        return TrinoJdbcMetadataShapes.BuildRows(relation.Source, entries);
    }

    private static GovernedSqlResult BuildResult(
        string rawSql,
        IReadOnlyList<SqlResultColumn> columns,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        long elapsedMs,
        int? rowLimit)
    {
        var truncated = rowLimit is >= 0 && rows.Count > rowLimit;
        var kept = truncated ? rows.Take(rowLimit!.Value).ToList() : rows;
        return new GovernedSqlResult(rawSql, [.. columns.Select(static c => c.Name)], kept, kept.Count, elapsedMs, truncated, columns);
    }

    private static string VisibleKey(string domain, string schema, string name) =>
        string.Concat(domain.ToUpperInvariant(), "\u0001", schema.ToUpperInvariant(), "\u0001", name.ToUpperInvariant());

    private static bool MatchesOrdinal(DiscoveryObject discovery, TableMetadata metadata) =>
        string.Equals(discovery.Domain, metadata.Identifier.Domain, StringComparison.Ordinal) &&
        string.Equals(discovery.Schema, metadata.Identifier.Schema, StringComparison.Ordinal) &&
        string.Equals(discovery.Name, metadata.Identifier.TableName, StringComparison.Ordinal);

    private static (Dictionary<string, TableMetadata> ByKey, HashSet<string> Ambiguous) IndexActiveMetadata(
        IReadOnlyList<TableMetadata> activeTables)
    {
        var byKey = new Dictionary<string, TableMetadata>(activeTables.Count, StringComparer.Ordinal);
        var ambiguous = new HashSet<string>(StringComparer.Ordinal);
        foreach (var table in activeTables)
        {
            var key = VisibleKey(table.Identifier.Domain, table.Identifier.Schema, table.Identifier.TableName);
            if (ambiguous.Contains(key))
            {
                continue;
            }

            if (!byKey.TryAdd(key, table))
            {
                byKey.Remove(key);
                ambiguous.Add(key);
            }
        }

        return (byKey, ambiguous);
    }

    /// <summary>The caller's visible tables and views from discovery (procedures excluded), keyed by identifier; ambiguous case collisions are omitted.</summary>
    private static async Task<Dictionary<string, DiscoveryObject>> LoadVisibleObjectsAsync(
        TrinoMetadataVisibility visibility, ClaimsPrincipal user, CancellationToken ct)
    {
        var caller = new CatalogCaller(user, CatalogChannel.Rest);
        var result = new Dictionary<string, DiscoveryObject>(StringComparer.Ordinal);
        var ambiguous = new HashSet<string>(StringComparer.Ordinal);
        var after = 0;
        for (var page = 0; page < MaxDiscoveryPages; page++)
        {
            var query = new DiscoveryQuery(First: DiscoveryService.MaxPageSize, After: after, IncludeProcedures: false);
            var items = await visibility.Discovery.ListAsync(query, caller, ct).ConfigureAwait(false);
            foreach (var item in items.Items)
            {
                if (item.Kind == DiscoveryObjectKind.Procedure)
                {
                    continue;
                }

                var key = VisibleKey(item.Domain, item.Schema, item.Name);
                if (ambiguous.Contains(key))
                {
                    continue;
                }

                if (!result.TryAdd(key, item))
                {
                    result.Remove(key);
                    ambiguous.Add(key);
                }
            }

            if (!items.HasNextPage || items.Items.Count == 0)
            {
                break;
            }

            after += items.Items.Count;
        }

        return result;
    }

    /// <summary>
    /// One <see cref="IAccessDecisionPoint.DecideManyAsync"/> call over the visible set. A missing, throwing or partial answer
    /// marks the object not accessible; denied columns are omitted.
    /// </summary>
    private static async Task<List<TrinoJdbcEntry>> BuildEntriesAsync(
        TrinoMetadataVisibility visibility,
        ClaimsPrincipal user,
        ITableMetadataRepository metadataRepository,
        Dictionary<string, DiscoveryObject> discovered,
        CancellationToken ct)
    {
        var entries = new List<TrinoJdbcEntry>(discovered.Count);
        IReadOnlySet<string> noColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (discovered.Count == 0)
        {
            return entries;
        }

        var activeTables = await CatalogTablePageReader.ReadAllAsync(
            metadataRepository, new CatalogTableQuery(IncludeInactive: false), static t => t.Table.IsActive, ct: ct).ConfigureAwait(false);
        var (metadataByKey, ambiguousMetadata) = IndexActiveMetadata(activeTables);

        var decideKeys = new List<string>();
        var decideTables = new List<TableMetadata>();
        foreach (var (key, item) in discovered)
        {
            if (ambiguousMetadata.Contains(key))
            {
                continue;
            }

            if (metadataByKey.TryGetValue(key, out var meta) && MatchesOrdinal(item, meta))
            {
                decideKeys.Add(key);
                decideTables.Add(meta);
            }
        }

        IReadOnlyList<TableAccessDecision>? decisions = decideTables.Count > 0
            ? await TryDecideManyAsync(visibility.DecisionPoint, user, decideTables, ct).ConfigureAwait(false)
            : null;

        var decisionByKey = new Dictionary<string, (TableAccessDecision Decision, TableMetadata Meta)>(StringComparer.Ordinal);
        if (decisions != null)
        {
            for (var i = 0; i < decideKeys.Count; i++)
            {
                if (decisions[i] is { } decision)
                {
                    decisionByKey[decideKeys[i]] = (decision, decideTables[i]);
                }
            }
        }

        foreach (var (key, item) in discovered)
        {
            if (ambiguousMetadata.Contains(key))
            {
                continue;
            }

            if (decisionByKey.TryGetValue(key, out var found) && found.Decision.IsAllowed)
            {
                var allowed = item.Columns
                    .Where(c => found.Decision.GetEffectiveColumnAccess(c.Name, found.Meta) != ColumnAccessLevel.Deny)
                    .Select(static c => c.Name)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                entries.Add(new TrinoJdbcEntry(item, true, allowed));
            }
            else
            {
                entries.Add(new TrinoJdbcEntry(item, false, noColumns));
            }
        }

        return entries;
    }

    private static async Task<IReadOnlyList<TableAccessDecision>?> TryDecideManyAsync(
        IAccessDecisionPoint decisionPoint,
        ClaimsPrincipal user,
        IReadOnlyList<TableMetadata> tables,
        CancellationToken ct)
    {
        try
        {
            var subject = SecurityPrincipalContext.FromPrincipal(user);
            var answer = await decisionPoint.DecideManyAsync(
                subject, tables, AccessOperation.Discover, AccessTransport.Trino, ct).ConfigureAwait(false);
            return answer is { } list && list.Count == tables.Count ? list : null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
