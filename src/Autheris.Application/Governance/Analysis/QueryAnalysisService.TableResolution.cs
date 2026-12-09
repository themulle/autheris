namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using HotChocolate.Language;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;

public sealed partial class QueryAnalysisService
{
    private const int MaxUnqualifiedResolutionPages = 5;
    private const int MaxDistinctUnqualifiedLookups = 50;

    /// <summary>
    /// The catalog tables the statements name, keyed by the caller's spelling and the canonical id. Only tables listed for the caller
    /// (<paramref name="isListed"/>: not hidden from the effective principal) are candidates, so a hidden table is resolved, counted and
    /// answered exactly like a name that does not exist. A three-part short product name is expanded with the caller's tenant first, as
    /// the execution expands it.
    /// </summary>
    private async Task<Dictionary<string, TableMetadata>> ResolveReferencedTablesAsync(
        IReadOnlyList<QueryAnalysisItem> queries,
        TenantId callerTenant,
        Func<TableMetadata, ValueTask<bool>> isListed,
        CancellationToken ct)
    {
        var rawNames = await ExtractReferencedDatasetNamesAsync(queries, ct).ConfigureAwait(false);
        var lookup = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase);
        if (rawNames.Count == 0)
        {
            return lookup;
        }

        var threePart = new List<(string RawName, TableIdentifier Identifier)>();
        var twoPart = new List<(string RawName, string Schema, string Table)>();
        var onePart = new List<(string RawName, string Table)>();

        foreach (var rawName in rawNames)
        {
            var trimmed = rawName.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            var parts = trimmed.Split('.');
            if (parts.Length == 3 &&
                TableIdentifier.TryCreate(parts[0].Trim(), parts[1].Trim(), parts[2].Trim(), out var tid))
            {
                threePart.Add((rawName, CatalogObjectNames.Expand(tid, callerTenant)));
            }
            else if (parts.Length == 2 &&
                     !string.IsNullOrWhiteSpace(parts[0]) &&
                     !string.IsNullOrWhiteSpace(parts[1]))
            {
                twoPart.Add((rawName, parts[0].Trim(), parts[1].Trim()));
            }
            else if (parts.Length == 1 && !string.IsNullOrWhiteSpace(parts[0]))
            {
                onePart.Add((rawName, parts[0].Trim()));
            }
        }

        await ResolveThreePartTablesAsync(threePart, callerTenant, isListed, lookup, ct).ConfigureAwait(false);
        await ResolvePartialTablesAsync(onePart, twoPart, callerTenant, isListed, lookup, ct).ConfigureAwait(false);
        return lookup;
    }

    private async Task ResolveThreePartTablesAsync(
        List<(string RawName, TableIdentifier Identifier)> threePart,
        TenantId callerTenant,
        Func<TableMetadata, ValueTask<bool>> isListed,
        Dictionary<string, TableMetadata> lookup,
        CancellationToken ct)
    {
        if (threePart.Count == 0)
        {
            return;
        }

        var distinctIds = threePart.Select(x => x.Identifier).Distinct().ToList();
        var resolvedById = new Dictionary<TableIdentifier, TableMetadata>();

        for (var offset = 0; offset < distinctIds.Count; offset += CatalogTableQuery.MaxRequestIdentifiers)
        {
            var chunkCount = Math.Min(CatalogTableQuery.MaxRequestIdentifiers, distinctIds.Count - offset);
            var chunk = distinctIds.GetRange(offset, chunkCount);
            var batch = await _metadataRepository.GetTableMetadataBatchAsync(chunk, ct).ConfigureAwait(false);
            IReadOnlyList<TableMetadata?>? resolvedBatch = batch is not null && batch.Count == chunk.Count
                ? batch
                : await _metadataRepository.GetTablesForRequestAsync(chunk, ct).ConfigureAwait(false);
            if (resolvedBatch is null)
            {
                continue;
            }

            foreach (var meta in resolvedBatch)
            {
                if (CatalogTenantOwnership.IsEligibleTargetInTenant(meta, callerTenant, allowDiscoveryHidden: true) &&
                    await isListed(meta!).ConfigureAwait(false))
                {
                    resolvedById[meta!.Identifier] = meta;
                }
            }
        }

        foreach (var (rawName, tid) in threePart)
        {
            if (resolvedById.TryGetValue(tid, out var meta))
            {
                lookup[rawName] = meta;
                lookup[FormatDatasetId(meta.Identifier)] = meta;
            }
        }
    }

    private async Task ResolvePartialTablesAsync(
        List<(string RawName, string Table)> onePart,
        List<(string RawName, string Schema, string Table)> twoPart,
        TenantId callerTenant,
        Func<TableMetadata, ValueTask<bool>> isListed,
        Dictionary<string, TableMetadata> lookup,
        CancellationToken ct)
    {
        if (onePart.Count == 0 && twoPart.Count == 0)
        {
            return;
        }

        var byTableNameCache = new Dictionary<string, IReadOnlyList<TableMetadata>>(StringComparer.OrdinalIgnoreCase);
        var queryBudget = MaxDistinctUnqualifiedLookups;

        foreach (var (rawName, tableName) in onePart)
        {
            if (tableName.Length > CatalogTableQuery.MaxFilterLength || tableName.AsSpan().IndexOfAny('\0', '\r', '\n') >= 0)
            {
                continue;
            }

            if (!byTableNameCache.TryGetValue(tableName, out var candidates))
            {
                if (queryBudget <= 0)
                {
                    continue;
                }

                queryBudget--;
                candidates = await QueryEligibleMatchesAsync(schema: null, tableName, callerTenant, isListed, ct).ConfigureAwait(false);
                byTableNameCache[tableName] = candidates;
            }

            var exactMatches = candidates
                .Where(t => string.Equals(t.Identifier.TableName, tableName, StringComparison.OrdinalIgnoreCase))
                .GroupBy(t => t.Identifier)
                .Select(g => g.First())
                .ToList();

            // Ambiguity-safe: only resolve an unqualified name when exactly one table listed for the caller in the caller's tenant matches
        // (a hidden namesake is no candidate, so it never turns a visible name into an ambiguous one).
            if (exactMatches.Count == 1)
            {
                var match = exactMatches[0];
                lookup[rawName] = match;
                lookup[FormatDatasetId(match.Identifier)] = match;
            }
        }

        var bySchemaTableCache = new Dictionary<(string Schema, string Table), IReadOnlyList<TableMetadata>>();
        foreach (var (rawName, schemaName, tableName) in twoPart)
        {
            if (schemaName.Length > CatalogTableQuery.MaxFilterLength ||
                tableName.Length > CatalogTableQuery.MaxFilterLength ||
                schemaName.AsSpan().IndexOfAny('\0', '\r', '\n') >= 0 ||
                tableName.AsSpan().IndexOfAny('\0', '\r', '\n') >= 0)
            {
                continue;
            }

            IReadOnlyList<TableMetadata> candidates;
            if (byTableNameCache.TryGetValue(tableName, out var cachedByTable))
            {
                candidates = cachedByTable;
            }
            else if (!bySchemaTableCache.TryGetValue((schemaName, tableName), out candidates!))
            {
                if (queryBudget <= 0)
                {
                    continue;
                }

                queryBudget--;
                candidates = await QueryEligibleMatchesAsync(schemaName, tableName, callerTenant, isListed, ct).ConfigureAwait(false);
                bySchemaTableCache[(schemaName, tableName)] = candidates;
            }

            var exactMatches = candidates
                .Where(t => string.Equals(t.Identifier.Schema, schemaName, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(t.Identifier.TableName, tableName, StringComparison.OrdinalIgnoreCase))
                .GroupBy(t => t.Identifier)
                .Select(g => g.First())
                .ToList();

            if (exactMatches.Count == 1)
            {
                var match = exactMatches[0];
                lookup[rawName] = match;
                lookup[FormatDatasetId(match.Identifier)] = match;
            }
        }
    }

    private async Task<IReadOnlyList<TableMetadata>> QueryEligibleMatchesAsync(
        string? schema,
        string tableName,
        TenantId callerTenant,
        Func<TableMetadata, ValueTask<bool>> isListed,
        CancellationToken ct)
    {
        var matches = new List<TableMetadata>();
        string? after = null;
        for (var pageIndex = 0; pageIndex < MaxUnqualifiedResolutionPages; pageIndex++)
        {
            var page = await _metadataRepository.QueryTablesAsync(
                new CatalogTableQuery(
                    Schema: schema,
                    NamePrefix: tableName,
                    After: after,
                    Limit: CatalogTableQuery.MaxLimit,
                    IncludeInactive: false),
                ct).ConfigureAwait(false);

            if (page is null || page.Items.Count == 0)
            {
                break;
            }

            foreach (var item in page.Items)
            {
                if (string.Equals(item.Identifier.TableName, tableName, StringComparison.OrdinalIgnoreCase) &&
                    CatalogTenantOwnership.IsEligibleTargetInTenant(item, callerTenant, allowDiscoveryHidden: true) &&
                    await isListed(item).ConfigureAwait(false))
                {
                    matches.Add(item);
                }
            }

            if (string.IsNullOrEmpty(page.NextAfter) || string.Equals(page.NextAfter, after, StringComparison.Ordinal))
            {
                break;
            }

            after = page.NextAfter;
        }

        return matches;
    }

    private async Task<HashSet<string>> ExtractReferencedDatasetNamesAsync(
        IReadOnlyList<QueryAnalysisItem> queries,
        CancellationToken ct)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in queries)
        {
            if (!string.IsNullOrWhiteSpace(item.GraphQlQuery))
            {
                ExtractGraphQlDatasetNames(item.GraphQlQuery!, names);
            }
            else if (item.SqlEndpoint is not null)
            {
                await ExtractSqlDatasetNamesAsync(item.SqlEndpoint.RawSql, names, ct).ConfigureAwait(false);
            }
            else if (item.StoredProcedure is not null)
            {
                if (!string.IsNullOrWhiteSpace(item.ProcedureSqlBody))
                {
                    await ExtractSqlDatasetNamesAsync(item.ProcedureSqlBody!, names, ct).ConfigureAwait(false);
                }
                else if (item.StoredProcedure.ReferencedTables is { Count: > 0 } declared)
                {
                    foreach (var t in declared)
                    {
                        if (!string.IsNullOrWhiteSpace(t))
                        {
                            names.Add(t.Trim());
                        }
                    }
                }
            }
            else if (!string.IsNullOrWhiteSpace(item.SqlQuery))
            {
                await ExtractSqlDatasetNamesAsync(item.SqlQuery!, names, ct).ConfigureAwait(false);
            }
        }

        return names;
    }

    private static void ExtractGraphQlDatasetNames(string graphQlQuery, HashSet<string> names)
    {
        try
        {
            var document = Utf8GraphQLParser.Parse(graphQlQuery);
            foreach (var op in document.Definitions.OfType<OperationDefinitionNode>())
            {
                foreach (var rootField in op.SelectionSet.Selections.OfType<FieldNode>())
                {
                    var fieldName = rootField.Name.Value;
                    if (!string.IsNullOrWhiteSpace(fieldName) && !fieldName.StartsWith("__", StringComparison.Ordinal))
                    {
                        names.Add(fieldName);
                    }
                }
            }
        }
        catch (SyntaxException)
        {
            // Syntax errors are reported by AnalyzeGraphQlItemAsync.
        }
    }

    private static async Task ExtractSqlDatasetNamesAsync(string sql, HashSet<string> names, CancellationToken ct)
    {
        var trimmed = sql.Trim();
        if (!IsBalancedSqlSyntax(trimmed))
        {
            return;
        }

        try
        {
            var normalizedSql = SqlParameterExtractor.NormalizeForAst(trimmed);
            var (tree, _) = await FastSqlEngine.Default.ParseAsync(normalizedSql.AsMemory(), null, ct).ConfigureAwait(false);
            var metadata = new SqlQueryAnalyzer().Analyze(tree);
            if (metadata.StatementType != SqlStatementType.Select || metadata.ReferencedTables.Count == 0)
            {
                return;
            }

            foreach (var target in metadata.ReferencedTables)
            {
                var key = !string.IsNullOrWhiteSpace(target.FullName) ? target.FullName : target.TableName;
                if (!string.IsNullOrWhiteSpace(key))
                {
                    names.Add(key);
                }
            }
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
        {
            // Syntax errors are reported by AnalyzeSqlTextCoreAsync.
        }
    }
}
