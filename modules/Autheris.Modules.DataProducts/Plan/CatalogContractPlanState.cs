namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Reads the plan state from the catalog, the protection snapshots and the contract store. Read only.</summary>
public sealed class CatalogContractPlanState(
    ITableMetadataRepository tables,
    IDataContractStore contracts,
    IClassificationRepository classifications,
    IProtectionSnapshotProvider protections,
    ITableRelationRepository relations) : IContractPlanState
{
    /// <summary>From this number of tables on, the contracts are read in one pass instead of one query per table.</summary>
    private const int BulkContractThreshold = 20;

    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IClassificationRepository _classifications = classifications ?? throw new ArgumentNullException(nameof(classifications));
    private readonly IDataContractStore _contracts = contracts ?? throw new ArgumentNullException(nameof(contracts));
    private readonly IProtectionSnapshotProvider _protections = protections ?? throw new ArgumentNullException(nameof(protections));
    private readonly ITableRelationRepository _relations = relations ?? throw new ArgumentNullException(nameof(relations));

    public async Task<IReadOnlyDictionary<string, TableLookup>> ResolveTablesAsync(string? dataSource, string? schemaName, IReadOnlySet<string> tableNames, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tableNames);
        var result = new Dictionary<string, TableLookup>(StringComparer.OrdinalIgnoreCase);
        if (tableNames.Count == 0 || schemaName is { Length: > CatalogTableQuery.MaxFilterLength } || schemaName?.Any(char.IsControl) == true)
        {
            return result;
        }

        // The schema is read page by page and every page keeps only the named tables. One name narrows the query to its prefix.
        var prefix = tableNames.Count == 1 ? tableNames.First() : null;
        var matches = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase);
        string? after = null;
        do
        {
            var page = await _tables.QueryTablesAsync(new CatalogTableQuery(DataSource: dataSource, Schema: schemaName, NamePrefix: prefix, After: after, Limit: CatalogTableQuery.MaxLimit), ct).ConfigureAwait(false);
            foreach (var table in page.Items.Where(t => tableNames.Contains(t.Table.TableName)))
            {
                if (!matches.TryAdd(table.Table.TableName, table))
                {
                    result[table.Table.TableName] = TableLookup.Many;
                }
            }

            after = page.HasMore ? page.NextAfter : null;
        }
        while (after is not null);

        var single = matches.Where(m => !result.ContainsKey(m.Key)).Select(m => m.Value).ToList();
        var protection = await _protections.ResolveManyAsync(single, ct).ConfigureAwait(false);
        foreach (var table in single)
        {
            var effective = await EffectiveColumnClassifications.ReadAsync(_classifications, table, ct).ConfigureAwait(false);
            var classes = protection.GetValueOrDefault(table.Identifier) ?? await _protections.GetAsync(table.Identifier, ct).ConfigureAwait(false);
            result[table.Table.TableName] = new TableLookup(ToResolved(table, effective, classes), false);
        }

        return result;
    }

    public async Task<IReadOnlyDictionary<string, StoredContract>> FindContractsAsync(IReadOnlyCollection<string> tableKeys, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tableKeys);
        if (tableKeys.Count >= BulkContractThreshold)
        {
            var wanted = tableKeys.ToHashSet(StringComparer.Ordinal);
            var all = await _contracts.LoadAllAsync(ct).ConfigureAwait(false);
            return all.Contracts.Where(c => wanted.Contains(c.TableKey)).ToDictionary(c => c.TableKey, StringComparer.Ordinal);
        }

        var result = new Dictionary<string, StoredContract>(StringComparer.Ordinal);
        foreach (var key in tableKeys)
        {
            if (await _contracts.FindByTableKeyAsync(key, ct).ConfigureAwait(false) is { } contract)
            {
                result[key] = contract;
            }
        }

        return result;
    }

    public Task<IReadOnlyList<TableRelation>> ListRelationsAsync(CancellationToken ct) => _relations.GetAllRelationsAsync(ct);

    private static ResolvedTable ToResolved(TableMetadata table, IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> effective, EffectiveProtection protection)
    {
        var columns = table.Columns.Select(c =>
        {
            effective.TryGetValue(c.ColumnName, out var rows);
            var global = rows?.FirstOrDefault(r => r.Scope == ClassificationScopes.Global);
            var mask = table.ColumnMaskingRules.TryGetValue(c.ColumnName, out var rule) ? rule.RuleType : null;
            var own = protection.Columns.TryGetValue(c.ColumnName, out var column) ? column.EffectiveClass : protection.TableClass;
            return new ResolvedColumn(c.ColumnName, global?.Code, global is not null && ClassificationSource.Rank(global.Source) >= ClassificationSource.ManualRank, mask)
            {
                ProtectionClass = own.ToCanonicalName(),
                Texts = new CatalogTexts(c.DisplayName, c.Description, CatalogSearchTerms.Serialize(CatalogSearchTerms.OfColumn(c))) { Terms = ReviewedCatalogTexts.Read(c, ReviewedText.Terms) },
            };
        }).ToList();
        return new ResolvedTable(
            table.Identifier,
            columns,
            protection.DeclaredTableClass.ToCanonicalName(),
            table.EffectiveMinGroupSize,
            table.EffectiveNonPersonal,
            [.. table.Table.RequiredFilterColumns])
        {
            Texts = new CatalogTexts(table.Table.DisplayName, table.Table.Description, CatalogSearchTerms.Serialize(CatalogSearchTerms.OfTable(table.Table)), ReviewedCatalogTexts.GranularityOf(table.Table))
            {
                Terms = ReviewedCatalogTexts.Read(table.Table, ReviewedText.Terms),
                LogicalTable = ReviewedCatalogTexts.Read(table.Table, ReviewedText.LogicalTable),
                TableRole = ReviewedCatalogTexts.Read(table.Table, ReviewedText.TableRole),
                MainTable = ReviewedCatalogTexts.Read(table.Table, ReviewedText.MainTable),
            },
        };
    }
}
