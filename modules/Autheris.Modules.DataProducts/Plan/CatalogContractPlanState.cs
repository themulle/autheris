namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Model;

/// <summary>
/// Reads the plan state from the catalog and the contract store. Read only. The current protection class of a table is not read here, so a
/// requested protection class is always proposed until the apply change reads it from the protection store.
/// </summary>
public sealed class CatalogContractPlanState(ITableMetadataRepository tables, IDataContractStore contracts, IClassificationRepository classifications) : IContractPlanState
{
    private const int MaxPages = 20;

    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IClassificationRepository _classifications = classifications ?? throw new ArgumentNullException(nameof(classifications));
    private readonly IDataContractStore _contracts = contracts ?? throw new ArgumentNullException(nameof(contracts));

    public async Task<TableLookup> ResolveTableAsync(string? schemaName, string tableName, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        // A targeted, paged lookup by schema and name prefix; the exact name is chosen here. A name that two tables share stops the scan as ambiguous.
        var matches = new List<TableMetadata>();
        string? after = null;
        for (var page = 0; page < MaxPages && matches.Count < 2; page++)
        {
            var result = await _tables.QueryTablesAsync(new CatalogTableQuery(Schema: schemaName, NamePrefix: tableName, After: after, Limit: CatalogTableQuery.MaxLimit), ct).ConfigureAwait(false);
            matches.AddRange(result.Items.Where(t => string.Equals(t.Table.TableName, tableName, StringComparison.OrdinalIgnoreCase)));
            if (!result.HasMore)
            {
                break;
            }

            after = result.NextAfter;
        }

        return matches.Count switch
        {
            0 => TableLookup.NotFound,
            1 => new TableLookup(ToResolved(matches[0], await EffectiveColumnClassifications.ReadAsync(_classifications, matches[0], ct).ConfigureAwait(false)), false),
            _ => TableLookup.Many,
        };
    }

    public Task<StoredContract?> FindContractAsync(string tableKey, CancellationToken ct) => _contracts.FindByTableKeyAsync(tableKey, ct);

    private static ResolvedTable ToResolved(TableMetadata table, IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> effective)
    {
        var columns = table.Columns.Select(c =>
        {
            effective.TryGetValue(c.ColumnName, out var rows);
            var global = rows?.FirstOrDefault(r => r.Scope == ClassificationScopes.Global);
            var mask = table.ColumnMaskingRules.TryGetValue(c.ColumnName, out var rule) ? rule.RuleType : null;
            return new ResolvedColumn(c.ColumnName, global?.Code, global is not null && ClassificationSource.Rank(global.Source) >= ClassificationSource.ManualRank, mask);
        }).ToList();
        return new ResolvedTable(
            table.Identifier,
            columns,
            ProtectionClass: null,
            table.EffectiveMinGroupSize,
            table.EffectiveNonPersonal,
            [.. table.Table.RequiredFilterColumns]);
    }
}
