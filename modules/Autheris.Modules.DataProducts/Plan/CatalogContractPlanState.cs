namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Model;

/// <summary>
/// Reads the plan state from the catalog and the contract store. Read only. The current protection class of a table is not read here, so a
/// requested protection class is always proposed until the apply change reads it from the protection store.
/// </summary>
public sealed class CatalogContractPlanState(ITableMetadataRepository tables, IDataContractStore contracts) : IContractPlanState
{
    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IDataContractStore _contracts = contracts ?? throw new ArgumentNullException(nameof(contracts));

    public async Task<TableLookup> ResolveTableAsync(string? schemaName, string tableName, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        var all = await _tables.GetAllTablesAsync(ct).ConfigureAwait(false);
        var matches = all
            .Where(t => t.Table.IsActive
                && string.Equals(t.Table.TableName, tableName, StringComparison.OrdinalIgnoreCase)
                && (schemaName is null || string.Equals(t.Table.SchemaName, schemaName, StringComparison.OrdinalIgnoreCase)))
            .Take(2)
            .ToList();
        return matches.Count switch
        {
            0 => TableLookup.NotFound,
            1 => new TableLookup(ToResolved(matches[0]), false),
            _ => TableLookup.Many,
        };
    }

    public Task<StoredContract?> FindContractAsync(string tableKey, CancellationToken ct) => _contracts.FindByTableKeyAsync(tableKey, ct);

    private static ResolvedTable ToResolved(TableMetadata table)
    {
        var columns = table.Columns.Select(c =>
        {
            table.ColumnClassifications.TryGetValue(c.ColumnName, out var rows);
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
