namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Application.Usage;

public sealed partial class FederatedDuckDbExecutionService
{
    // The table-level audit entries of a cross-source statement are the per-source read entries of the governed staging (one per table,
    // named after the table); this class only reports the completed statement for the usage facts.

    /// <summary>The distinct tables of a cross-source statement with the data source each is read from and the grants of its decision.</summary>
    private static List<StatementTable> StatementTablesOf(
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions)
    {
        var result = new List<StatementTable>(tables.Count);
        var seen = new HashSet<TableIdentifier>();
        foreach (var resolved in tables)
        {
            if (!seen.Add(resolved.Metadata.Identifier))
            {
                continue;
            }

            decisions.TryGetValue(CrossSourcePlanner.DecisionKey(resolved), out var decision);
            result.Add(new StatementTable(resolved.Metadata.Identifier, resolved.EffectiveDataSource, decision?.Grants));
        }

        return result;
    }

    /// <summary>Reports the completed statement for the usage facts; a product load runs as the product definer and is not usage of a caller.</summary>
    private static void NotifyStatementRead(
        Autheris.Application.Products.ProductDefiner? definer,
        GovernedSqlQueryRequest request,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        QueryCostAdmission? admission,
        long rows)
    {
        if (definer is null && request.OnStatementRead is { } callback)
        {
            callback(new StatementReadOutcome(StatementTablesOf(tables, decisions), rows, RowsMeasured: true, admission?.ReservedCost ?? 0, default));
        }
    }
}
