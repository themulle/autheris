namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Discover decisions of the datasets a golden query read actually reaches, made lazily in batches. A dataset without a decision is
/// unusable (<c>null</c> hidden columns), so an undecided dataset can never contribute an entry. A column is hidden when it is withheld, denied or
/// when <c>describe_dataset</c> withholds its catalog text (<see cref="DiscoveryAccessMapper"/>,
/// including <c>HideMaskedColumnCatalogTextForRestrictedScopes</c>). Every reader of golden queries uses it, so all drop the same examples.
/// </summary>
internal sealed class GoldenQueryDecisions(
    IAccessDecisionPoint decisionPoint,
    SecurityPrincipalContext principal,
    bool hideMaskedTextForRestrictedScopes)
{
    private static readonly IReadOnlySet<string> NoHiddenColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    private readonly Dictionary<TableIdentifier, IReadOnlySet<string>> _hiddenByTable = [];

    public IReadOnlySet<string>? HiddenColumnsOf(TableIdentifier table) =>
        _hiddenByTable.TryGetValue(table, out var hidden) ? hidden : null;

    public async Task<bool> TryResolveAsync(IReadOnlyList<TableMetadata> tables, CancellationToken ct)
    {
        var pending = tables.Where(t => !_hiddenByTable.ContainsKey(t.Identifier)).ToList();
        if (pending.Count == 0)
        {
            return true;
        }

        try
        {
            var decided = await decisionPoint.DecideManyAsync(
                principal,
                pending,
                AccessOperation.Discover,
                AccessTransport.Mcp,
                ct).ConfigureAwait(false);
            var tablesById = new Dictionary<TableIdentifier, TableMetadata>(pending.Count);
            foreach (var table in pending)
            {
                tablesById.TryAdd(table.Identifier, table);
            }

            foreach (var d in decided ?? [])
            {
                if (d is null) continue;
                var hidden = tablesById.TryGetValue(d.Table, out var decidedTable) ? ExampleHiddenColumns.Of(decidedTable) : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var column in d.HiddenCatalogTextColumns ?? new HashSet<string>())
                {
                    if (d.IsCatalogTextHidden(column)) hidden.Add(column);
                }

                if (decidedTable is not null)
                {
                    foreach (var column in decidedTable.Columns)
                    {
                        var isDeniedByRule = decidedTable.ColumnMaskingRules is { } rules && rules.TryGetValue(column.ColumnName, out var rule) &&
                            string.Equals(rule.RuleType, "DENY", StringComparison.OrdinalIgnoreCase);
                        if (isDeniedByRule || DiscoveryAccessMapper.HidesColumnText(
                                decidedTable, d, column.ColumnName, hideMaskedTextForRestrictedScopes))
                        {
                            hidden.Add(column.ColumnName);
                        }
                    }
                }

                foreach (var (column, level) in d.ColumnAccess)
                {
                    if (level == ColumnAccessLevel.Deny) hidden.Add(column);
                }

                _hiddenByTable[d.Table] = hidden.Count > 0 ? hidden : NoHiddenColumns;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            return false;
        }

        return true;
    }
}
