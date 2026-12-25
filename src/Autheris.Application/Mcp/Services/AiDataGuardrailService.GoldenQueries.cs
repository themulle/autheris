namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class AiDataGuardrailService
{
    /// <summary>
    /// MCP-15: golden queries of a non-admin caller. Visibility is evaluated first and applied before the cap; any failure yields an empty
    /// list, never "all". Access decisions (hidden and denied columns) are made only for the seed datasets that own a candidate entry and for
    /// the visible relation targets the caller view actually expands, one batch per expansion wave, never for the whole visible catalog.
    /// </summary>
    private async Task<IReadOnlyList<GoldenQuery>> ReadVisibleGoldenQueriesAsync(
        McpSessionContext sessionContext,
        string? domain,
        string? tableName,
        GoldenQueryCandidateSet candidateSet,
        CancellationToken cancellationToken)
    {
        System.Security.Claims.ClaimsPrincipal? callerPrincipal;
        IReadOnlyList<TableMetadata>? visibleTables;
        try
        {
            callerPrincipal = McpProtocolHandler.BuildPrincipalFromSession(sessionContext, _timeProvider);
            var allTables = _tableMetadataRepository != null
                ? await CatalogTablePageReader.ReadAllAsync(_tableMetadataRepository, new CatalogTableQuery(IncludeInactive: false), static t => t.Table.IsActive, ct: cancellationToken).ConfigureAwait(false)
                : Array.Empty<TableMetadata>();
            visibleTables = await McpCatalogVisibility.VisibleTablesAsync(allTables, callerPrincipal, _consentRepository, _options.Value, _catalogVisibility, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            return Array.Empty<GoldenQuery>();
        }

        if (callerPrincipal is null || visibleTables is not { Count: > 0 })
        {
            return Array.Empty<GoldenQuery>();
        }

        var visibleById = new Dictionary<TableIdentifier, TableMetadata>(visibleTables.Count);
        foreach (var table in visibleTables)
        {
            visibleById.TryAdd(table.Identifier, table);
        }

        HashSet<(string Domain, string Table)>? candidateOwners = null;
        if (candidateSet.HasKnownCandidates)
        {
            candidateOwners = candidateSet.Queries
                .Select(q => (Domain: q.Domain.ToLowerInvariant(), Table: q.TableName.ToLowerInvariant()))
                .ToHashSet();
        }

        var seedTables = visibleTables
            .Where(t => (string.IsNullOrWhiteSpace(domain) || string.Equals(t.Identifier.Domain, domain, StringComparison.OrdinalIgnoreCase)) &&
                        (string.IsNullOrWhiteSpace(tableName) || string.Equals(t.Identifier.TableName, tableName, StringComparison.OrdinalIgnoreCase)) &&
                        (candidateOwners is null || candidateOwners.Contains((t.Identifier.Domain.ToLowerInvariant(), t.Identifier.TableName.ToLowerInvariant()))))
            .ToList();
        if (seedTables.Count == 0)
        {
            return Array.Empty<GoldenQuery>();
        }

        var decisions = new GoldenQueryDecisions(
            _decisionPoint,
            Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(callerPrincipal, timeProvider: _timeProvider),
            _discoveryOptions?.Value.Discovery?.HideMaskedColumnCatalogTextForRestrictedScopes == true);
        if (!await decisions.TryResolveAsync(seedTables, cancellationToken).ConfigureAwait(false))
        {
            return Array.Empty<GoldenQuery>();
        }

        // Caller visibility, hidden and denied columns and relation targets come from the shared caller view and are applied before the cap.
        var failed = false;
        var view = await GoldenQueryCallerView.BuildAsync(
            seedTables.Select(t => new GoldenQueryCallerView.Seed(t.Identifier.Domain, t.Identifier.TableName, t.Identifier)),
            _graphQlCatalogMap,
            async (targets, token) =>
            {
                var reachable = new List<TableMetadata>(targets.Count);
                var visibleTargets = new HashSet<TableIdentifier>();
                foreach (var target in targets)
                {
                    if (visibleById.TryGetValue(target, out var targetTable) && visibleTargets.Add(target))
                    {
                        reachable.Add(targetTable);
                    }
                }

                if (!await decisions.TryResolveAsync(reachable, token).ConfigureAwait(false))
                {
                    failed = true;
                    return new HashSet<TableIdentifier>();
                }

                return visibleTargets;
            },
            (id, _, _, _, _) => Task.FromResult(id is { } ident ? decisions.HiddenColumnsOf(ident) : null),
            candidateSet.HasKnownCandidates ? candidateSet.Queries : null,
            _options.Value.WebSql?.DefaultDataSourceName, cancellationToken).ConfigureAwait(false);

        if (failed)
        {
            return Array.Empty<GoldenQuery>();
        }

        return await _goldenQueryService!.GetGoldenQueriesAsync(view.ToContext(), domain, tableName, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Discover decisions of the datasets a golden query read actually reaches, made lazily in batches. A dataset without a decision is
    /// unusable (<c>null</c> hidden columns), so an undecided dataset can never contribute an entry. A column is hidden when it is withheld, denied or
    /// when <c>describe_dataset</c> withholds its catalog text (<see cref="Autheris.Application.Catalog.Discovery.DiscoveryAccessMapper"/>,
    /// including <c>HideMaskedColumnCatalogTextForRestrictedScopes</c>), so both drop the same examples.
    /// </summary>
    private sealed class GoldenQueryDecisions(
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint decisionPoint,
        Autheris.Domain.Security.SecurityPrincipalContext principal,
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
                    Autheris.Application.Policy.Pdp.AccessOperation.Discover,
                    Autheris.Application.Policy.Pdp.AccessTransport.Mcp,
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
                            if (Autheris.Application.Catalog.Discovery.DiscoveryAccessMapper.HidesColumnText(
                                    decidedTable, d, column.ColumnName, hideMaskedTextForRestrictedScopes))
                            {
                                hidden.Add(column.ColumnName);
                            }
                        }
                    }

                    foreach (var (column, level) in d.ColumnAccess)
                    {
                        if (level == Autheris.Domain.Interfaces.ColumnAccessLevel.Deny) hidden.Add(column);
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
}
