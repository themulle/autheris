namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

/// <summary>The result table of a procedure and the level of each of its columns for the caller, as the catalog describes them.</summary>
internal sealed record McpProcedureResultTable(TableMetadata Table, IReadOnlyDictionary<string, ColumnAccessLevel> Levels, TableAccessDecision? Decision)
{
    public int VisibleColumnCount => Table.Columns.Count(c => Levels.TryGetValue(c.ColumnName, out var level) && level != ColumnAccessLevel.Deny);

    /// <summary>The level of <paramref name="column"/> in a call of <paramref name="procedure"/>, which can show a column that is masked only by its sensitivity.</summary>
    public ColumnAccessLevel LevelFor(ProcedureDefinition procedure, string column)
    {
        var level = Levels.TryGetValue(column, out var known) ? known : ColumnAccessLevel.Deny;
        return level == ColumnAccessLevel.Mask && Decision is not null &&
               procedure.ClearedResultColumns.Contains(column, StringComparer.OrdinalIgnoreCase) &&
               GovernedProcedureExecutionService.ComputeSensitivityOnlyMask(Decision, Table)?.Contains(column) == true
            ? ColumnAccessLevel.Clear
            : level;
    }

    /// <summary>The result tables of <paramref name="procedures"/> that the catalog has, each once, with one read.</summary>
    public static async Task<IReadOnlyList<TableMetadata>> TablesAsync(ITableMetadataRepository tables, IEnumerable<ProcedureDefinition?> procedures, CancellationToken ct)
    {
        var ids = procedures.Select(static p => p?.ResultTableIdentifier).OfType<TableIdentifier>().Distinct().ToList();
        return ids.Count == 0 ? [] : (await tables.GetTableMetadataBatchAsync(ids, ct).ConfigureAwait(false)).OfType<TableMetadata>().ToList();
    }

    /// <summary>
    /// The result tables <paramref name="found"/> with the levels a call applies: one batched decision, the one the procedure execution makes,
    /// for all of them. A failed decision denies every column. Without a decision point (no host composes the catalog so, and the
    /// authentication bypass has no decision) <paramref name="byConsents"/> resolves the levels.
    /// </summary>
    public static async Task<IReadOnlyDictionary<TableIdentifier, McpProcedureResultTable>> DecideAsync(
        IReadOnlyList<TableMetadata> found,
        IAccessDecisionPoint? decisionPoint,
        ClaimsPrincipal principal,
        Func<TableMetadata, Task<IReadOnlyDictionary<string, ColumnAccessLevel>>> byConsents,
        ILogger? logger,
        CancellationToken ct)
    {
        var results = new Dictionary<TableIdentifier, McpProcedureResultTable>(found.Count);
        if (found.Count == 0)
        {
            return results;
        }

        if (decisionPoint is null)
        {
            foreach (var table in found)
            {
                results[table.Identifier] = new McpProcedureResultTable(table, await byConsents(table).ConfigureAwait(false), null);
            }

            return results;
        }

        try
        {
            var decisions = await decisionPoint.DecideManyAsync(
                SecurityPrincipalContext.FromPrincipal(principal), found, AccessOperation.Execute, AccessTransport.Procedure, ct).ConfigureAwait(false);
            foreach (var (table, decision) in found.Zip(decisions))
            {
                results[table.Identifier] = new McpProcedureResultTable(table, CatalogColumnAccessResolver.Of(table, decision), decision);
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger?.LogWarning("The result columns of {Count} procedures could not be decided ({ExceptionType}); all columns denied.", found.Count, ex.GetType().Name);
            foreach (var table in found)
            {
                results[table.Identifier] = new McpProcedureResultTable(table, CatalogColumnAccessResolver.AllDeny(table), null);
            }
        }

        return results;
    }
}
