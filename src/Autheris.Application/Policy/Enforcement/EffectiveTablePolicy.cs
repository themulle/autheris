namespace Autheris.Application.Policy.Enforcement;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Observability.Telemetry;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// What a decision demands of the code that enforces it on one table: which rows, which level and which mask per column, which cells. It is the
/// one place that puts the forms of a decision (typed policy, text, parameters, scopes per cell) together; the SQL compiler takes the typed
/// parts from it, and code that holds rows without a database lets it filter them.
/// <para>
/// Rows are filtered here only when the whole row policy can be evaluated on a row. <see cref="EnsureRowsCanBeFiltered"/> refuses the request
/// before the source is read, and a typed policy that cannot be evaluated never gives an empty result: that could not be told from "no data". A
/// row with a value the policy cannot compare is left out and reported (<see cref="ReportUndecidedRows"/>). A filter that exists as text only cannot be
/// checked before; rows it cannot decide are left out.
/// </para>
/// </summary>
public sealed class EffectiveTablePolicy
{
    private readonly TableAccessDecision _decision;
    private readonly TableMetadata? _metadata;
    private readonly Lazy<bool> _rowsCanBeFiltered;
    private readonly Dictionary<string, int> _undecided = new(StringComparer.OrdinalIgnoreCase);

    private EffectiveTablePolicy(TableAccessDecision decision, TableMetadata? metadata)
    {
        _decision = decision;
        _metadata = metadata;
        RowPolicy = decision.RowPolicy is PolicyPredicateRowPolicy typed && string.Equals(typed.Project().Sql, decision.CombinedRowFilterSql, StringComparison.Ordinal)
            ? typed
            : null;
        Cells = decision.PerCellColumns as PerCellColumnPolicy;
        _rowsCanBeFiltered = new Lazy<bool>(CanFilterRows);
    }

    /// <param name="decision">The decision of the decision point.</param>
    /// <param name="metadata">The catalog entry of the table; without it no row can be filtered and only columns the decision names are known.</param>
    public static EffectiveTablePolicy Of(TableAccessDecision decision, TableMetadata? metadata)
    {
        ArgumentNullException.ThrowIfNull(decision);
        return new EffectiveTablePolicy(decision, metadata);
    }

    /// <summary>The typed row policy; null when every row is visible, and when the policy is not typed or its text differs (see <see cref="IsTyped"/>).</summary>
    public PolicyPredicateRowPolicy? RowPolicy { get; }

    /// <summary>True when the caller sees only a part of the rows.</summary>
    public bool RestrictsRows => _decision.HasRowFilter;

    /// <summary>The scopes that decide per row which cells are clear, masked or hidden; null when a column has one level in all rows.</summary>
    public PerCellColumnPolicy? Cells { get; }

    /// <summary>
    /// True when the table may be read and every row policy, scope and mask exists in typed form and agrees with its text: the condition of
    /// everything that runs in a database.
    /// </summary>
    public bool IsTyped =>
        _decision.RequireTypedRowPolicy().RequireTypedColumnMasks(_metadata).IsAllowed
        && (RowPolicy is not null) == (_decision.RowPolicy is not null)
        && (Cells is not null) == (_decision.PerCellColumns is not null);

    /// <summary>The tables that the row policy and the scopes per cell read in a subquery (a policy with a key source).</summary>
    internal IReadOnlyList<SqlQualifiedName> KeySourceTables => [.. Predicates().SelectMany(PolicySubqueryTables.Names)];

    /// <summary>The level of a column in the rows of <paramref name="scopes"/> (<see cref="ScopesOf"/>); without scopes its strictest level in all rows.</summary>
    internal ColumnAccessLevel Level(string column, IReadOnlyList<int>? scopes = null) =>
        scopes is not null && Cells is not null ? Cells.ResolveColumnForSignatures(column, scopes) : _decision.GetEffectiveColumnAccess(column, _metadata);

    /// <summary>The typed mask of a column.</summary>
    internal MaskSpec? MaskOf(string column) =>
        _decision.ColumnMasks is ColumnMaskPolicy masks && masks.TryGetSpec(column, out var spec) ? spec : null;

    /// <summary>
    /// Refuses the request (403) when the rows cannot be filtered without the database of the source: a part of the row policy reads another table
    /// (a key source) or compares in a way that has no equal outside of it. Call it before the source is read.
    /// </summary>
    public void EnsureRowsCanBeFiltered()
    {
        if (!_rowsCanBeFiltered.Value)
        {
            throw Refusal();
        }
    }

    private GatewayForbiddenException Refusal() => new(_decision.HasMandatoryRowPolicy
        ? $"Virtual filters ({string.Join(", ", _decision.AppliedVirtualFilters ?? [])}) cannot be enforced on this data source; it does not filter in the database."
        : "The row policy of the table cannot be enforced on this data source; it does not filter in the database.");

    /// <summary>True when the whole row policy can be evaluated on a row that was already read.</summary>
    public bool RowsCanBeFiltered => _rowsCanBeFiltered.Value;

    /// <summary>The rows the caller may see. Throws like <see cref="EnsureRowsCanBeFiltered"/>.</summary>
    public List<IReadOnlyDictionary<string, object?>> FilterRows(List<IReadOnlyDictionary<string, object?>> rows)
    {
        var kept = KeepVisible(rows);
        ReportUndecidedRows();
        return kept;
    }

    private List<IReadOnlyDictionary<string, object?>> KeepVisible(List<IReadOnlyDictionary<string, object?>> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (!_decision.HasRowFilter)
        {
            return rows;
        }

        EnsureRowsCanBeFiltered();
        if (RowPolicy is not { } policy)
        {
            return InMemoryRowFilterEvaluator.FilterRows(rows, _decision.CombinedRowFilterSql!, _metadata!, _decision.RowFilterParameters, _undecided);
        }

        return PolicyPredicateRowEvaluator.TryFilter(rows, policy.Predicate, _metadata!, out var kept, _undecided) == RowPredicateOutcome.Enforceable ? kept : throw Refusal();
    }

    /// <summary>
    /// Logs, once for all rows judged since the last call, how many were left out because a value does not fit its column.
    /// </summary>
    public void ReportUndecidedRows() => ReportUndecidedRows(DataSourceLoggers.Get(_metadata?.Table.SourceName));

    internal void ReportUndecidedRows(ILogger logger)
    {
        if (_undecided.Count > 0)
        {
            logger.LogWarning(
                "Rows of {Table} were left out because the row policy cannot compare a value that does not fit its column: {Columns}.",
                _decision.Table, string.Join(", ", _undecided.Select(static c => $"{c.Key} ({c.Value} rows)")));
            _undecided.Clear();
        }
    }

    /// <summary><see cref="FilterRows"/> for one row of a read; the read ends with <see cref="ReportUndecidedRows"/>.</summary>
    public bool Admits(IReadOnlyDictionary<string, object?> row) => KeepVisible([row]).Count == 1;

    /// <summary>True when no row rule reads one of <paramref name="columns"/>, whose stored values are not the ones of the source.</summary>
    internal bool CanDecideRowsWithout(IReadOnlyCollection<string> columns) =>
        columns.Count == 0 || (!RestrictsRows && Cells is null)
        || (RestrictsRows == (RowPolicy is not null) && !Predicates().SelectMany(static p => p.ReferencedColumns).Any(c => columns.Contains(c, StringComparer.OrdinalIgnoreCase)));

    /// <summary>The scopes per cell that cover a row, by position; null when the decision has none. Empty: no grant covers the row.</summary>
    internal IReadOnlyList<int>? ScopesOf(IReadOnlyDictionary<string, object?> row)
    {
        if (_decision.PerCellColumns is null)
        {
            return null;
        }

        return Cells is null || _metadata is null || !Cells.TryEvaluateNarrowing(row, _metadata)
            ? []
            : [.. Enumerable.Range(0, Cells.Signatures.Count).Where(i => Cells.TryEvaluateRowForSignature(i, row, _metadata))];
    }

    private bool CanFilterRows()
    {
        // A mandatory policy is part of the typed policy; one that exists as text only cannot be told from a text that lost it.
        if (_metadata is null || (_decision.RowPolicy is not null && RowPolicy is null) || (_decision.HasMandatoryRowPolicy && !_decision.RequireTypedRowPolicy().IsAllowed))
        {
            return false;
        }

        var misfit = new Dictionary<string, int>();
        if (RowPolicy is not { } policy || PolicyPredicateRowEvaluator.TryFilter([], policy.Predicate, _metadata, out _, misfit) == RowPredicateOutcome.Enforceable)
        {
            return true;
        }

        if (misfit.Count > 0)
        {
            DataSourceLoggers.Get(_metadata.Table.SourceName).LogWarning(
                "The row policy of {Table} compares column {Column} with a value of another type; reads without a database are refused.", _decision.Table, misfit.Keys.First());
        }

        return false;
    }

    private IEnumerable<PolicyPredicate> Predicates()
    {
        if (RowPolicy is { } rows)
        {
            yield return rows.Predicate;
        }

        if (Cells is { } cells)
        {
            foreach (var signature in cells.TypedPolicy.Signatures)
            {
                yield return signature.Scope;
            }

            if (cells.TypedPolicy.NarrowingPredicate is { } narrowing)
            {
                yield return narrowing;
            }
        }
    }
}
