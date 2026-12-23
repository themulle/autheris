namespace TrinoSqlEngine.Ast.Security;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Threading;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;

/// <summary>
/// The part of the coverage proof that belongs to <see cref="MaskedAggregateMode.Null"/>. Like the verifier it works on the final tree and
/// does not trust the visitor: it follows the masked output columns of every secured derived table, CTE and subquery bottom-up and proves that
/// no aggregate or window call reads one. A name that cannot be placed counts as masked when a masked column has it. It runs only when the
/// compile asked for the mode, so the default path does not change.
/// </summary>
internal sealed class MaskedAggregateCoverage(
    Func<SqlQualifiedName, TableCoverageRequirement?> requirementOf,
    TargetSqlDialect dialect,
    CancellationToken cancellationToken)
{
    private readonly record struct Output(string? Name, bool Masked);

    private sealed record Source(string? Alias, Output[] Outputs);

    private sealed class Scope(Scope? outer)
    {
        public Scope? Outer { get; } = outer;
        public int Depth { get; } = (outer?.Depth ?? 0) + 1;
        public List<Source> Sources { get; } = [];
    }

    private int _ticks;

    /// <summary>
    /// True when <paramref name="item"/> is a permitted typed NULL. It is permitted only when the compile asked for it, in a user block of a
    /// read (never in a policy or directly over a physical table), under an alias, and with a type of the closed list; anything else throws.
    /// Every other position of the node is an unknown expression to the verifier.
    /// </summary>
    public static bool IsPermittedNull(ColumnSelectItem item, bool enabled, bool policyScope, bool overPhysicalTable, TargetSqlDialect dialect)
    {
        if (item.Expression is not MaskedAggregateNullExpression node) return false;

        if (!enabled || policyScope || overPhysicalTable || string.IsNullOrEmpty(item.Alias?.Value))
        {
            throw new SecurityCoverageException("A masked aggregate placeholder is not permitted in this position.");
        }

        if (!MaskedAggregateType.TryParseCanonical(node.TypeName, dialect, out _))
        {
            throw new SecurityCoverageException("A masked aggregate placeholder does not carry a permitted type.");
        }

        return true;
    }

    /// <summary>Throws <see cref="SecurityCoverageException"/> when an aggregate or window call of <paramref name="statement"/> reads a masked column.</summary>
    public void Verify(SelectStatement statement) => Select(statement, ImmutableDictionary<string, Output[]>.Empty, null, aggregateDepth: 0);

    private static SecurityCoverageException Violation() => new("An aggregate or window function reads a masked column.");

    private void Enter()
    {
        ExecutionStackGuard.Ensure();
        if ((++_ticks & 255) == 0) cancellationToken.ThrowIfCancellationRequested();
    }

    // ---- statements and bodies: the output columns with their masked flag ----

    // aggregateDepth: 0 outside an aggregate, else the depth of the block whose aggregate call contains the current node.
    private Output[] Select(SelectStatement statement, ImmutableDictionary<string, Output[]> ctes, Scope? outer, int aggregateDepth)
    {
        Enter();
        foreach (var cte in statement.With?.Ctes ?? [])
        {
            var outputs = statement.With!.IsRecursive
                ? Recursive(cte, ctes, outer, aggregateDepth)
                : Renamed(Select(cte.Query, ctes, outer, aggregateDepth), cte.ColumnAliases);
            ctes = ctes.SetItem(cte.Name.Value, outputs);
        }

        var result = Body(statement.Body, ctes, outer, aggregateDepth, out var scope);
        if (statement.OrderBy is not null)
        {
            // ORDER BY sees the output names as well as the sources of the block.
            var ordering = new Scope(outer);
            if (scope is not null) ordering.Sources.AddRange(scope.Sources);
            ordering.Sources.Add(new Source(null, result));
            foreach (var element in statement.OrderBy.Elements) IsMasked(element.Expression, ctes, ordering, aggregateDepth);
        }

        return result;
    }

    /// <summary>The masked flags of a recursive CTE grow with every round over its members until they no longer change.</summary>
    private Output[] Recursive(CommonTableExpression cte, ImmutableDictionary<string, Output[]> ctes, Scope? outer, int aggregateDepth)
    {
        var anchor = cte.Query.Body;
        while (anchor is SetOperationQuery set) anchor = set.Left;
        var current = Renamed(Body(anchor, ctes, outer, aggregateDepth, out _), cte.ColumnAliases);
        while (true)
        {
            Enter();
            var next = Combined(current, Renamed(Select(cte.Query, ctes.SetItem(cte.Name.Value, current), outer, aggregateDepth), cte.ColumnAliases));
            if (next.Count(static o => o.Masked) == current.Count(static o => o.Masked)) return next;
            current = next;
        }
    }

    private Output[] Body(QueryBody body, ImmutableDictionary<string, Output[]> ctes, Scope? outer, int aggregateDepth, out Scope? scope)
    {
        Enter();
        scope = null;
        switch (body)
        {
            case QuerySpecification spec:
                scope = new Scope(outer);
                return Block(spec, ctes, scope, aggregateDepth);
            case SetOperationQuery set:
                return Combined(Body(set.Left, ctes, outer, aggregateDepth, out _), Body(set.Right, ctes, outer, aggregateDepth, out _));
            case ValuesQueryBody values:
                Output[]? columns = null;
                var empty = new Scope(outer);
                foreach (var row in values.Rows)
                {
                    var outputs = row.Elements.Select(e => new Output(null, IsMasked(e, ctes, empty, aggregateDepth))).ToArray();
                    columns = columns is null ? outputs : Combined(columns, outputs);
                }

                return columns ?? [];
            default:
                throw new SecurityCoverageException($"Query body '{body.GetType().Name}' is not covered by a security predicate.");
        }
    }

    private Output[] Block(QuerySpecification spec, ImmutableDictionary<string, Output[]> ctes, Scope scope, int aggregateDepth)
    {
        if (spec.From is not null) AddSources(spec.From, ctes, scope, aggregateDepth);
        if (spec.Where is not null) IsMasked(spec.Where, ctes, scope, aggregateDepth);
        if (spec.GroupBy is not null) IsMasked(spec.GroupBy, ctes, scope, aggregateDepth);
        if (spec.Having is not null) IsMasked(spec.Having, ctes, scope, aggregateDepth);

        var outputs = new List<Output>(spec.Projections.Count);
        foreach (var item in spec.Projections)
        {
            switch (item)
            {
                case ColumnSelectItem column:
                    outputs.Add(new Output(column.Alias?.Value ?? (column.Expression as ColumnReference)?.Name.SimpleName, IsMasked(column.Expression, ctes, scope, aggregateDepth)));
                    break;
                case WildcardSelectItem wildcard:
                    var sources = scope.Sources.Where(s => wildcard.Qualifier is not { } q || Same(s.Alias, q.SimpleName)).ToList();
                    if (sources.Count == 0) outputs.Add(new Output(null, Masked: true));
                    foreach (var source in sources)
                    {
                        OutputShapeKey.EnsureWidth((long)outputs.Count + source.Outputs.Length, dialect);
                        outputs.AddRange(source.Outputs);
                    }

                    break;
                default:
                    outputs.Add(new Output(null, Masked: true));
                    break;
            }
        }

        return [.. outputs];
    }

    private void AddSources(TableSource source, ImmutableDictionary<string, Output[]> ctes, Scope scope, int aggregateDepth)
    {
        Enter();
        switch (source)
        {
            case NamedTableSource named:
                scope.Sources.Add(new Source(named.Alias?.Value ?? named.Name.SimpleName, NamedOutputs(named.Name, ctes)));
                break;
            case SubqueryTableSource sub:
                scope.Sources.Add(new Source(sub.Alias.Value, Renamed(Select(sub.Subquery, ctes, scope.Outer, aggregateDepth), sub.ColumnAliases)));
                break;
            case LateralTableSource lateral:
                scope.Sources.Add(new Source(lateral.Alias.Value, Renamed(Select(lateral.Subquery, ctes, scope, aggregateDepth), lateral.ColumnAliases)));
                break;
            case JoinedTableSource join:
                AddSources(join.Left, ctes, scope, aggregateDepth);
                AddSources(join.Right, ctes, scope, aggregateDepth);
                if (join.Condition is OnJoinCondition on) IsMasked(on.Predicate, ctes, scope, aggregateDepth);
                break;
            default:
                throw new SecurityCoverageException($"Table source '{source.GetType().Name}' is not supported.");
        }
    }

    private Output[] NamedOutputs(SqlQualifiedName name, ImmutableDictionary<string, Output[]> ctes)
    {
        if (name.IsSimple && name.Parts[0].IsQuoted && ctes.TryGetValue(name.Parts[0].Value, out var cte)) return cte;

        var requirement = requirementOf(name) ?? throw new SecurityCoverageException("A table reference could not be resolved against the catalog.");
        var masked = requirement.MaskedColumns ?? [];
        return [.. (requirement.CatalogColumns ?? masked).Select(c => new Output(c, masked.Contains(c)))];
    }

    private static Output[] Renamed(Output[] outputs, IReadOnlyList<SqlIdentifier>? aliases)
    {
        if (aliases is not { Count: > 0 }) return outputs;
        bool any = aliases.Count != outputs.Length && outputs.Any(static o => o.Masked);
        return aliases.Select((alias, i) => new Output(alias.Value, any || (aliases.Count == outputs.Length && outputs[i].Masked))).ToArray();
    }

    /// <summary>A position of a set operation is masked when it is masked in either operand; operands of unequal width mask every position.</summary>
    private static Output[] Combined(Output[] left, Output[] right)
    {
        bool any = left.Length != right.Length && left.Concat(right).Any(static o => o.Masked);
        return left.Select((o, i) => o with { Masked = any || o.Masked || (i < right.Length && right[i].Masked) }).ToArray();
    }

    // ---- expressions ----

    /// <summary>
    /// Whether the value of <paramref name="root"/> reads a masked column. Throws when an aggregate or window call in it does, in its arguments
    /// or in any of its clauses. Injected security predicates are not part of the user statement and are skipped.
    /// </summary>
    private bool IsMasked(SqlNode root, ImmutableDictionary<string, Output[]> ctes, Scope scope, int aggregateDepth)
    {
        bool masked = false;
        var stack = new Stack<(SqlNode Node, int AggregateDepth)>();
        stack.Push((root, aggregateDepth));
        while (stack.Count > 0)
        {
            Enter();
            var (node, depth) = stack.Pop();
            switch (node)
            {
                case SecurityPredicateExpression:
                    continue;
                case MaskExpression or MaskedAggregateNullExpression:
                    if (depth > 0) throw Violation();
                    masked = true;
                    continue;
                case ColumnReference column:
                    if (ResolveMasked(column, scope) is not { } foundAt) continue;
                    if (foundAt <= depth) throw Violation();
                    masked = true;
                    continue;
                case ExistsExpression exists:
                    masked |= ReturnsMasked(exists.Subquery, ctes, scope, depth);
                    continue;
                case ScalarSubqueryExpression or InSubqueryExpression or QuantifiedComparisonExpression:
                    var (subquery, operand) = node switch
                    {
                        ScalarSubqueryExpression scalar => (scalar.Subquery, null),
                        InSubqueryExpression contained => (contained.Subquery, contained.Operand),
                        _ => (((QuantifiedComparisonExpression)node).Subquery, ((QuantifiedComparisonExpression)node).Left)
                    };
                    if (ReturnsMasked(subquery, ctes, scope, depth))
                    {
                        if (depth > 0) throw Violation();
                        masked = true;
                    }

                    if (operand is not null) stack.Push((operand, depth));
                    continue;
                case FunctionCallExpression call when call.Window is not null || SqlAggregateFunctions.Names.Contains(call.Name.SimpleName):
                    depth = scope.Depth;
                    break;
            }

            foreach (var child in node.EnumerateChildren()) stack.Push((child, depth));
        }

        return masked;
    }

    private bool ReturnsMasked(SelectStatement subquery, ImmutableDictionary<string, Output[]> ctes, Scope scope, int aggregateDepth) =>
        Select(subquery, ctes, scope, aggregateDepth) is { Length: > 0 } outputs && outputs[0].Masked;

    /// <summary>The depth of the block in which <paramref name="column"/> names a masked column, or null when it does not.</summary>
    private static int? ResolveMasked(ColumnReference column, Scope scope)
    {
        string name = column.Name.SimpleName;
        string? qualifier = column.Name.Parts.Count > 1 ? column.Name.Parts[^2].Value : null;
        for (var current = scope; current is not null; current = current.Outer)
        {
            bool reached = false, known = false, unnamed = false, wholeRow = false;
            foreach (var source in current.Sources)
            {
                if (qualifier is null && Same(source.Alias, name)) wholeRow |= source.Outputs.Any(static o => o.Masked);
                if (qualifier is not null && !Same(source.Alias, qualifier)) continue;
                reached = true;
                foreach (var output in source.Outputs)
                {
                    if (output.Name is null) unnamed |= output.Masked;
                    else if (!Same(output.Name, name)) continue;
                    else if (output.Masked) return current.Depth;
                    else known = true;
                }
            }

            if (known) return null;
            // A name no output carries: the database may have given it to an unnamed masked output, or it is the row of a source.
            if (unnamed || wholeRow) return current.Depth;
            if (qualifier is not null && reached) return null;
        }

        if (qualifier is null) return null;
        for (var current = scope; current is not null; current = current.Outer)
        {
            if (current.Sources.Any(s => s.Outputs.Any(o => o.Masked && Same(o.Name, name)))) return current.Depth;
        }

        return null;
    }

    private static bool Same(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
