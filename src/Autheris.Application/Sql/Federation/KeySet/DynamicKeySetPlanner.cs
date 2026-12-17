namespace Autheris.Application.Sql.Federation.KeySet;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Federation.Conjuncts;
using Autheris.Application.Sql.Federation.Pushdown;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Result of planning a dynamic key-set pushdown between a driving table and a driven table.
/// </summary>
public sealed record KeySetJoinPlan(
    ResolvedSourceTable DrivingTable,
    ResolvedSourceTable DrivenTable,
    string DrivingKeyColumn,
    string DrivenKeyColumn,
    bool BindsHttpArgument = false)
{
    public TableIdentifier DrivingTableIdentifier => DrivingTable.ResolvedIdentifier;
    public TableIdentifier DrivenTableIdentifier => DrivenTable.ResolvedIdentifier;
}

/// <summary>
/// Dynamic Key-Set Planner & Sizing Heuristics.
/// Detects cross-source equi-joins, determines driving vs driven dependencies using pushed predicates and catalog hints,
/// and guards against non-equi joins and circular dependencies.
/// </summary>
public static class DynamicKeySetPlanner
{
    public static IReadOnlyList<KeySetJoinPlan> Plan(
        SqlStatement? statement,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        CrossSourceOptions options,
        IReadOnlyDictionary<TableIdentifier, List<SingleTableConjunct>>? pushedConjuncts = null)
    {
        ArgumentNullException.ThrowIfNull(tables);
        ArgumentNullException.ThrowIfNull(decisions);
        ArgumentNullException.ThrowIfNull(options);

        if (statement == null || tables.Count < 2)
        {
            return Array.Empty<KeySetJoinPlan>();
        }

        var conjuncts = SqlConjunctSplitter.Split(statement);
        if (conjuncts.Count == 0)
        {
            return Array.Empty<KeySetJoinPlan>();
        }

        // SQLA-11: the preserved side of an outer join must never be the driven (restricted) table. Fail closed when the sides cannot be computed.
        if (statement is not SelectStatement { Body: QuerySpecification querySpec })
        {
            return Array.Empty<KeySetJoinPlan>();
        }

        var sides = OuterJoinSides.Compute(querySpec);

        // Find candidate cross-source equi-join pairs
        var candidateJoins = new List<(ResolvedSourceTable Table1, string Column1, ResolvedSourceTable Table2, string Column2)>();

        foreach (var conjunct in conjuncts)
        {
            // SQLA-11: an equality of an outer-join ON clause is not an inner equi-join: restricting either side by it changes the result.
            if (conjunct.Origin is ConjunctOrigin.LeftOuterJoinOn or ConjunctOrigin.RightOuterJoinOn)
            {
                continue;
            }

            var expr = conjunct.Expression;
            while (expr is ParenthesizedExpression paren)
            {
                expr = paren.Expression;
            }

            if (expr is BinaryExpression { Operator: BinaryOperator.Equal } eq)
            {
                var leftCol = ExtractColumnReference(eq.Left);
                var rightCol = ExtractColumnReference(eq.Right);

                if (leftCol != null && rightCol != null)
                {
                    var (t1, c1) = SingleTableConjunctClassifier.ResolveColumn(leftCol, tables);
                    var (t2, c2) = SingleTableConjunctClassifier.ResolveColumn(rightCol, tables);

                    if (t1 != null && t2 != null && t1 != t2)
                    {
                        bool isCrossSource = !string.Equals(t1.EffectiveDataSource, t2.EffectiveDataSource, StringComparison.OrdinalIgnoreCase) ||
                                             !string.Equals(t1.ResolvedIdentifier.Domain, t2.ResolvedIdentifier.Domain, StringComparison.OrdinalIgnoreCase);

                        if (isCrossSource)
                        {
                            candidateJoins.Add((t1, c1, t2, c2));
                        }
                    }
                }
            }
        }

        if (candidateJoins.Count == 0)
        {
            return Array.Empty<KeySetJoinPlan>();
        }

        // Single-table conjuncts by table if not provided
        var singleConjunctsMap = pushedConjuncts ?? SingleTableConjunctClassifier.Classify(conjuncts, tables)
            .SingleTableConjuncts
            .GroupBy(c => c.Table)
            .ToDictionary(g => g.Key, g => g.ToList());

        var resolvedPlans = new List<KeySetJoinPlan>();
        var drivenTables = new HashSet<TableIdentifier>();

        foreach (var (t1, c1, t2, c2) in candidateJoins)
        {
            var plan = TryPlanCandidate(t1, c1, t2, c2, singleConjunctsMap, decisions, options, sides);

            // Prevent multiple driving sides for the same driven table
            if (plan != null && drivenTables.Add(plan.DrivenTableIdentifier))
            {
                resolvedPlans.Add(plan);
            }
        }

        // #1924: an HTTP binding needs the driving rows before its first request, so its driving table must not be driven itself.
        resolvedPlans.RemoveAll(p => p.BindsHttpArgument && drivenTables.Contains(p.DrivingTableIdentifier));

        // Circular Dependency Guard
        if (HasCircularDependency(resolvedPlans))
        {
            return Array.Empty<KeySetJoinPlan>();
        }

        return resolvedPlans;
    }

    /// <summary>
    /// Decides driving and driven side of one cross-source equi-join and checks the governance rules, or returns null. A side whose join
    /// column is an operation argument of a declarative HTTP table is driven by the other side (#1924): it cannot be read without it.
    /// </summary>
    private static KeySetJoinPlan? TryPlanCandidate(
        ResolvedSourceTable t1,
        string c1,
        ResolvedSourceTable t2,
        string c2,
        IReadOnlyDictionary<TableIdentifier, List<SingleTableConjunct>> singleConjunctsMap,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        CrossSourceOptions options,
        OuterJoinSides sides)
    {
        bool t1Bindable = IsUnboundHttpArgument(t1, c1, singleConjunctsMap);
        bool t2Bindable = IsUnboundHttpArgument(t2, c2, singleConjunctsMap);
        bool? t1Drives = t1Bindable != t2Bindable ? t2Bindable : ChooseBySizing(t1, t2, singleConjunctsMap, decisions, options);
        if (t1Drives is null)
        {
            return null;
        }

        var (driving, drivingCol, driven, drivenCol) = t1Drives.Value ? (t1, c1, t2, c2) : (t2, c2, t1, c1);
        bool bindsHttp = driven.Metadata.Table.DataSourceType == DataSourceType.HttpDeclarative;

        // Driven table must be a SQL data source, or an HTTP table whose join column is an operation argument (#1924)
        if (bindsHttp ? !HttpKeyBinding.IsBindable(driven.Metadata, drivenCol) : driven.Metadata.Table.DataSourceType != DataSourceType.Sql)
        {
            return null;
        }

        // SQLA-11: a table that an outer join preserves needs all of its rows; an unidentifiable table is treated as preserved.
        var drivenLeaf = sides.FindLeaf(driven.Target);
        if (drivenLeaf is null || sides.IsPreserved(drivenLeaf))
        {
            return null;
        }

        // Check join keys clear (an HTTP binding fails closed without both decisions)
        bool haveDecisions = decisions.TryGetValue(driving.ResolvedIdentifier, out var drivingDec) &
                             decisions.TryGetValue(driven.ResolvedIdentifier, out var drivenDec);
        if (bindsHttp
                ? !haveDecisions || !KeySetGovernanceGuard.IsHttpKeyBindingClear(driving.Metadata, drivingDec!, drivingCol, driven.Metadata, drivenDec!, drivenCol)
                : haveDecisions && !KeySetGovernanceGuard.AreJoinKeysClear(driving.Metadata, drivingDec!, drivingCol, driven.Metadata, drivenDec!, drivenCol))
        {
            return null;
        }

        return new KeySetJoinPlan(driving, driven, drivingCol, drivenCol, bindsHttp);
    }

    /// <summary>
    /// An operation argument of an HTTP table that no single-table predicate constrains (a literal or bound equality already supplies it,
    /// and the table may then drive as before).
    /// </summary>
    private static bool IsUnboundHttpArgument(
        ResolvedSourceTable table,
        string column,
        IReadOnlyDictionary<TableIdentifier, List<SingleTableConjunct>> singleConjunctsMap) =>
        HttpKeyBinding.IsBindable(table.Metadata, column) &&
        !(singleConjunctsMap.TryGetValue(table.ResolvedIdentifier, out var conjuncts) &&
          conjuncts.Exists(c => c.Columns.Any(col => string.Equals(col, column, StringComparison.OrdinalIgnoreCase))));

    /// <summary>
    /// Sizing Heuristic (Decision D-1): true when <paramref name="t1"/> drives, false when <paramref name="t2"/> drives, null when undecided.
    /// 1. Selective Single-Table Filter (#122): a table with pushable predicates drives an unfiltered one.
    /// 2. Catalog Cardinality Hints (expected_rows): A drives when A.expected_rows * 10 &lt;= B.expected_rows.
    /// </summary>
    private static bool? ChooseBySizing(
        ResolvedSourceTable t1,
        ResolvedSourceTable t2,
        IReadOnlyDictionary<TableIdentifier, List<SingleTableConjunct>> singleConjunctsMap,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        CrossSourceOptions options)
    {
        bool t1HasFilters = HasPushableFilters(t1, singleConjunctsMap, decisions, options);
        bool t2HasFilters = HasPushableFilters(t2, singleConjunctsMap, decisions, options);
        if (t1HasFilters != t2HasFilters)
        {
            return t1HasFilters;
        }

        var rows1 = t1.Metadata.EffectiveExpectedRows;
        var rows2 = t2.Metadata.EffectiveExpectedRows;
        if (rows1.HasValue && rows2.HasValue)
        {
            if (rows1.Value * 10 <= rows2.Value)
            {
                return true;
            }

            if (rows2.Value * 10 <= rows1.Value)
            {
                return false;
            }
        }

        return null;
    }

    public static KeySetJoinPlan? PlanSingle(
        SqlStatement? statement,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        CrossSourceOptions options,
        IReadOnlyDictionary<TableIdentifier, List<SingleTableConjunct>>? pushedConjuncts = null)
    {
        return Plan(statement, tables, decisions, options, pushedConjuncts).FirstOrDefault();
    }

    private static bool HasPushableFilters(
        ResolvedSourceTable table,
        IReadOnlyDictionary<TableIdentifier, List<SingleTableConjunct>> singleConjunctsMap,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        CrossSourceOptions options)
    {
        if (!singleConjunctsMap.TryGetValue(table.ResolvedIdentifier, out var conjuncts) || conjuncts.Count == 0)
        {
            return false;
        }

        if (!decisions.TryGetValue(table.ResolvedIdentifier, out var decision))
        {
            return false;
        }

        foreach (var c in conjuncts)
        {
            var eval = PushabilityEvaluator.Evaluate(
                c,
                table.Metadata,
                decision,
                table.Metadata.Dialect,
                null,
                options.PredicatePushdown);

            if (eval.IsPushable)
            {
                return true;
            }
        }

        return false;
    }

    private static ColumnReference? ExtractColumnReference(Expression expr)
    {
        while (expr is ParenthesizedExpression paren)
        {
            expr = paren.Expression;
        }

        return expr as ColumnReference;
    }

    private static bool HasCircularDependency(IReadOnlyList<KeySetJoinPlan> plans)
    {
        if (plans.Count <= 1) return false;

        var graph = new Dictionary<TableIdentifier, HashSet<TableIdentifier>>();
        foreach (var p in plans)
        {
            if (!graph.TryGetValue(p.DrivingTableIdentifier, out var targets))
            {
                targets = new HashSet<TableIdentifier>();
                graph[p.DrivingTableIdentifier] = targets;
            }
            targets.Add(p.DrivenTableIdentifier);
        }

        var visited = new HashSet<TableIdentifier>();
        var stack = new HashSet<TableIdentifier>();

        bool Dfs(TableIdentifier node)
        {
            visited.Add(node);
            stack.Add(node);

            if (graph.TryGetValue(node, out var neighbors))
            {
                foreach (var neighbor in neighbors)
                {
                    if (!visited.Contains(neighbor) && Dfs(neighbor))
                    {
                        return true;
                    }
                    if (stack.Contains(neighbor))
                    {
                        return true;
                    }
                }
            }

            stack.Remove(node);
            return false;
        }

        foreach (var node in graph.Keys)
        {
            if (!visited.Contains(node) && Dfs(node))
            {
                return true;
            }
        }

        return false;
    }
}
