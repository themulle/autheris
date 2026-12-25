namespace Autheris.Application.Sql.Services;

using Autheris.Application.Sql.Federation;
using System;
using System.Security.Claims;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Olap;
using Autheris.Application.Sql.Federation.Conjuncts;
using Autheris.Application.Sql.Federation.KeySet;
using Autheris.Application.Sql.Federation.Pushdown;
using Autheris.Application.Sql.Federation.Subtrees;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Generators;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;
using Autheris.Application.Sql.Federation.Optimization;
using Autheris.Application.Sql.Federation.Parameters;

public sealed record CrossSourcePlan(
    CompiledSql Compiled,
    IReadOnlyList<StagingTableRequest> StagingRequests,
    IReadOnlyList<string> StagingNames)
{
    /// <summary>The DuckDB text with <c>$n</c> markers; every value is bound through <see cref="Compiled"/>.</summary>
    public string GeneratedDuckDbSql => Compiled.Sql;
}

public interface ICrossSourcePlanner
{
    CrossSourcePlan Plan(
        string rawSql,
        SqlQueryMetadata metadata,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        CrossSourceOptions options,
        ClaimsPrincipal user,
        IReadOnlyDictionary<TableIdentifier, VirtualFilterTablePlan>? virtualFilterPlans = null,
        SqlStatement? statement = null,
        FederatedParameterContract? parameters = null);
}

public sealed class CrossSourcePlanner : ICrossSourcePlanner
{
    private readonly ISqlEngine _sqlEngine;
    private readonly Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? _timeZoneState;

    public CrossSourcePlanner(ISqlEngine sqlEngine, Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? timeZoneState = null)
    {
        _sqlEngine = sqlEngine ?? throw new ArgumentNullException(nameof(sqlEngine));
        _timeZoneState = timeZoneState;   // null = conversion unavailable (fail closed)
    }

    /// <summary>
    ///  (F-GOV-14): the one key of the access decision of a cross-source table: the full, source-qualified
    /// identifier (<c>domain.schema.table</c>, case-insensitive). Never the schema-qualified name, which collides for
    /// tables of different sources.
    /// </summary>
    public static TableIdentifier DecisionKey(ResolvedSourceTable table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return table.Metadata.Identifier;
    }

    /// <summary>The decision of a table; a missing decision denies (fail closed), it is never defaulted to "allowed".</summary>
    public static TableAccessDecision RequireDecision(
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        ResolvedSourceTable table)
    {
        ArgumentNullException.ThrowIfNull(decisions);
        if (decisions.TryGetValue(DecisionKey(table), out var decision) && decision != null)
        {
            return decision;
        }

        throw new GatewaySecurityException(
            $"No access decision exists for table '{DecisionKey(table)}'; the cross-source query is denied.",
            VirtualFilterErrorCodes.EnforcementIncomplete);
    }

    /// <summary>
    /// Plans the staging requests and the DuckDB query. <paramref name="virtualFilterPlans"/> (WI-6) are attached to the
    /// staging request of their table; the user query is never rewritten for Virtual Filters. <paramref name="statement"/>
    /// is the already parsed user statement (parsed here when it is not supplied).
    /// </summary>
    public CrossSourcePlan Plan(
        string rawSql,
        SqlQueryMetadata metadata,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        CrossSourceOptions options,
        ClaimsPrincipal user,
        IReadOnlyDictionary<TableIdentifier, VirtualFilterTablePlan>? virtualFilterPlans = null,
        SqlStatement? statement = null,
        FederatedParameterContract? parameters = null)
    {
        ArgumentNullException.ThrowIfNull(rawSql);
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(tables);
        ArgumentNullException.ThrowIfNull(decisions);
        ArgumentNullException.ThrowIfNull(options);

        // 1. DuckDB Function allowlist check (Phase 3)
        if (metadata.FunctionCalls is { Count: > 0 })
        {
            var allowlist = SqlFunctionAllowlists.DuckDb;
            foreach (var func in metadata.FunctionCalls)
            {
                if (!allowlist.Contains(func))
                {
                    throw FederatedFunctionRefusal.For(metadata, func);
                }
            }
        }

        // 2. Every table has its own decision (fail closed); guardrails 01 (INV-4)
        var tableDecisions = new TableAccessDecision[tables.Count];
        for (int i = 0; i < tables.Count; i++)
        {
            tableDecisions[i] = RequireDecision(decisions, tables[i]);
        }

        var requiredFilterPending = new HashSet<TableIdentifier>();
        for (int i = 0; i < tables.Count; i++)
        {
            GovernedSqlExecutionService.EnforceMaskedColumnGuardrails(tables[i].Target, tables[i].Metadata, tableDecisions[i], metadata);

            var t = tables[i];
            var dec = tableDecisions[i];
            if (!RequiredFiltersSatisfied(t, dec, clientConstrainedColumns: null))
            {
                // PARITY-GAP-017: a pushed column predicate satisfies the rule too; a single staged table is judged again once its pushdown
                // filter exists (below), every other table (subtree member) is rejected right after the partition. Never skipped.
                requiredFilterPending.Add(DecisionKey(t));
            }
        }

        // A Virtual Filter plan for a table that is not part of the query cannot be attached; deny instead of ignoring it.
        if (virtualFilterPlans != null)
        {
            foreach (var planned in virtualFilterPlans.Keys)
            {
                if (!tables.Any(t => DecisionKey(t) == planned))
                {
                    throw new GatewaySecurityException(
                        $"A Virtual Filter plan targets '{planned}', which is not part of the query; the query is denied.",
                        VirtualFilterErrorCodes.EnforcementIncomplete);
                }
            }
        }

        if (statement == null)
        {
            var (tree, _) = _sqlEngine.Parse(rawSql.AsMemory());
            try
            {
                statement = new SqlAstBuilder(new AstBuilderOptions
                {
                    EnforceFunctionPolicy = true,
                    AllowedFunctions = SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.DuckDb)
                }.WithRejectionDetailsExposed()).BuildStatement(tree);
            }
            catch (FunctionNotPermittedException refusal)
            {
                throw FederatedFunctionRefusal.From(refusal);
            }
        }

        var names = FederatedStatementNames.Of(statement);
        if (names.HasNaturalJoin)
        {
            // The join columns are not named, so neither the staged columns nor the access checks could cover them.
            throw new WebSqlStatementShapeException(
                GovernedSqlErrorCodes.ConstructNotSupported,
                "NATURAL JOIN is not supported in a query over several data sources. Name the join columns with ON or USING.");
        }

        // 3. Non-equi join / Cartesian product check (INV-12)
        if (!options.AllowNonEquiJoins && metadata.JoinCount > 0)
        {
            if (metadata.JoinColumnReferences == null || metadata.JoinColumnReferences.Count == 0)
            {
                throw new WebSqlPolicyException("Cartesian product / CROSS JOIN across multiple data sources is not permitted.");
            }
        }

        var multiReference = MultiReferenceTables(tables);
        multiReference.UnionWith(names.ReadMoreThanOnce(tables));
        RefuseArgumentsPerReference(statement, tables, tableDecisions, multiReference, parameters);

        // 4. Staging names and minimal projections
        var identifierToStaging = new Dictionary<TableIdentifier, string>();

        // Issue #122: AST Conjunct Splitting and Single-Table Classification
        Dictionary<TableIdentifier, List<SingleTableConjunct>>? conjunctsByTable = null;
        {
            var conjuncts = SqlConjunctSplitter.Split(statement);
            var classification = SingleTableConjunctClassifier.Classify(conjuncts, tables);
            conjunctsByTable = classification.SingleTableConjuncts
                .GroupBy(c => c.Table)
                .ToDictionary(g => g.Key, g => g.ToList());
        }

        // Issue #124: Dynamic Key-Set Planning & Dependency Ordering
        IReadOnlyList<KeySetJoinPlan>? keySetPlans = null;
        if (tables.Count > 1)
        {
            var decisionDict = new Dictionary<TableIdentifier, TableAccessDecision>();
            for (int idx = 0; idx < tables.Count; idx++)
            {
                decisionDict[DecisionKey(tables[idx])] = tableDecisions[idx];
            }

            keySetPlans = DynamicKeySetPlanner.Plan(
                statement,
                tables,
                decisionDict,
                options,
                conjunctsByTable);
            keySetPlans = keySetPlans.Where(p => !multiReference.Contains(p.DrivenTable.ResolvedIdentifier) && !multiReference.Contains(p.DrivingTable.ResolvedIdentifier)).ToList();
        }

        // A table that is read by the keys of another one is staged after it, whatever their order in the statement.
        var plannedTables = DynamicKeySetPlanner.DrivingTablesFirst(tables, keySetPlans);

        // Issue #123: AST Subtree Graph Partitioning
        var partitionResult = SubtreeGraphPartitioner.Partition(
            statement, plannedTables, options.MaxTablesPerSubtree,
            t => SubtreeCompiler.IsPushdownCandidate(t, RequireDecision(decisions, t), multiReference));
        var subtreePlans = new List<SubtreeExecutionPlan>();

        var singleIds = new HashSet<TableIdentifier>(partitionResult.RemainingSingleTables.Select(DecisionKey));
        if (requiredFilterPending.Any(id => !singleIds.Contains(id)))
        {
            throw RequiredFilterMissing();
        }

        foreach (var st in partitionResult.Subtrees)
        {
            var plan = SubtreeCompiler.Compile(st, decisions, options, _sqlEngine, user);
            subtreePlans.Add(plan);
        }

        // Validate that cross-source joins do not target masked subtree output columns
        if (metadata.JoinColumnReferences != null && metadata.JoinColumnReferences.Count > 0)
        {
            foreach (var stPlan in subtreePlans)
            {
                foreach (var maskedCol in stPlan.MaskedColumns)
                {
                    if (metadata.JoinColumnReferences.Any(jc => string.Equals(jc.ColumnName, maskedCol, StringComparison.OrdinalIgnoreCase)))
                    {
                        throw new WebSqlPolicyException(
                            $"Security Policy Violation: Column '{maskedCol}' in subtree '{stPlan.SubtreeId}' is protected by masking and cannot be used in a relational JOIN predicate across data sources (SEC-FED-19).",
                            GovernedSqlErrorCodes.FilterOnMaskedColumn);
                    }
                }
            }
        }

        var stagingRequests = new List<StagingTableRequest>();
        var stagingNames = new List<string>();
        int stagingIndex = 0;

        // A CTE of the statement would hide a staged table with the same name.
        string NextStagingName()
        {
            string name;
            do
            {
                name = $"s{stagingIndex++}";
            }
            while (names.CteNames.Contains(name));

            return name;
        }

        // Process Subtrees first
        foreach (var stPlan in subtreePlans)
        {
            string stagingName = NextStagingName();
            stagingNames.Add(stagingName);

            foreach (var m in stPlan.MemberTables)
            {
                identifierToStaging[DecisionKey(m)] = stagingName;
            }

            var rootMember = stPlan.MemberTables[0];
            var rootDecision = RequireDecision(decisions, rootMember);

            stagingRequests.Add(new StagingTableRequest(
                Reference: rootMember.Target,
                Metadata: stPlan.SyntheticMetadata,
                Decision: rootDecision,
                StagingName: stagingName,
                Projection: stPlan.ProjectedColumns,
                PushdownFilter: null,
                VirtualFilterPlan: null,
                Subtree: stPlan));
        }

        // PARITY-GAP-018: the staged projection comes from the AST (21..24), never from the text of the select list.
        var statementColumns = StatementColumnReferences.Collect(statement);
        var nonColumnHttpReplacements = new Dictionary<ColumnReference, SqlNode>(ReferenceEqualityComparer.Instance);

        // Process remaining single tables
        foreach (var t in partitionResult.RemainingSingleTables)
        {
            var identifier = DecisionKey(t);
            if (identifierToStaging.ContainsKey(identifier))
            {
                // shares the staging table of the first reference (its projection covers every reference)
                continue;
            }

            string stagingName = NextStagingName();
            stagingNames.Add(stagingName);
            identifierToStaging[identifier] = stagingName;

            // Minimal projection
            var dec = RequireDecision(decisions, t);
            var projectionTargets = multiReference.Contains(identifier)
                ? plannedTables.Where(x => DecisionKey(x) == identifier).Select(static x => x.Target).ToList()
                : [t.Target];
            var projected = StagedProjection(t, dec, projectionTargets, statementColumns, metadata);

            VirtualFilterTablePlan? vfPlan = null;
            virtualFilterPlans?.TryGetValue(identifier, out vfPlan);

            TableFilterClause? pushdownFilter = null;
            PushedParameterAudit? paramAudit = null;
            if (multiReference.Contains(identifier))
            {
                // no pushdown: a filter of one reference must not narrow the rows the other references read
            }
            else if (conjunctsByTable != null &&
                conjunctsByTable.TryGetValue(identifier, out var tableConjuncts))
            {
                var pushableConjuncts = new List<SingleTableConjunct>();
                foreach (var conj in tableConjuncts)
                {
                    var evalResult = PushabilityEvaluator.Evaluate(
                        conj,
                        t.Metadata,
                        dec,
                        t.Metadata.Dialect,
                        vfPlan,
                        options.PredicatePushdown,
                        parameters?.ClientValues);

                    if (evalResult.IsPushable)
                    {
                        pushableConjuncts.Add(conj);
                    }
                }

                if (pushableConjuncts.Count > 0)
                {
                    try
                    {
                        pushdownFilter = Autheris.Application.Sql.Federation.Pushdown.PushedClauseBuilder.Build(pushableConjuncts, t.Metadata, parameters?.ClientValues);
                        pushdownFilter = pushdownFilter with
                        {
                            ConstrainedColumns = Autheris.Application.Sql.Federation.Pushdown.RequiredFilterConstraint.ConstrainedColumns(
                                pushableConjuncts.Select(c => c.Predicate), t.Target, t.Metadata, tables)
                        };
                    }
                    catch (Autheris.Application.Sql.Federation.Pushdown.PushdownRejectedException)
                    {
                        // SQLA-09: an unresolvable parameter means nothing is pushed for this table; DuckDB evaluates the filter after staging.
                        pushdownFilter = null;
                    }
                }
            }
            else if (parameters != null && vfPlan is null && t.Metadata.Table.DataSourceType == DataSourceType.Sql)
            {
                pushdownFilter = Autheris.Application.Sql.Federation.Pushdown.PushedClauseBuilder.BuildPushdown(statement, t.Target, t.Metadata, dec, parameters, plannedTables, out paramAudit);
            }

            if (requiredFilterPending.Contains(identifier) &&
                !RequiredFiltersSatisfied(t, dec, pushdownFilter?.ConstrainedColumns))
            {
                throw RequiredFilterMissing();
            }

            KeySetPlanInfo? keySetPlanInfo = null;
            if (keySetPlans is { Count: > 0 })
            {
                var plan = keySetPlans.FirstOrDefault(p => p.DrivenTable.ResolvedIdentifier == DecisionKey(t));
                if (plan != null && identifierToStaging.TryGetValue(plan.DrivingTable.ResolvedIdentifier, out var drivingStagingName))
                {
                    keySetPlanInfo = new KeySetPlanInfo(
                        drivingStagingName,
                        plan.DrivingTable.ResolvedIdentifier,
                        plan.DrivingKeyColumn,
                        plan.DrivenKeyColumn, plan.BindsHttpArgument);
                }
            }

            var httpPushdown = HttpOperationArgumentPushdownExtractor.Extract(
                statement, t, dec, tables, parameters?.ClientValues);
            if (httpPushdown.OperationArguments is { Count: > 0 })
            {
                foreach (var argName in httpPushdown.OperationArguments.Keys)
                {
                    var matchingCol = t.Metadata.GetColumn(argName);
                    if (matchingCol != null &&
                        dec.GetEffectiveColumnAccess(matchingCol.ColumnName, t.Metadata) == ColumnAccessLevel.Clear)
                    {
                        projected.Add(matchingCol.ColumnName);
                    }
                }
            }

            if (httpPushdown.NonColumnParameterReplacements is { Count: > 0 })
            {
                foreach (var (colNode, replacementNode) in httpPushdown.NonColumnParameterReplacements)
                {
                    nonColumnHttpReplacements[colNode] = replacementNode;
                }
            }

            stagingRequests.Add(new StagingTableRequest(
                t.Target,
                t.Metadata,
                dec,
                stagingName,
                projected.ToList(),
                PushdownFilter: pushdownFilter,
                VirtualFilterPlan: vfPlan,
                ParameterAudit: paramAudit,
                KeySetPlan: keySetPlanInfo,
                HttpOperationArguments: httpPushdown.OperationArguments));
        }

        // 5. AST rewrite to target s0, s1, etc. (the user query is not touched for Virtual Filters)
        // 130 (BC-130-4): the governed compiler does not run for the DuckDB statement, so the time zone calls are validated here, for a supplied and
        // a built statement alike (CTEs, subqueries and set operations are traversed), before the AST is rewritten. A masked or denied column is never a timestamp.
        var timeZoneProof = TimeZoneConversion.ValidateFederated(
            statement,
            _timeZoneState?.IsAvailable(TargetSqlDialect.DuckDb) ?? false,
            (qualifier, column) => IsMaskedOrDenied(qualifier, column, tables, tableDecisions));

        var rewriter = new FederationAstRewriter(identifierToStaging, tables, names, subtreePlans, nonColumnHttpReplacements);
        var rewrittenAst = (SqlStatement)rewriter.Visit(statement);

        if (parameters?.ListShapes is { IsEmpty: false } listShapes)
        {
            rewrittenAst = TrinoSqlEngine.Ast.Visitors.ClientListExpansion.Apply(rewrittenAst, listShapes);
        }

        // every query value is bound ($n); the staged rows are the only data DuckDB sees.
        var compiled = TimeZoneConversion.GenerateFederated(rewrittenAst, timeZoneProof);

        return new CrossSourcePlan(compiled, stagingRequests, stagingNames);
    }

    /// <summary>
    /// Whether a column reference may name a column that the decision masks or denies. A qualifier that belongs to no staged table (a CTE or derived
    /// table alias) is judged by the column name alone, the same fallback the mask guards use for columns they cannot attribute.
    /// </summary>
    private static bool IsMaskedOrDenied(
        string? qualifier,
        string column,
        IReadOnlyList<ResolvedSourceTable> tables,
        TableAccessDecision[] decisions)
    {
        bool qualifierBelongsToATable = qualifier is not null && tables.Any(t => GovernedSqlExecutionService.ReferencesColumn(qualifier, column, column, t.Target));
        for (int i = 0; i < tables.Count; i++)
        {
            foreach (var col in tables[i].Metadata.Columns)
            {
                if (!string.Equals(col.ColumnName, column, StringComparison.OrdinalIgnoreCase)) continue;
                if (decisions[i].GetEffectiveColumnAccess(col.ColumnName, tables[i].Metadata) == ColumnAccessLevel.Clear) continue;
                if (qualifier is null || !qualifierBelongsToATable || GovernedSqlExecutionService.ReferencesColumn(qualifier, column, col.ColumnName, tables[i].Target))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// The columns staged for a table: allowed columns that the statement reads through any of <paramref name="targets"/> (one target per
    /// reference); every allowed column when none is attributed. A Deny column is never staged; a Mask column is staged already masked.
    /// </summary>
    private static HashSet<string> StagedProjection(
        ResolvedSourceTable t,
        TableAccessDecision dec,
        IReadOnlyList<TableAccessTarget> targets,
        StatementColumnReferences statementColumns,
        SqlQueryMetadata metadata)
    {
        var projected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in t.Metadata.Columns)
        {
            if (dec.GetEffectiveColumnAccess(col.ColumnName, t.Metadata) == ColumnAccessLevel.Deny)
                continue;

            if (targets.Any(target =>
                    IsReferenced(statementColumns, col.ColumnName, target) ||
                    (metadata.JoinColumnReferences != null && metadata.JoinColumnReferences.Any(jc => GovernedSqlExecutionService.ReferencesColumn(jc.TableOrAlias, jc.ColumnName, col.ColumnName, target))) ||
                    (metadata.FilterColumnReferences != null && metadata.FilterColumnReferences.Any(fc => GovernedSqlExecutionService.ReferencesColumn(fc.TableOrAlias, fc.ColumnName, col.ColumnName, target))) ||
                    (metadata.WindowColumnReferences != null && metadata.WindowColumnReferences.Any(wc => GovernedSqlExecutionService.ReferencesColumn(wc.TableOrAlias, wc.ColumnName, col.ColumnName, target)))))
            {
                projected.Add(col.ColumnName);
            }
        }

        if (projected.Count == 0)
        {
            foreach (var col in t.Metadata.Columns)
            {
                if (dec.GetEffectiveColumnAccess(col.ColumnName, t.Metadata) != ColumnAccessLevel.Deny)
                    projected.Add(col.ColumnName);
            }
        }

        return projected;
    }

    /// <summary>The identities that the statement reads more than once (self-join, a second reference in a subquery).</summary>
    internal static HashSet<TableIdentifier> MultiReferenceTables(IReadOnlyList<ResolvedSourceTable> tables) =>
        tables.GroupBy(DecisionKey).Where(static g => g.Count() > 1).Select(static g => g.Key).ToHashSet();

    /// <summary>
    /// A multiply referenced table is staged once, whole: filters, key sets and subtree pushdown are decided per reference, so none of them
    /// may be derived from one reference and applied to the others. A table that takes request arguments for any of its references is
    /// refused, because one staged table cannot serve references whose arguments differ.
    /// </summary>
    private static void RefuseArgumentsPerReference(
        SqlStatement statement,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyList<TableAccessDecision> tableDecisions,
        HashSet<TableIdentifier> multiReference,
        FederatedParameterContract? parameters)
    {
        for (int i = 0; i < tables.Count; i++)
        {
            if (!multiReference.Contains(DecisionKey(tables[i])) || !Autheris.Domain.Model.HttpEndpointParameterRules.IsOperationTable(tables[i].Metadata.Table))
            {
                continue;
            }

            var extracted = HttpOperationArgumentPushdownExtractor.Extract(statement, tables[i], tableDecisions[i], tables, parameters?.ClientValues);
            if (extracted.OperationArguments is { Count: > 0 } || extracted.NonColumnParameterReplacements is { Count: > 0 })
            {
                throw new WebSqlPolicyException("A table that takes request arguments cannot be referenced more than once in a federated query.");
            }
        }
    }

    private static TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException RequiredFilterMissing() => new();

    /// <summary>MISC-04: every required filter column and group is satisfied by the decision or by <paramref name="clientConstrainedColumns"/>.</summary>
    private static bool RequiredFiltersSatisfied(ResolvedSourceTable t, TableAccessDecision dec, IEnumerable<string>? clientConstrainedColumns) =>
        Autheris.Application.DataSources.Services.RequiredFilterColumnRule.IsSatisfied(t.Metadata, dec, clientConstrainedColumns);

    /// <summary>
    /// Whether the statement reads <paramref name="colName"/> of <paramref name="target"/>: a qualified reference is attributed through
    /// <c>ReferencesColumn</c> only (a qualifier that names no table stages nothing); an unqualified reference counts for every table that has the
    /// column (an ambiguous one still fails in the final query). A wildcard stages every allowed column; an unclassifiable
    /// node stages every allowed column of every table.
    /// </summary>
    private static bool IsReferenced(StatementColumnReferences references, string colName, TableAccessTarget target)
    {
        if (references.Unclassifiable)
        {
            return true;
        }

        foreach (var wildcard in references.Wildcards)
        {
            if (wildcard is null ||
                string.Equals(wildcard, target.Alias, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(wildcard, target.TableName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(wildcard, target.FullName, StringComparison.OrdinalIgnoreCase) ||
                NamesTable(wildcard, target))
            {
                return true;
            }
        }

        foreach (var (qualifier, column) in references.Columns)
        {
            if (GovernedSqlExecutionService.ReferencesColumn(qualifier, column, colName, target) ||
                (string.Equals(column, colName, StringComparison.OrdinalIgnoreCase) && NamesTable(qualifier, target)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>A shorter form of the full name of the table (<c>schema.table</c> of <c>source.schema.table</c>).</summary>
    private static bool NamesTable(string? qualifier, TableAccessTarget target) =>
        qualifier is not null && target.FullName.EndsWith("." + qualifier, StringComparison.OrdinalIgnoreCase);
}
