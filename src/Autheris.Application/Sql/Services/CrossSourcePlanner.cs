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

        var multiReference = MultiReferenceTables(tables);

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

        // 3. Non-equi join / Cartesian product check (INV-12)
        if (!options.AllowNonEquiJoins && metadata.JoinCount > 0)
        {
            if (metadata.JoinColumnReferences == null || metadata.JoinColumnReferences.Count == 0)
            {
                throw new WebSqlPolicyException("Cartesian product / CROSS JOIN across multiple data sources is not permitted.");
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

        RefuseArgumentsPerReference(statement, tables, tableDecisions, multiReference, parameters);

        // 4. Staging names and minimal projections
        var targetToStaging = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var targetToAlias = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var identifierToStaging = new Dictionary<TableIdentifier, string>();
        var identifierToAlias = new Dictionary<TableIdentifier, string>();
        var tableNameCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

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

        var plannedTables = tables.ToList();
        if (keySetPlans is { Count: > 0 })
        {
            var drivingIds = new HashSet<TableIdentifier>(keySetPlans.Select(p => p.DrivingTable.ResolvedIdentifier));
            var drivenIds = new HashSet<TableIdentifier>(keySetPlans.Select(p => p.DrivenTable.ResolvedIdentifier));
            plannedTables.Sort((a, b) =>
            {
                var idA = DecisionKey(a);
                var idB = DecisionKey(b);
                if (drivingIds.Contains(idA) && drivenIds.Contains(idB)) return -1;
                if (drivenIds.Contains(idA) && drivingIds.Contains(idB)) return 1;
                return 0;
            });
        }

        foreach (var t in plannedTables)
        {
            tableNameCounts[t.Target.TableName] = tableNameCounts.GetValueOrDefault(t.Target.TableName) + 1;
        }

        // Short names (schema.table, table) are only usable when exactly one distinct table carries them.
        var shortNameOwners = new Dictionary<string, HashSet<TableIdentifier>>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in plannedTables)
        {
            var id = DecisionKey(t);
            foreach (var name in new[] { id.ToQualifiedName(), id.TableName, t.Target.TableName })
            {
                if (!shortNameOwners.TryGetValue(name, out var owners))
                {
                    shortNameOwners[name] = owners = [];
                }

                owners.Add(id);
            }
        }

        void MapName(Dictionary<string, string> map, string name, string value, bool shortName)
        {
            if (!shortName || shortNameOwners[name].Count == 1)
            {
                map[name] = value;
            }
        }

        // Issue #123: AST Subtree Graph Partitioning
        var partitionResult = SubtreeGraphPartitioner.Partition(
            statement, tables, options.MaxTablesPerSubtree,
            t => !multiReference.Contains(DecisionKey(t)) && SubtreeCompiler.IsPushdownDialect(t) && SubtreeCompiler.IsPushdownEligible(t, RequireDecision(decisions, t)));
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

        // Process Subtrees first
        foreach (var stPlan in subtreePlans)
        {
            string stagingName = $"s{stagingIndex++}";
            stagingNames.Add(stagingName);

            foreach (var m in stPlan.MemberTables)
            {
                var identifier = DecisionKey(m);
                identifierToStaging[identifier] = stagingName;
                MapName(targetToStaging, m.Target.FullName, stagingName, shortName: false);
                MapName(targetToStaging, identifier.ToString(), stagingName, shortName: false);
                MapName(targetToStaging, identifier.ToQualifiedName(), stagingName, shortName: true);
                MapName(targetToStaging, m.Target.TableName, stagingName, shortName: true);

                identifierToAlias[identifier] = stagingName;
                targetToAlias[m.Target.FullName] = stagingName;
                targetToAlias[identifier.ToString()] = stagingName;
                targetToAlias[identifier.ToQualifiedName()] = stagingName;
                targetToAlias[m.Target.TableName] = stagingName;
                if (!string.IsNullOrWhiteSpace(m.Target.Alias))
                {
                    targetToAlias[m.Target.Alias] = stagingName;
                }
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
        Dictionary<ColumnReference, SqlNode>? nonColumnHttpReplacements = null;

        // Process remaining single tables
        foreach (var t in partitionResult.RemainingSingleTables)
        {
            var identifier = DecisionKey(t);
            bool laterReference = multiReference.Contains(identifier) && identifierToStaging.ContainsKey(identifier);
            string stagingName = laterReference ? identifierToStaging[identifier] : $"s{stagingIndex++}";
            if (!laterReference)
            {
                stagingNames.Add(stagingName);
            }

            string? alias = t.Target.Alias;
            if (string.IsNullOrWhiteSpace(alias) && tableNameCounts[t.Target.TableName] == 1)
            {
                alias = t.Target.TableName;
            }

            identifierToStaging[identifier] = stagingName;
            MapName(targetToStaging, t.Target.FullName, stagingName, shortName: false);
            MapName(targetToStaging, identifier.ToString(), stagingName, shortName: false);
            MapName(targetToStaging, identifier.ToQualifiedName(), stagingName, shortName: true);
            MapName(targetToStaging, t.Target.TableName, stagingName, shortName: true);

            if (!string.IsNullOrWhiteSpace(alias))
            {
                identifierToAlias[identifier] = alias;
                MapName(targetToAlias, t.Target.FullName, alias, shortName: false);
                MapName(targetToAlias, identifier.ToString(), alias, shortName: false);
                MapName(targetToAlias, identifier.ToQualifiedName(), alias, shortName: true);
                MapName(targetToAlias, t.Target.TableName, alias, shortName: true);
                if (!string.IsNullOrWhiteSpace(t.Target.Alias))
                {
                    targetToAlias[t.Target.Alias] = alias;
                }
            }

            if (laterReference)
            {
                // shares the staging table of the first reference (its projection covers every reference); only the names are added
                continue;
            }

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
            else if (parameters != null && t.Metadata.Table.DataSourceType == DataSourceType.Sql)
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
                nonColumnHttpReplacements ??= new Dictionary<ColumnReference, SqlNode>(ReferenceEqualityComparer.Instance);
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

        var rewriter = new FederationAstRewriter(targetToStaging, targetToAlias, tables, subtreePlans, nonColumnHttpReplacements);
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
    private static HashSet<TableIdentifier> MultiReferenceTables(IReadOnlyList<ResolvedSourceTable> tables) =>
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

    /// <summary>MISC-04: every required filter column is satisfied by the decision or by <paramref name="clientConstrainedColumns"/>.</summary>
    private static bool RequiredFiltersSatisfied(ResolvedSourceTable t, TableAccessDecision dec, IEnumerable<string>? clientConstrainedColumns)
    {
        foreach (var reqCol in t.Metadata.RequiredFilterColumns)
        {
            if (!Autheris.Application.DataSources.Services.RequiredFilterColumnRule.IsColumnSatisfied(
                    reqCol, t.Metadata, dec, clientConstrainedColumns))
            {
                return false;
            }
        }

        return true;
    }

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
                string.Equals(wildcard, target.FullName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (var (qualifier, column) in references.Columns)
        {
            if (GovernedSqlExecutionService.ReferencesColumn(qualifier, column, colName, target))
            {
                return true;
            }
        }

        return false;
    }

    private sealed class FederationAstRewriter : SqlAstRewriter
    {
        private readonly Dictionary<string, string> _targetToStaging;
        private readonly Dictionary<string, string> _targetToAlias;
        private readonly IReadOnlyList<ResolvedSourceTable> _tables;
        private readonly Stack<HashSet<string>> _cteScopeStack = new();
        private readonly IReadOnlyList<SubtreeExecutionPlan>? _subtrees;
        private readonly IReadOnlyDictionary<ColumnReference, SqlNode>? _nonColumnHttpReplacements;

        public FederationAstRewriter(
            Dictionary<string, string> targetToStaging,
            Dictionary<string, string> targetToAlias,
            IReadOnlyList<ResolvedSourceTable> tables,
            IReadOnlyList<SubtreeExecutionPlan>? subtrees = null,
            IReadOnlyDictionary<ColumnReference, SqlNode>? nonColumnHttpReplacements = null)
        {
            _targetToStaging = targetToStaging;
            _targetToAlias = targetToAlias;
            _tables = tables;
            _subtrees = subtrees;
            _nonColumnHttpReplacements = nonColumnHttpReplacements;
            _cteScopeStack.Push(new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        }

        public override SqlNode VisitJoinedTableSource(JoinedTableSource node)
        {
            if (_subtrees != null && _subtrees.Count > 0)
            {
                foreach (var st in _subtrees)
                {
                    if (MatchesSubtree(node, st))
                    {
                        var stagingName = _targetToStaging[st.MemberTables[0].Target.FullName];
                        return new NamedTableSource(
                            new SqlQualifiedName([new SqlIdentifier(stagingName, false)]),
                            new SqlIdentifier(stagingName, false));
                    }
                }
            }
            return base.VisitJoinedTableSource(node);
        }

        /// <summary>
        /// #327 / a join node is a subtree only when its table sources are exactly the members of the plan. Each source is matched
        /// on its qualified identity (catalog, schema, table) and alias, one member per source, never on the last name part alone: in
        /// <c>((a JOIN r) JOIN b)</c> with <c>a</c> and <c>b</c> both named <c>parity_sales</c> the outer node holds one more source than the
        /// subtree <c>{a, r}</c> and must not be replaced by it.
        /// </summary>
        private static bool MatchesSubtree(TableSource node, SubtreeExecutionPlan plan)
        {
            var sources = new List<NamedTableSource>();
            CollectTableSources(node, sources);
            if (sources.Count == 0 || sources.Count != plan.MemberTables.Count)
            {
                return false;
            }

            var used = new bool[plan.MemberTables.Count];
            foreach (var source in sources)
            {
                bool matched = false;
                for (int i = 0; i < used.Length; i++)
                {
                    if (!used[i] && IsSameTable(source, plan.MemberTables[i].Target))
                    {
                        used[i] = true;
                        matched = true;
                        break;
                    }
                }

                if (!matched)
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsSameTable(NamedTableSource source, TableAccessTarget target)
        {
            var parts = source.Name.Parts;
            if (!string.Equals(parts[^1].Value, target.TableName, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!string.Equals(source.Alias?.Value, target.Alias, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // A qualifier the statement wrote must agree with the resolved target (same name in another schema or source is a different table).
            if (parts.Count >= 2 && !string.IsNullOrEmpty(target.Schema) &&
                !string.Equals(parts[^2].Value, target.Schema, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return parts.Count < 3 || string.IsNullOrEmpty(target.Catalog) ||
                   string.Equals(parts[^3].Value, target.Catalog, StringComparison.OrdinalIgnoreCase);
        }

        private static void CollectTableSources(TableSource source, List<NamedTableSource> sources)
        {
            if (source is NamedTableSource named)
            {
                sources.Add(named);
            }
            else if (source is JoinedTableSource joined)
            {
                CollectTableSources(joined.Left, sources);
                CollectTableSources(joined.Right, sources);
            }
        }

        public override SqlNode VisitSelectStatement(SelectStatement node)
        {
            WithClause? with = node.With;
            bool pushedScope = node.With != null;
            if (pushedScope)
            {
                _cteScopeStack.Push(new HashSet<string>(_cteScopeStack.Peek(), StringComparer.OrdinalIgnoreCase));
            }

            try
            {
                if (node.With != null)
                {
                    var ctes = new List<CommonTableExpression>(node.With.Ctes.Count);
                    bool changed = false;
                    foreach (var cte in node.With.Ctes)
                    {
                        if (node.With.IsRecursive) _cteScopeStack.Peek().Add(cte.Name.Value);
                        var visitedCte = (CommonTableExpression)VisitCommonTableExpression(cte);
                        changed |= !ReferenceEquals(visitedCte, cte);
                        ctes.Add(visitedCte);
                        if (!node.With.IsRecursive) _cteScopeStack.Peek().Add(cte.Name.Value);
                    }

                    if (changed) with = node.With with { Ctes = ctes.AsReadOnly() };
                }

                var body = (QueryBody)Visit(node.Body);
                var orderBy = node.OrderBy != null ? (OrderByClause)Visit(node.OrderBy) : null;
                var pagination = node.Pagination != null ? (PaginationClause)Visit(node.Pagination) : null;

                return with == node.With && body == node.Body && orderBy == node.OrderBy && pagination == node.Pagination
                    ? node
                    : node with { With = with, Body = body, OrderBy = orderBy, Pagination = pagination };
            }
            finally
            {
                if (pushedScope) _cteScopeStack.Pop();
            }
        }

        public override SqlNode VisitNamedTableSource(NamedTableSource node)
        {
            if (node.Name.Parts.Count == 1 && _cteScopeStack.Peek().Contains(node.Name.Parts[0].Value))
            {
                return node;   // reference to a CTE of the query, not to a source table
            }

            var rawName = string.Join(".", node.Name.Parts.Select(p => p.Value));
            string? stagingName = null;

            if (_targetToStaging.TryGetValue(rawName, out var s))
            {
                stagingName = s;
            }
            else
            {
                var lastName = node.Name.Parts[^1].Value;
                if (_targetToStaging.TryGetValue(lastName, out var sLast))
                {
                    stagingName = sLast;
                }
            }

            // ST-27: a name that is neither a resolved table nor a CTE is never guessed (no "s0" fallback).
            if (stagingName == null)
            {
                throw new WebSqlPolicyException($"Table '{rawName}' is not part of the resolved cross-source tables.");
            }

            SqlIdentifier? alias = node.Alias;
            if (alias == null && _targetToAlias.TryGetValue(rawName, out var a))
            {
                alias = new SqlIdentifier(a, false);
            }
            else if (alias == null && _targetToAlias.TryGetValue(node.Name.Parts[^1].Value, out var aLast))
            {
                alias = new SqlIdentifier(aLast, false);
            }

            return new NamedTableSource(
                new SqlQualifiedName([new SqlIdentifier(stagingName, false)]),
                alias);
        }

        public override SqlNode VisitColumnReference(ColumnReference node)
        {
            if (_nonColumnHttpReplacements != null && _nonColumnHttpReplacements.TryGetValue(node, out var httpReplacement))
            {
                return httpReplacement;
            }

            if (node.Name.Parts.Count <= 1)
            {
                return node;
            }

            var colName = node.Name.Parts[^1];
            var qualifierParts = node.Name.Parts.Take(node.Name.Parts.Count - 1).Select(p => p.Value).ToList();
            var rawQualifier = string.Join(".", qualifierParts);

            string? effectiveQualifier = null;
            if (_targetToAlias.TryGetValue(rawQualifier, out var a))
            {
                effectiveQualifier = a;
            }
            else if (_targetToStaging.TryGetValue(rawQualifier, out var s))
            {
                effectiveQualifier = s;
            }
            else if (qualifierParts.Count > 0 && _targetToAlias.TryGetValue(qualifierParts[^1], out var aLast))
            {
                effectiveQualifier = aLast;
            }
            else if (qualifierParts.Count > 0 && _targetToStaging.TryGetValue(qualifierParts[^1], out var sLast))
            {
                effectiveQualifier = sLast;
            }

            if (effectiveQualifier != null)
            {
                return new ColumnReference(new SqlQualifiedName([new SqlIdentifier(effectiveQualifier, false), StagedSubtreeColumn(qualifierParts, rawQualifier, colName)]));
            }

            return node;
        }

        /// <summary>
        /// SQLA-17: a subtree stages a column that two members share as "&lt;alias&gt;_&lt;column&gt;"; a reference to a member's column must name that
        /// staged column. Any other column keeps its name.
        /// </summary>
        private SqlIdentifier StagedSubtreeColumn(List<string> qualifierParts, string rawQualifier, SqlIdentifier column)
        {
            if (_subtrees == null || qualifierParts.Count == 0)
            {
                return column;
            }

            foreach (var st in _subtrees)
            {
                if (st.ProjectedColumns.Contains(column.Value, StringComparer.OrdinalIgnoreCase))
                {
                    continue;   // staged under its own name: not ambiguous
                }

                foreach (var member in st.MemberTables)
                {
                    var memberQualifier = member.Target.Alias ?? member.Target.TableName;
                    bool matches = string.Equals(rawQualifier, member.Target.FullName, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(qualifierParts[^1], memberQualifier, StringComparison.OrdinalIgnoreCase);
                    if (!matches)
                    {
                        continue;
                    }

                    var staged = $"{memberQualifier}_{column.Value}";
                    if (st.ProjectedColumns.Contains(staged, StringComparer.OrdinalIgnoreCase))
                    {
                        return new SqlIdentifier(staged, false);
                    }
                }
            }

            return column;
        }

        public override SqlNode VisitWildcardSelectItem(WildcardSelectItem node)
        {
            if (node.Qualifier == null || node.Qualifier.Parts.Count == 0)
            {
                return node;
            }

            var rawQualifier = string.Join(".", node.Qualifier.Parts.Select(p => p.Value));
            string? effectiveQualifier = null;
            if (_targetToAlias.TryGetValue(rawQualifier, out var a))
            {
                effectiveQualifier = a;
            }
            else if (_targetToStaging.TryGetValue(rawQualifier, out var s))
            {
                effectiveQualifier = s;
            }

            if (effectiveQualifier != null)
            {
                return new WildcardSelectItem(new SqlQualifiedName([new SqlIdentifier(effectiveQualifier, false)]));
            }

            return node;
        }
    }
}
