namespace Autheris.Tests.Unit.TestDoubles;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Olap;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Federation.Subtrees;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;

/// <summary>
/// The staging request of a pushed-down join, built from the partitioner and the subtree compiler. The planner does not push joins down
/// (<see cref="SubtreeCompiler.PushesDownJoins"/>), so the tests of the subtree compiler and of the subtree read take their request from here.
/// </summary>
internal static class SubtreePlans
{
    public static StagingTableRequest Request(
        ISqlEngine engine,
        string sql,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions)
    {
        var (tree, _) = engine.Parse(sql.AsMemory());
        var statement = new SqlAstBuilder(new AstBuilderOptions
        {
            AllowedFunctions = SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.DuckDb)
        }).BuildStatement(tree);
        var subtree = SubtreeGraphPartitioner.Partition(
            statement,
            tables,
            isPushdownEligible: t => SubtreeCompiler.IsPushdownDialect(t) && SubtreeCompiler.IsPushdownEligible(t, decisions[t.Metadata.Identifier])).Subtrees.Single();
        var plan = SubtreeCompiler.Compile(subtree, decisions, new CrossSourceOptions { Enabled = true }, engine, PlannerTestIdentity.User);
        var root = plan.MemberTables[0];
        return new StagingTableRequest(
            root.Target, plan.SyntheticMetadata, decisions[root.Metadata.Identifier], "s0", plan.ProjectedColumns, Subtree: plan);
    }
}
