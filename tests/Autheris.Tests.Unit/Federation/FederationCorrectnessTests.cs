namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Reflection;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Federation.Conjuncts;
using Autheris.Application.Sql.Federation.Optimization;
using Autheris.Application.Sql.Federation.Parameters;
using Autheris.Application.Sql.Federation.Pushdown;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using Xunit;

using OptimizationClauseBuilder = Autheris.Application.Sql.Federation.Optimization.PushedClauseBuilder;
using PushdownClauseBuilder = Autheris.Application.Sql.Federation.Pushdown.PushedClauseBuilder;

/// <summary>Regression tests covering Issue #993 federation, subtree RLS, parameter binding, pushdown quoting, and CTE scoping correctness.</summary>
public sealed class FederationCorrectnessTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata CreateTable(
        string domain,
        string schema,
        string table,
        DatabaseDialect dialect,
        IReadOnlyList<(string Name, string Type)> columns,
        string? physicalDb = null) => new()
        {
            Identifier = new TableIdentifier(domain, schema, table),
            Table = new Table
            {
                TableName = table,
                SchemaName = schema,
                SourceType = dialect.ToString(),
                DataSourceType = DataSourceType.Sql,
                SourceName = domain,
                PhysicalDatabaseName = physicalDb,
                IsActive = true
            },
            Columns = columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList(),
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        };

    private static TableAccessDecision Unrestricted(TableMetadata meta, string? rls = null, IReadOnlyDictionary<string, object?>? rlsParams = null) =>
        TableAccessDecision.Allowed(
            meta.Identifier,
            meta.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear),
            hasUnconstrainedColumnAllow: true) with
        {
            CombinedRowFilterSql = rls,
            RowFilterParameters = rlsParams
        };

    private static SqlStatement ParseSql(string sql, bool enforceFunctionPolicy = true)
    {
        var (tree, _) = Engine.Parse(sql.AsMemory());
        return new SqlAstBuilder(new AstBuilderOptions
        {
            EnforceFunctionPolicy = enforceFunctionPolicy,
            AllowedFunctions = enforceFunctionPolicy
                ? SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.DuckDb)
                : null
        }).BuildStatement(tree);
    }

    [Fact]
    public void PushedClauseBuilder_ResolvesCatalogCasing_AndDoublesEmbeddedQuotes()
    {
        var meta = CreateTable("crm", "public", "orders", DatabaseDialect.PostgreSql,
            [("Weird\"Col", "varchar"), ("MixedCaseCol", "varchar")]);
        var decision = Unrestricted(meta);

        var stmt = ParseSql("SELECT * FROM crm.public.orders WHERE \"weird\"\"col\" = 'v1' AND mixedcasecol = 'v2'");
        var conjuncts = SqlConjunctSplitter.Split(stmt)
            .Select(c => new SingleTableConjunct(meta.Identifier, c.Expression, ["weird\"col", "mixedcasecol"], c))
            .ToList();

        var fromPushdown = PushdownClauseBuilder.Build(conjuncts, meta);
        fromPushdown.SqlPredicate.ShouldContain("\"Weird\"\"Col\" = @p_pd_0");
        fromPushdown.SqlPredicate.ShouldContain("\"MixedCaseCol\" = @p_pd_1");
        fromPushdown.ReferencedColumns.ShouldBe(["Weird\"Col", "MixedCaseCol"], ignoreOrder: true);

        var contract = FederatedParameterContract.Create(new Dictionary<string, object?>
        {
            ["p1"] = "val1",
            ["p2"] = "val2"
        });
        var candidates = new List<PushedConjunctCandidate>
        {
            new("weird\"col", "=", "p1", IsList: false),
            new("mixedcasecol", "=", "p2", IsList: false)
        };

        var built = PushdownClauseBuilder.BuildClause(meta, decision, candidates, contract, null, out var audit);
        var forwarded = OptimizationClauseBuilder.BuildClause(meta, decision, candidates, contract, null, out _);
        built.ShouldNotBeNull();
        forwarded.ShouldNotBeNull();
        built.SqlPredicate.ShouldBe("\"Weird\"\"Col\" = @p_pd_0_0 AND \"MixedCaseCol\" = @p_pd_1_0");
        forwarded.SqlPredicate.ShouldBe(built.SqlPredicate);
        built.ConstrainedColumns.ShouldBe(["Weird\"Col", "MixedCaseCol"], ignoreOrder: true);
        audit.ShouldNotBeNull();
        audit.ParameterNames.ShouldBe(["p1", "p2"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CrossSourcePlanner_ScopedCteStack_PreventsInnerCteFromSuppressingOuterOrSiblingTables()
    {
        var sql = "SELECT sub.id, o.amount FROM (" +
                  "WITH orders AS (SELECT 1 AS id) SELECT id FROM orders" +
                  ") sub " +
                  "JOIN pg.public.orders o ON sub.id = o.id " +
                  "JOIN ms.dbo.shipments s ON o.id = s.order_id";

        var orders = CreateTable("pg", "public", "orders", DatabaseDialect.PostgreSql, [("id", "int"), ("amount", "int")]);
        var shipments = CreateTable("ms", "dbo", "shipments", DatabaseDialect.SqlServer, [("id", "int"), ("order_id", "int")]);
        var meta = Engine.Analyze(sql.AsMemory());
        var byFullName = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
        {
            ["pg.public.orders"] = orders,
            ["ms.dbo.shipments"] = shipments
        };
        var tables = meta.ReferencedTables.Select(t => new ResolvedSourceTable(t, byFullName[t.FullName].Identifier, byFullName[t.FullName], byFullName[t.FullName].Identifier.Domain)).ToList();
        var decisions = tables.Select(t => t.Metadata).DistinctBy(m => m.Identifier)
            .ToDictionary(m => m.Identifier, m => Unrestricted(m));

        var plan = new CrossSourcePlanner(Engine).Plan(
            sql, meta, tables, decisions, new CrossSourceOptions { Enabled = true }, PlannerTestIdentity.User);

        plan.GeneratedDuckDbSql.ShouldContain("FROM \"orders\"");
        plan.GeneratedDuckDbSql.ShouldContain("\"s0\"");
        plan.GeneratedDuckDbSql.ShouldContain("\"s1\"");

        // Verify simple-named sibling table after closed subquery CTE is rewritten (not masked by leaked CTE scope)
        var siblingSql = "SELECT a.id, o.amount FROM (WITH orders AS (SELECT 1 AS id) SELECT id FROM orders) a JOIN orders o ON a.id = o.id JOIN ms.dbo.shipments s ON o.id = s.order_id";
        var siblingStmt = ParseSql(siblingSql);
        var siblingMeta = Engine.Analyze(siblingSql.AsMemory());
        var siblingTables = new List<ResolvedSourceTable>
        {
            new(siblingMeta.ReferencedTables[0], orders.Identifier, orders, "pg"),
            new(siblingMeta.ReferencedTables[1], shipments.Identifier, shipments, "ms")
        };
        var siblingPlan = new CrossSourcePlanner(Engine).Plan(
            siblingSql, siblingMeta, siblingTables, decisions, new CrossSourceOptions { Enabled = true }, PlannerTestIdentity.User, statement: siblingStmt);

        siblingPlan.GeneratedDuckDbSql.ShouldContain("FROM \"orders\"");
        siblingPlan.GeneratedDuckDbSql.ShouldContain("JOIN \"s0\" AS \"o\"");

        // Recursive CTE self-reference stays unrewritten inside its recursive branch
        var recSql = "WITH RECURSIVE r AS (SELECT id FROM pg.public.orders UNION ALL SELECT id + 1 FROM r WHERE id < 3) " +
                     "SELECT r.id, s.order_id FROM r JOIN ms.dbo.shipments s ON r.id = s.order_id";
        var recMeta = Engine.Analyze(recSql.AsMemory());
        var recTables = new List<ResolvedSourceTable>
        {
            new(recMeta.ReferencedTables[0], orders.Identifier, orders, "pg"),
            new(recMeta.ReferencedTables[1], shipments.Identifier, shipments, "ms")
        };
        var recPlan = new CrossSourcePlanner(Engine).Plan(
            recSql, recMeta, recTables, decisions, new CrossSourceOptions { Enabled = true }, PlannerTestIdentity.User);
        recPlan.GeneratedDuckDbSql.ShouldContain("WITH RECURSIVE \"r\"");
        recPlan.GeneratedDuckDbSql.ShouldContain("FROM \"r\"");
    }
}
