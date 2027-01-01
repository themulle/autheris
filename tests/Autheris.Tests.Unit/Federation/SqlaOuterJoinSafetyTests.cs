namespace Autheris.Tests.Unit.Federation;

using System;
using TrinoSqlEngine.Analysis;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Federation.Conjuncts;
using Autheris.Application.Sql.Federation.KeySet;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using Xunit;

/// <summary>SQLA-11: the key-set planner never restricts the preserved side of an outer join.</summary>
[Trait("Category", "Security")]
public sealed class SqlaOuterJoinSafetyTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata CreateTable(string domain, string table, IReadOnlyList<string> columns) => new()
    {
        Identifier = new TableIdentifier(domain, "public", table),
        Table = new Table
        {
            TableName = table,
            SchemaName = "public",
            SourceType = DatabaseDialect.PostgreSql.ToString(),
            DataSourceType = DataSourceType.Sql,
            SourceName = domain,
            IsActive = true
        },
        Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
    };

    private static SqlStatement Parse(string sql)
    {
        var (tree, _) = Engine.Parse(sql.AsMemory());
        return new SqlAstBuilder(new AstBuilderOptions
        {
            EnforceFunctionPolicy = true,
            AllowedFunctions = SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.DuckDb)
        }).BuildStatement(tree);
    }

    private static IReadOnlyList<KeySetJoinPlan> KeySet(string sql)
    {
        var customers = CreateTable("crm", "customers", ["id", "status"]);
        var orders = CreateTable("erp", "orders", ["id", "customer_id", "total"]);
        var stmt = Parse(sql);
        var resolvedCustomers = new ResolvedSourceTable(new TableAccessTarget("crm", "public", "customers", "c", "crm.public.customers"), customers.Identifier, customers, "crm");
        var resolvedOrders = new ResolvedSourceTable(new TableAccessTarget("erp", "public", "orders", "o", "erp.public.orders"), orders.Identifier, orders, "erp");
        var tables = new[] { resolvedCustomers, resolvedOrders };
        var decisions = tables.ToDictionary(t => t.ResolvedIdentifier, t => TableAccessDecision.Allowed(
            t.Metadata.Identifier, t.Metadata.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear), hasUnconstrainedColumnAllow: true));
        return DynamicKeySetPlanner.Plan(stmt, tables, decisions, new CrossSourceOptions { DynamicKeySet = new DynamicKeySetOptions() });
    }

    // ---- SQLA-11 ----

    [Fact]
    public void KeySet_InnerJoin_Unchanged() =>
        KeySet("SELECT * FROM crm.public.customers c JOIN erp.public.orders o ON c.id = o.customer_id WHERE c.status = 'ACTIVE'").Count.ShouldBe(1);

    [Fact]
    public void KeySet_OuterJoinOnConjunct_NotCandidate() =>
        KeySet("SELECT * FROM crm.public.customers c LEFT JOIN erp.public.orders o ON c.id = o.customer_id WHERE c.status = 'ACTIVE'").ShouldBeEmpty();

    [Fact]
    public void KeySet_LeftJoinPreservedSide_NeverDriven() =>
        KeySet("SELECT * FROM crm.public.customers c LEFT JOIN erp.public.orders o ON c.id = o.customer_id WHERE o.customer_id = c.id AND o.total > 5").ShouldBeEmpty();

    [Fact]
    public void KeySet_FullOuterJoin_NoPlan() =>
        KeySet("SELECT * FROM crm.public.customers c FULL JOIN erp.public.orders o ON c.id = o.customer_id WHERE c.status = 'ACTIVE'").ShouldBeEmpty();
}
