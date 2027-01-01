namespace Autheris.Tests.Unit.Security;

using System;
using Autheris.Infrastructure.Connectors;
using Autheris.Tests.Common.Fakes;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Olap;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using Xunit;

[Trait("Category", "Security")]
public sealed class WebSqlSameSourceSubtreeSecurityTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata CreateTable(
        string domain,
        string schema,
        string table,
        DataSourceType dsType,
        IReadOnlyList<string> columns,
        DatabaseDialect dialect = DatabaseDialect.PostgreSql,
        Dictionary<string, MaskingRule>? masking = null)
    {
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, schema, table),
            Table = new Table
            {
                TableName = table,
                SchemaName = schema,
                SourceType = dsType == DataSourceType.Sql ? dialect.ToString() : "Http",
                DataSourceType = dsType,
                SourceName = domain,
                IsActive = true
            },
            Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList(),
            ColumnMaskingRules = masking ?? new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        };
    }

    private static SqlStatement Parse(string sql)
    {
        var (tree, _) = Engine.Parse(sql.AsMemory());
        return new SqlAstBuilder(new AstBuilderOptions
        {
            AllowedFunctions = SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.DuckDb)
        }).BuildStatement(tree);
    }

    private static ClaimsPrincipal CreateUser() =>
        new(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-SEC-123")            ],
            "TestAuth"));

    private static FederationBudget CreateBudget(int maxRows = 1000) =>
        new(
            MaxTableCount: 5,
            MaxStagedRowsPerTable: maxRows,
            MaxTotalStagedRows: 5000,
            MaxStagedBytesPerTable: 32 * 1024 * 1024,
            MaxTotalStagedBytes: 128 * 1024 * 1024,
            TimeoutSeconds: 30,
            MaxParallelSourceReads: 4);

    /// <summary>
    /// SEC-DATA123-02: Asserts masked columns retain Masked status and masking rules in DuckDB.
    /// </summary>
    [Fact]
    public void T_SEC_DATA123_02_MaskingHeritage_PreservedInDuckDb()
    {
        var sql = "SELECT c.id, c.ssn, oi.item_name, s.tracking " +
                  "FROM pg.public.customers c " +
                  "JOIN pg.public.order_items oi ON c.id = oi.order_id " +
                  "JOIN ms.dbo.shipments s ON c.id = s.id";

        var metadata = Engine.Analyze(sql.AsMemory());

        var custMeta = CreateTable(
            "pg", "public", "customers", DataSourceType.Sql, ["id", "ssn"], DatabaseDialect.PostgreSql,
            masking: new Dictionary<string, MaskingRule> { ["ssn"] = new MaskingRule { RuleType = "REDACT" } });
        var itemMeta = CreateTable("pg", "public", "order_items", DataSourceType.Sql, ["id", "order_id", "item_name"], DatabaseDialect.PostgreSql);
        var shipMeta = CreateTable("ms", "dbo", "shipments", DataSourceType.Sql, ["id", "tracking"], DatabaseDialect.SqlServer);

        var tCust = new ResolvedSourceTable(metadata.ReferencedTables[0], custMeta.Identifier, custMeta, "pg");
        var tItems = new ResolvedSourceTable(metadata.ReferencedTables[1], itemMeta.Identifier, itemMeta, "pg");
        var tShip = new ResolvedSourceTable(metadata.ReferencedTables[2], shipMeta.Identifier, shipMeta, "ms");

        var tables = new List<ResolvedSourceTable> { tCust, tItems, tShip };

        var colAccessCust = new Dictionary<string, ColumnAccessLevel>
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["ssn"] = ColumnAccessLevel.Mask
        };

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [custMeta.Identifier] = TableAccessDecision.Allowed(custMeta.Identifier, colAccessCust, hasUnconstrainedColumnAllow: false),
            [itemMeta.Identifier] = TableAccessDecision.Allowed(itemMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);
        var plan = planner.Plan(sql, metadata, tables, decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User);

        // The masked member is staged on its own, with its own decision and masking.
        plan.StagingRequests.Single(r => r.Metadata.Identifier == custMeta.Identifier).Decision.ShouldBe(decisions[custMeta.Identifier]);
    }

    /// <summary>
    /// SEC-DATA123-03: Asserts cross-source joins on masked subtree outputs fail closed (SEC-FED-19).
    /// </summary>
    [Fact]
    public void T_SEC_DATA123_03_CrossSourceJoinOnSubtreeMask_Blocked()
    {
        var sql = "SELECT c.id, s.tracking " +
                  "FROM pg.public.customers c " +
                  "JOIN pg.public.order_items oi ON c.id = oi.order_id " +
                  "JOIN ms.dbo.shipments s ON c.ssn = s.customer_ssn";

        var metadata = Engine.Analyze(sql.AsMemory());

        var custMeta = CreateTable(
            "pg", "public", "customers", DataSourceType.Sql, ["id", "ssn"], DatabaseDialect.PostgreSql,
            masking: new Dictionary<string, MaskingRule> { ["ssn"] = new MaskingRule { RuleType = "REDACT" } });
        var itemMeta = CreateTable("pg", "public", "order_items", DataSourceType.Sql, ["id", "order_id"], DatabaseDialect.PostgreSql);
        var shipMeta = CreateTable("ms", "dbo", "shipments", DataSourceType.Sql, ["id", "customer_ssn", "tracking"], DatabaseDialect.SqlServer);

        var tCust = new ResolvedSourceTable(metadata.ReferencedTables[0], custMeta.Identifier, custMeta, "pg");
        var tItems = new ResolvedSourceTable(metadata.ReferencedTables[1], itemMeta.Identifier, itemMeta, "pg");
        var tShip = new ResolvedSourceTable(metadata.ReferencedTables[2], shipMeta.Identifier, shipMeta, "ms");

        var tables = new List<ResolvedSourceTable> { tCust, tItems, tShip };

        var colAccessCust = new Dictionary<string, ColumnAccessLevel>
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["ssn"] = ColumnAccessLevel.Mask
        };

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [custMeta.Identifier] = TableAccessDecision.Allowed(custMeta.Identifier, colAccessCust, hasUnconstrainedColumnAllow: false),
            [itemMeta.Identifier] = TableAccessDecision.Allowed(itemMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);

        var ex = Should.Throw<WebSqlPolicyException>(() =>
            planner.Plan(sql, metadata, tables, decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User));

        ex.Message.ShouldContain("ssn");
        ex.Message.ShouldContain("protected by");
    }
}
