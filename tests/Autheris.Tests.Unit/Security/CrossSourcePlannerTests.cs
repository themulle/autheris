namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Olap;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Analysis;
using Xunit;

[Trait("Category", "Security")]
public sealed class CrossSourcePlannerTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata CreateTable(string domain, string table, DataSourceType dsType, IReadOnlyList<string> columns, Dictionary<string, MaskingRule>? masking = null)
    {
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, "public", table),
            Table = new Table
            {
                TableName = table,
                SchemaName = "public",
                SourceType = dsType == DataSourceType.Sql ? "PostgreSql" : "Http",
                DataSourceType = dsType,
                SourceName = domain,
                IsActive = true
            },
            Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList(),
            ColumnMaskingRules = masking ?? new Dictionary<string, MaskingRule>()
        };
    }

    [Fact]
    public void Plan_AssignsDeterministicStagingNames_AndEliminatesCatalogPrefixes()
    {
        var sql = "SELECT o.id, s.tracking FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.shipment_id = s.id";
        var metadata = Engine.Analyze(sql.AsMemory());

        var orderMeta = CreateTable("crm", "orders", DataSourceType.Sql, ["id", "shipment_id", "secret_note"]);
        var shipMeta = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative, ["id", "tracking", "internal_status"]);

        var tOrders = new ResolvedSourceTable(metadata.ReferencedTables[0], orderMeta.Identifier, orderMeta, "crm");
        var tShipments = new ResolvedSourceTable(metadata.ReferencedTables[1], shipMeta.Identifier, shipMeta, "logistics");

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orderMeta.Identifier] = TableAccessDecision.Allowed(orderMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);
        var plan = planner.Plan(sql, metadata, [tOrders, tShipments], decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User);

        plan.StagingNames.ShouldBe(["s0", "s1"]);
        plan.StagingRequests.Count.ShouldBe(2);
        plan.StagingRequests[0].StagingName.ShouldBe("s0");
        plan.StagingRequests[1].StagingName.ShouldBe("s1");

        // Staged projection must be minimal
        plan.StagingRequests[0].Projection.ShouldContain("id");
        plan.StagingRequests[0].Projection.ShouldContain("shipment_id");
        plan.StagingRequests[0].Projection.ShouldNotContain("secret_note"); // unreferenced!

        // DuckDB SQL must reference s0 and s1 with aliases o and s, without crm or logistics catalog names
        plan.GeneratedDuckDbSql.ShouldContain("\"s0\" AS \"o\"");
        plan.GeneratedDuckDbSql.ShouldContain("\"s1\" AS \"s\"");
        plan.GeneratedDuckDbSql.ShouldNotContain("crm.public");
        plan.GeneratedDuckDbSql.ShouldNotContain("logistics.v1");
    }

    [Fact]
    public void FederatedPlan_BindsParameters()
    {
        var sql = "SELECT o.id, s.tracking FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.shipment_id = s.id WHERE o.id = 42 AND s.tracking = 'abc'' OR 1=1 --'";
        var metadata = Engine.Analyze(sql.AsMemory());

        var orderMeta = CreateTable("crm", "orders", DataSourceType.Sql, ["id", "shipment_id"]);
        var shipMeta = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative, ["id", "tracking"]);
        var tOrders = new ResolvedSourceTable(metadata.ReferencedTables[0], orderMeta.Identifier, orderMeta, "crm");
        var tShipments = new ResolvedSourceTable(metadata.ReferencedTables[1], shipMeta.Identifier, shipMeta, "logistics");
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orderMeta.Identifier] = TableAccessDecision.Allowed(orderMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var plan = new CrossSourcePlanner(Engine).Plan(sql, metadata, [tOrders, tShipments], decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User);

        plan.Compiled.Dialect.ShouldBe(TrinoSqlEngine.TargetSqlDialect.DuckDb);
        plan.Compiled.Parameters.Length.ShouldBe(2);
        plan.Compiled.Parameters.Select(p => p.Value).ShouldContain("abc' OR 1=1 --");
        plan.Compiled.Parameters.ShouldAllBe(p => p.Marker.StartsWith('$'));
        plan.GeneratedDuckDbSql.ShouldContain("$1");
        plan.GeneratedDuckDbSql.ShouldNotContain("abc");
        plan.GeneratedDuckDbSql.ShouldNotContain("42");
    }

    [Fact]
    public void Plan_SEC_FILTER_01_Violation_ThrowsWebSqlPolicyException()
    {
        var sql = "SELECT o.id, s.tracking FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.shipment_id = s.id WHERE o.secret_note = 'classified'";
        var metadata = Engine.Analyze(sql.AsMemory());

        var orderMeta = CreateTable("crm", "orders", DataSourceType.Sql, ["id", "shipment_id", "secret_note"],
            new Dictionary<string, MaskingRule> { ["secret_note"] = new MaskingRule { RuleType = "REDACT" } });
        var shipMeta = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative, ["id", "tracking"]);

        var tOrders = new ResolvedSourceTable(metadata.ReferencedTables[0], orderMeta.Identifier, orderMeta, "crm");
        var tShipments = new ResolvedSourceTable(metadata.ReferencedTables[1], shipMeta.Identifier, shipMeta, "logistics");

        var colAccess = new Dictionary<string, ColumnAccessLevel>
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["shipment_id"] = ColumnAccessLevel.Clear,
            ["secret_note"] = ColumnAccessLevel.Mask
        };

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orderMeta.Identifier] = TableAccessDecision.Allowed(orderMeta.Identifier, colAccess, hasUnconstrainedColumnAllow: false),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);

        var ex = Should.Throw<WebSqlPolicyException>(() =>
            planner.Plan(sql, metadata, [tOrders, tShipments], decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User));

        ex.Message.ShouldContain("Security Policy Violation: Column 'secret_note'");
    }

    [Fact]
    public void Plan_SEC_JOIN_01_Violation_ThrowsWebSqlPolicyException()
    {
        var sql = "SELECT o.id, s.tracking FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.secret_note = s.id";
        var metadata = Engine.Analyze(sql.AsMemory());

        var orderMeta = CreateTable("crm", "orders", DataSourceType.Sql, ["id", "secret_note"],
            new Dictionary<string, MaskingRule> { ["secret_note"] = new MaskingRule { RuleType = "REDACT" } });
        var shipMeta = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative, ["id", "tracking"]);

        var tOrders = new ResolvedSourceTable(metadata.ReferencedTables[0], orderMeta.Identifier, orderMeta, "crm");
        var tShipments = new ResolvedSourceTable(metadata.ReferencedTables[1], shipMeta.Identifier, shipMeta, "logistics");

        var colAccess = new Dictionary<string, ColumnAccessLevel>
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["secret_note"] = ColumnAccessLevel.Mask
        };

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orderMeta.Identifier] = TableAccessDecision.Allowed(orderMeta.Identifier, colAccess, hasUnconstrainedColumnAllow: false),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);

        var ex = Should.Throw<WebSqlPolicyException>(() =>
            planner.Plan(sql, metadata, [tOrders, tShipments], decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User));

        ex.Message.ShouldContain("relational JOIN predicate");
    }

    public static TheoryData<string, string> MaskedColumnReferences()
    {
        var cases = new TheoryData<string, string>();
        foreach (var (from, name) in new[]
                 {
                     ("pg.public.sales", "sales"),
                     ("pg.public.sales", "public.sales"),
                     ("pg.public.sales", "pg.public.sales"),
                     ("pg.public.sales", "PUBLIC.Sales"),
                     ("pg.public.sales", "\"public\".\"sales\""),
                     ("pg.public.sales", "pg.public.\"sales\""),
                     ("pg.public.sales s", "s"),
                     ("pg.public.sales s", "\"s\"")
                 })
        {
            foreach (var clause in new[]
                     {
                         "SELECT o.id FROM {0} JOIN ms.public.orders o ON o.id = {1}.id WHERE {1}.status = 'NEW'",
                         "SELECT o.id FROM {0} JOIN ms.public.orders o ON o.id = {1}.status",
                         "SELECT o.id FROM {0}, ms.public.orders o WHERE o.id = {1}.id AND o.id = {1}.status",
                         "SELECT o.id FROM {0} JOIN ms.public.orders o ON o.id = {1}.id GROUP BY o.id HAVING max({1}.status) > 'A'",
                         "SELECT o.id FROM {0} JOIN ms.public.orders o ON o.id = {1}.id ORDER BY {1}.status",
                         "SELECT o.id, {1}.status AS st FROM {0} JOIN ms.public.orders o ON o.id = {1}.id ORDER BY st",
                         "SELECT o.id, row_number() OVER (PARTITION BY {1}.status ORDER BY o.id) AS n FROM {0} JOIN ms.public.orders o ON o.id = {1}.id",
                         "SELECT o.id, row_number() OVER (ORDER BY {1}.status) AS n FROM {0} JOIN ms.public.orders o ON o.id = {1}.id",
                         "SELECT count(*) FILTER (WHERE {1}.status = 'NEW') AS n FROM {0} JOIN ms.public.orders o ON o.id = {1}.id",
                         "SELECT o.id FROM ms.public.orders o WHERE EXISTS (SELECT 1 FROM {0} WHERE {1}.id = o.id AND {1}.status = 'NEW')"
                     })
            {
                cases.Add(string.Format(System.Globalization.CultureInfo.InvariantCulture, clause, from, name), name);
            }
        }

        return cases;
    }

    /// <summary>A masked column is refused in filters, joins, sorting and windows for every way to write the name of its table.</summary>
    [Theory]
    [MemberData(nameof(MaskedColumnReferences))]
    public void Plan_MaskedColumn_IsRefusedForEveryFormOfTheTableName(string sql, string name)
    {
        _ = name;
        Should.Throw<System.Security.SecurityException>(() => PlanWithMaskedSalesStatus(sql))
            .ShouldSatisfyAllConditions(ex => (ex is MaskedAggregationException || ex.Message.Contains("Column 'status'", StringComparison.Ordinal)).ShouldBeTrue(ex.Message));
    }

    [Theory]
    [InlineData("SELECT public.sales.status FROM pg.public.sales JOIN ms.public.orders o ON o.id = public.sales.id WHERE o.status = 'NEW'")]
    [InlineData("SELECT o.id FROM pg.public.sales s JOIN ms.public.orders o ON o.id = s.id ORDER BY o.status")]
    [InlineData("SELECT ms.public.orders.id FROM pg.public.sales s JOIN ms.public.orders ON public.orders.id = s.id WHERE public.orders.status = 'NEW'")]
    public void Plan_MaskedColumn_DoesNotAffectTheSameNameOfAnotherTable(string sql) =>
        PlanWithMaskedSalesStatus(sql).StagingRequests.Count.ShouldBe(2);

    private static CrossSourcePlan PlanWithMaskedSalesStatus(string sql)
    {
        var metadata = Engine.Analyze(sql.AsMemory());
        var tables = metadata.ReferencedTables.Select(target =>
        {
            var table = CreateTable(target.Catalog!, target.TableName, DataSourceType.Sql, ["id", "status"]);
            return new ResolvedSourceTable(target, table.Identifier, table, target.Catalog!);
        }).ToList();
        var decisions = tables.ToDictionary(static t => t.Metadata.Identifier, static t => TableAccessDecision.Allowed(
            t.Metadata.Identifier,
            new Dictionary<string, ColumnAccessLevel>
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["status"] = t.Metadata.Identifier.TableName == "sales" ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear
            },
            hasUnconstrainedColumnAllow: false));
        return new CrossSourcePlanner(Engine).Plan(
            sql, metadata, tables, decisions, new CrossSourceOptions { Enabled = true, AllowNonEquiJoins = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User);
    }

    [Fact]
    public void Plan_CrossJoin_WhenNotAllowed_ThrowsWebSqlPolicyException()
    {
        var sql = "SELECT o.id, s.tracking FROM crm.public.orders o CROSS JOIN logistics.v1.shipments s";
        var metadata = Engine.Analyze(sql.AsMemory());

        var orderMeta = CreateTable("crm", "orders", DataSourceType.Sql, ["id"]);
        var shipMeta = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative, ["tracking"]);

        var tOrders = new ResolvedSourceTable(metadata.ReferencedTables[0], orderMeta.Identifier, orderMeta, "crm");
        var tShipments = new ResolvedSourceTable(metadata.ReferencedTables[1], shipMeta.Identifier, shipMeta, "logistics");

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orderMeta.Identifier] = TableAccessDecision.Allowed(orderMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);

        var ex = Should.Throw<WebSqlPolicyException>(() =>
            planner.Plan(sql, metadata, [tOrders, tShipments], decisions, new CrossSourceOptions { Enabled = true, AllowNonEquiJoins = false }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User));

        ex.Message.ShouldContain("CROSS JOIN");
    }

    [Fact]
    public void Plan_ProhibitedDuckDbFunction_ThrowsWebSqlPolicyException()
    {
        var sql = "SELECT o.id, read_csv('secret.csv') FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.id = s.id";
        var metadata = Engine.Analyze(sql.AsMemory());

        var orderMeta = CreateTable("crm", "orders", DataSourceType.Sql, ["id"]);
        var shipMeta = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative, ["id"]);

        var tOrders = new ResolvedSourceTable(metadata.ReferencedTables[0], orderMeta.Identifier, orderMeta, "crm");
        var tShipments = new ResolvedSourceTable(metadata.ReferencedTables[1], shipMeta.Identifier, shipMeta, "logistics");

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orderMeta.Identifier] = TableAccessDecision.Allowed(orderMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [shipMeta.Identifier] = TableAccessDecision.Allowed(shipMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);

        var ex = Should.Throw<FunctionNotPermittedException>(() =>
            planner.Plan(sql, metadata, [tOrders, tShipments], decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User));

        ex.Message.ShouldContain("read_csv");
    }
    [Fact]
    public void Plan_DecisionMissingForOneTable_ThrowsEnforcementIncomplete_AndProducesNoStagingRequest()
    {
        // ST-3 (SEC-1): a table without its own decision is denied, never read with a default "allowed" decision.
        var sql = "SELECT o.id, s.tracking FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.id = s.id";
        var metadata = Engine.Analyze(sql.AsMemory());

        var orderMeta = CreateTable("crm", "orders", DataSourceType.Sql, ["id"]);
        var shipMeta = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative, ["id", "tracking"]);

        var tOrders = new ResolvedSourceTable(metadata.ReferencedTables[0], orderMeta.Identifier, orderMeta, "crm");
        var tShipments = new ResolvedSourceTable(metadata.ReferencedTables[1], shipMeta.Identifier, shipMeta, "logistics");

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orderMeta.Identifier] = TableAccessDecision.Allowed(orderMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        var planner = new CrossSourcePlanner(Engine);
        CrossSourcePlan? plan = null;

        var ex = Should.Throw<GatewaySecurityException>(() =>
            plan = planner.Plan(sql, metadata, [tOrders, tShipments], decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User));

        ex.ErrorCode.ShouldBe("VF_ENFORCEMENT_INCOMPLETE");
        plan.ShouldBeNull();
    }

    [Fact]
    public void Plan_SameSchemaAndTableInTwoSources_EachStagingRequestCarriesItsOwnDecision()
    {
        // ST-1 (SEC-1): decisions are keyed by the source-qualified name; erp.public.customers must not replace the
        // decision (and its Virtual Filter) of crm_api.public.customers.
        var sql = "SELECT c.id, e.credit FROM crm_api.public.customers c JOIN erp.public.customers e ON c.id = e.id";
        var metadata = Engine.Analyze(sql.AsMemory());

        var crmMeta = CreateTable("crm_api", "customers", DataSourceType.HttpDeclarative, ["id", "status"]);
        var erpMeta = CreateTable("erp", "customers", DataSourceType.Sql, ["id", "credit"]);

        var crmDecision = TableAccessDecision.Allowed(crmMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            .WithMandatoryPredicate("P_vf_customers(id)", ["vf_customers"]);
        var erpDecision = TableAccessDecision.Allowed(erpMeta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

        foreach (var ordered in new[] { (crmMeta, erpMeta), (erpMeta, crmMeta) })
        {
            var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
            {
                [ordered.Item1.Identifier] = ordered.Item1 == crmMeta ? crmDecision : erpDecision,
                [ordered.Item2.Identifier] = ordered.Item2 == crmMeta ? crmDecision : erpDecision
            };

            var plan = new CrossSourcePlanner(Engine).Plan(
                sql,
                metadata,
                [
                    new ResolvedSourceTable(metadata.ReferencedTables[0], crmMeta.Identifier, crmMeta, "crm_api"),
                    new ResolvedSourceTable(metadata.ReferencedTables[1], erpMeta.Identifier, erpMeta, "erp")
                ],
                decisions,
                new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User);

            var crmRequest = plan.StagingRequests.Single(r => r.Metadata.Identifier == crmMeta.Identifier);
            crmRequest.Decision.ShouldBeSameAs(crmDecision);
            crmRequest.Decision.AppliedVirtualFilters.ShouldNotBeNull().Count.ShouldBeGreaterThan(0);
            plan.StagingRequests.Single(r => r.Metadata.Identifier == erpMeta.Identifier).Decision.ShouldBeSameAs(erpDecision);
        }
    }
}
