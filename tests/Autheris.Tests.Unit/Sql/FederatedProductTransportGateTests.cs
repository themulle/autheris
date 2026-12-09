namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Olap;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Connectors;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>A product-only read passes the transport gate on the planner-backed transports; everything else keeps today's denial.</summary>
[Trait("Category", "Security")]
public sealed class FederatedProductTransportGateTests
{
    private const string DenialMessage = "Cross-catalog queries across multiple data sources are not supported in WebSQL.";
    private static readonly TenantId Tenant = new("tenant_test");
    private static readonly TableIdentifier ProductId = ProductSource.ObjectOf(Tenant, "sales", "orders_view");
    private static readonly TableIdentifier ForeignProductId = ProductSource.ObjectOf(new TenantId("tenant_other"), "sales", "orders_view");
    private static readonly string ProductSql = $"SELECT id FROM {ProductId.Domain}.{ProductId.Schema}.{ProductId.TableName}";
    private static readonly string MixedSql = $"SELECT p.id FROM {ProductId.Domain}.{ProductId.Schema}.{ProductId.TableName} p JOIN crm.public.orders o ON o.id = p.id";
    private const string CrossSql = "SELECT o.id, s.id FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.id = s.id";

    private static ClaimsPrincipal Caller() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-FED-1"),
            new Claim("tenant_id", Tenant.Value)
        ], "TestAuth")));

    private static TableMetadata Meta(TableIdentifier id, string sourceName, DataSourceType type) => new()
    {
        Identifier = id,
        Table = new Table { TableName = id.TableName, SchemaName = id.Schema, SourceType = "PostgreSql", DataSourceType = type, SourceName = sourceName, IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "tenant_id", DataType = "varchar" }]
    };

    private static Harness CreateHarness(bool crossSourceEnabled = true, bool denyProducts = false, int crossSourceTimeoutSeconds = 0)
    {
        var tables = new InMemoryTableMetadataRepository(
        [
            Meta(ProductId, ProductSource.Name, DataSourceType.Sql),
            Meta(ForeignProductId, ProductSource.Name, DataSourceType.Sql),
            Meta(new TableIdentifier("crm", "public", "orders"), "crm", DataSourceType.Sql),
            Meta(new TableIdentifier("logistics", "v1", "shipments"), "logistics", DataSourceType.Sql)
        ]);
        var connectors = new InMemoryConnectorRegistry();
        connectors.RegisterConnector("crm", new StubAutherisConnector("crm",
            [new Dictionary<string, object?> { ["id"] = 1, ["tenant_id"] = Tenant.Value }]));
        connectors.RegisterConnector("logistics", new StubAutherisConnector("logistics",
            [new Dictionary<string, object?> { ["id"] = 1, ["tenant_id"] = Tenant.Value }]));

        var gatewayOptions = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["other_default", "crm", "logistics"] },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "other_default",
                CrossSource = new CrossSourceOptions { Enabled = crossSourceEnabled, AllowedTransports = ["WebSql", "Trino"], TimeoutSeconds = crossSourceTimeoutSeconds > 0 ? crossSourceTimeoutSeconds : new CrossSourceOptions().TimeoutSeconds }
            },
            DuckDbOlap = new DuckDbOlapOptions { Enabled = true, MaxMemory = "128MB", MaxTempDirectorySize = "0B" }
        };
        var options = Options.Create(gatewayOptions);
        var auditRepo = new InMemoryAuditLogRepository();
        var quota = new Counter();
        var pdp = new Pdp(denyProducts);
        var staging = new CapturingStaging();
        var duckDb = new DuckDbOlapEngine(gatewayOptions.DuckDbOlap, NullLogger<DuckDbOlapEngine>.Instance);
        var router = new CrossSourceQueryRouter(tables, gatewayOptions.WebSql.CrossSource, gatewayOptions);
        var federated = new FederatedDuckDbExecutionService(
            options, auditRepo, router, new CrossSourcePlanner(FastSqlEngine.Default), staging, duckDb,
            sqlEngine: FastSqlEngine.Default,
            consentResolution: StubConsentResolutionService.AllowUnconstrained(),
            consentRepository: new InMemoryConsentRepository(),
            logger: NullLogger<FederatedDuckDbExecutionService>.Instance,
            costQuota: quota,
            accessDecisionPoint: pdp);
        var governed = GovernedSqlExecutionServiceFactory.Create(
            options: options,
            auditLogRepository: auditRepo,
            executionGuard: GovernedTestSupport.Guard,
            tableRepository: tables,
            connectionFactory: new SpySqlConnectionFactory(),
            sqlEngine: FastSqlEngine.Default,
            policyFactory: GovernedTestSupport.PolicyFactory(tables, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options),
            federatedExecutionService: federated,
            accessDecisionPoint: pdp,
            costQuota: quota);
        return new Harness(governed, federated, quota, staging, auditRepo);
    }

    /// <summary>The outcome of an execute call: the exception type and message, or a success marker.</summary>
    private static async Task<string> ExecuteOutcomeAsync(Harness h, string sql, string? transport, string? dataSource = null)
    {
        try
        {
            await h.Governed.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql, DataSourceName: dataSource, Transport: transport), Caller(), Tenant);
            return "ok";
        }
        catch (Exception ex)
        {
            return ex.GetType().Name + ":" + ex.Message;
        }
    }

    private static async Task<string> ValidateOutcomeAsync(Harness h, string sql, string? transport)
    {
        try
        {
            await h.Governed.ValidateAsync(sql, Caller(), Tenant, dataSourceName: null, parameters: null, transport: transport);
            return "ok";
        }
        catch (Exception ex)
        {
            return ex.GetType().Name + ":" + ex.Message;
        }
    }

    public static TheoryData<string?> ExemptTransports => new()
    {
        SqlTransports.Rest,
        SqlTransports.Mcp,
        SqlTransports.ArrowExport,
        SqlTransports.AsyncJob,
        SqlTransports.SqlEndpoints,
        SqlTransports.Olap,
        SqlTransports.ForIngress(DataSourceTransportFlags.OData),
        SqlTransports.ForIngress(DataSourceTransportFlags.GraphQL)
    };

    [Theory]
    [MemberData(nameof(ExemptTransports))]
    public async Task ProductOnlyRead_DefaultAllowlist_SameOutcomeAsWebSql(string? transport)
    {
        var h = CreateHarness();
        var webSqlExec = await ExecuteOutcomeAsync(h, ProductSql, SqlTransports.WebSql);
        var webSqlValidate = await ValidateOutcomeAsync(h, ProductSql, SqlTransports.WebSql);

        var exec = await ExecuteOutcomeAsync(h, ProductSql, transport);
        var validate = await ValidateOutcomeAsync(h, ProductSql, transport);

        exec.ShouldBe(webSqlExec);
        validate.ShouldBe(webSqlValidate);
        exec.ShouldNotContain(DenialMessage);
        validate.ShouldNotContain(DenialMessage);
    }

    [Theory]
    [InlineData(SqlTransports.WebSql)]
    [InlineData(SqlTransports.Mcp)]
    [InlineData(SqlTransports.ArrowExport)]
    public async Task Issue1762_ShortProductName_SameOutcomeAsFullForm(string transport)
    {
        var h = CreateHarness();

        var full = await ExecuteOutcomeAsync(h, ProductSql, transport);
        var shortName = await ExecuteOutcomeAsync(h, "SELECT id FROM products.sales.orders_view", transport);

        shortName.ShouldBe(full);
        shortName.ShouldNotContain("access denied");
    }

    [Fact]
    public async Task Issue1762_ForeignHashProduct_AnswersLikeUnknownProduct()
    {
        var h = CreateHarness();
        var foreignName = ForeignProductId.ToString();
        var unknownName = ProductSource.ObjectOf(new TenantId("tenant_other"), "sales", "missing_view").ToString();

        var foreign = await ExecuteOutcomeAsync(h, $"SELECT id FROM {foreignName}", SqlTransports.WebSql);
        var unknown = await ExecuteOutcomeAsync(h, $"SELECT id FROM {unknownName}", SqlTransports.WebSql);
        var unknownShort = await ExecuteOutcomeAsync(h, "SELECT id FROM products.sales.missing_view", SqlTransports.WebSql);

        foreign.ShouldNotBe("ok");
        foreign.Replace(foreignName, "<table>", StringComparison.Ordinal)
            .ShouldBe(unknown.Replace(unknownName, "<table>", StringComparison.Ordinal));
        unknownShort.Replace("products.sales.missing_view", "<table>", StringComparison.Ordinal)
            .ShouldBe(unknown.Replace(unknownName, "<table>", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(SqlTransports.Rest)]
    [InlineData(SqlTransports.Mcp)]
    [InlineData(SqlTransports.ArrowExport)]
    [InlineData(SqlTransports.AsyncJob)]
    [InlineData(SqlTransports.SqlEndpoints)]
    [InlineData(SqlTransports.Olap)]
    public async Task MixedProductAndSourceRead_DeniedWithPolicyViolation(string transport)
    {
        var h = CreateHarness();
        var sql = MixedSql;

        (await ExecuteOutcomeAsync(h, sql, transport)).ShouldContain(DenialMessage);
        (await ValidateOutcomeAsync(h, sql, transport)).ShouldContain(DenialMessage);
        h.Quota.AdmitCalls.ShouldBe(0);
    }

    [Theory]
    [InlineData(SqlTransports.Parquet)]
    [InlineData(SqlTransports.ProductLoad)]
    [InlineData("Unknown")]
    public async Task ProductOnlyRead_NonExemptNonListedTransport_Denied(string transport)
    {
        var h = CreateHarness();

        (await ExecuteOutcomeAsync(h, ProductSql, transport)).ShouldContain(DenialMessage);
        (await ValidateOutcomeAsync(h, ProductSql, transport)).ShouldContain(DenialMessage);
    }

    [Theory]
    [InlineData(SqlTransports.WebSql)]
    [InlineData(SqlTransports.Trino)]
    [InlineData(SqlTransports.Rest)]
    [InlineData(SqlTransports.Mcp)]
    [InlineData(SqlTransports.ArrowExport)]
    [InlineData(SqlTransports.AsyncJob)]
    [InlineData(SqlTransports.SqlEndpoints)]
    [InlineData(SqlTransports.Olap)]
    public async Task UngrantedProduct_SameDenialOnEveryTransport(string transport)
    {
        var h = CreateHarness(denyProducts: true);
        var baseline = await ExecuteOutcomeAsync(h, ProductSql, SqlTransports.WebSql);

        var outcome = await ExecuteOutcomeAsync(h, ProductSql, transport);

        outcome.ShouldBe(baseline);
        outcome.ShouldNotBe("ok");
        outcome.ShouldNotContain(DenialMessage);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public async Task BlankTransport_ProductOnlyRead_Denied(string? transport)
    {
        var h = CreateHarness();

        (await ExecuteOutcomeAsync(h, ProductSql, transport)).ShouldContain(DenialMessage);
        (await ValidateOutcomeAsync(h, ProductSql, transport)).ShouldContain(DenialMessage);
    }

    [Theory]
    [InlineData(SqlTransports.Rest)]
    [InlineData(SqlTransports.Mcp)]
    [InlineData(SqlTransports.WebSql)]
    [InlineData(SqlTransports.Trino)]
    [InlineData(SqlTransports.ArrowExport)]
    [InlineData(SqlTransports.AsyncJob)]
    [InlineData(SqlTransports.SqlEndpoints)]
    [InlineData(SqlTransports.Olap)]
    public async Task CrossSourceDisabled_ProductOnlyRead_DeniedOnEveryTransport(string transport)
    {
        var h = CreateHarness(crossSourceEnabled: false);

        (await ExecuteOutcomeAsync(h, ProductSql, transport)).ShouldContain(DenialMessage);
        (await ValidateOutcomeAsync(h, ProductSql, transport)).ShouldContain(DenialMessage);
    }

    [Theory]
    [InlineData(SqlTransports.Rest)]
    [InlineData(SqlTransports.Mcp)]
    [InlineData(SqlTransports.ArrowExport)]
    [InlineData(SqlTransports.AsyncJob)]
    [InlineData(SqlTransports.SqlEndpoints)]
    [InlineData(SqlTransports.Olap)]
    public async Task NonListedTransport_NonProductCrossSource_DeniedBeforeCostAdmission(string transport)
    {
        var h = CreateHarness();

        (await ExecuteOutcomeAsync(h, CrossSql, transport)).ShouldContain(DenialMessage);
        (await ValidateOutcomeAsync(h, CrossSql, transport)).ShouldContain(DenialMessage);
        h.Quota.AdmitCalls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProductOnlyRead_RequestTimeoutTighter_BudgetUsesRequestTimeout()
    {
        var h = CreateHarness(crossSourceTimeoutSeconds: 60);

        await h.Governed.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(ProductSql, Transport: SqlTransports.SqlEndpoints, TimeoutSeconds: 7), Caller(), Tenant);

        h.Staging.Budgets.ShouldHaveSingleItem().TimeoutSeconds.ShouldBe(7);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(500)]
    [InlineData(0)]
    [InlineData(-3)]
    [InlineData(null)]
    public async Task ProductOnlyRead_RequestTimeoutLooserOrZero_BudgetKeepsCrossSourceTimeout(int? requestTimeout)
    {
        var h = CreateHarness(crossSourceTimeoutSeconds: 60);

        await h.Governed.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(ProductSql, Transport: SqlTransports.SqlEndpoints, TimeoutSeconds: requestTimeout), Caller(), Tenant);

        h.Staging.Budgets.ShouldHaveSingleItem().TimeoutSeconds.ShouldBe(60);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProductOnlyRead_ArrowPlannedTableRead_Admitted()
    {
        var h = CreateHarness();

        await h.Governed.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(ProductSql, Transport: SqlTransports.ArrowExport, PlannedTableRead: true), Caller(), Tenant);

        h.Staging.Budgets.ShouldHaveSingleItem();
        h.Quota.AdmitCalls.ShouldBe(0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(SqlTransports.ArrowExport)]
    [InlineData(SqlTransports.AsyncJob)]
    [InlineData(SqlTransports.SqlEndpoints)]
    [InlineData(SqlTransports.Olap)]
    public async Task ExemptRead_AuditCarriesRealTransport(string transport)
    {
        var h = CreateHarness();

        (await ExecuteOutcomeAsync(h, ProductSql, transport)).ShouldBe("ok");

        h.Audit.Entries.ShouldContain(e => e.DetailsJson != null && e.DetailsJson.Contains("\"transport\":\"" + transport + "\""));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProductOnlyRead_SqlEndpoints_EndpointGrantAlsoRequired()
    {
        // the product grant alone is not enough: a denied product object denies the endpoint read, and nothing is staged
        var h = CreateHarness(denyProducts: true);

        (await ExecuteOutcomeAsync(h, ProductSql, SqlTransports.SqlEndpoints)).ShouldNotBe("ok");

        h.Staging.Budgets.ShouldBeEmpty();
    }

    [Fact]
    public async Task ProductOnlyRead_ExemptMcp_StaysCostMetered_RestStaysUnmetered()
    {
        var h = CreateHarness();

        await ExecuteOutcomeAsync(h, ProductSql, SqlTransports.Rest);
        h.Quota.AdmitCalls.ShouldBe(0);

        await ExecuteOutcomeAsync(h, ProductSql, SqlTransports.Mcp);
        h.Quota.AdmitCalls.ShouldBe(1);
    }

    [Fact]
    public async Task ProductOnlyRead_UnqualifiedWithProductsDataSource_ExemptOnRest()
    {
        var h = CreateHarness();
        var sql = $"SELECT id FROM {ProductId.Schema}.{ProductId.TableName}";

        var outcome = await ExecuteOutcomeAsync(h, sql, SqlTransports.Rest, dataSource: ProductSource.Name);

        outcome.ShouldNotContain(DenialMessage);
    }

    [Fact]
    public async Task ProductOnlyRead_UnqualifiedWithDefaultSource_DeniedOnRest()
    {
        var h = CreateHarness();
        var sql = $"SELECT id FROM {ProductId.Schema}.{ProductId.TableName}";

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            h.Federated.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql, Transport: SqlTransports.Rest), Caller(), Tenant));

        ex.Message.ShouldBe(DenialMessage);
    }

    private sealed record Harness(
        GovernedSqlExecutionService Governed, FederatedDuckDbExecutionService Federated, Counter Quota, CapturingStaging Staging, InMemoryAuditLogRepository Audit);

    /// <summary>Records the budget of every staging call and stages one tenant row per requested table.</summary>
    private sealed class CapturingStaging : IFederatedStagingService
    {
        public List<FederationBudget> Budgets { get; } = [];

        public Task<IReadOnlyList<OlapTableSource>> StageAsync(
            IReadOnlyList<StagingTableRequest> tables, ClaimsPrincipal user, TenantId tenantId, FederationBudget budget, CancellationToken ct = default)
        {
            Budgets.Add(budget);
            IReadOnlyList<OlapTableSource> staged = tables
                .Select(t => new OlapTableSource(
                    t.Metadata.Identifier,
                    [new Dictionary<string, object?> { ["id"] = 1, ["tenant_id"] = Tenant.Value }],
                    t.Metadata,
                    t.StagingName))
                .ToList();
            return Task.FromResult(staged);
        }
    }

    private sealed class Counter : IQueryCostQuota
    {
        public int AdmitCalls { get; private set; }

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
        {
            AdmitCalls++;
            return Task.FromResult(new QueryCostAdmission(
                QueryCostOutcome.Admitted, "S-1-5-21-FED-1", ClientQuotaPolicy.ForTier(ClientTier.Standard),
                ReservedCost: request.EstimatedCost, MaxAllowedCost: 2000, RemainingTokens: 9000, RetryAfterSeconds: 0, Scope: "tenant_test"));
        }

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct) =>
            Task.FromResult<CostQuotaResult?>(null);

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class Pdp(bool denyProducts) : IAccessDecisionPoint
    {
        private TableAccessDecision Decide(TableMetadata o) =>
            denyProducts && ProductSource.IsProductSource(o.Identifier.Domain)
                ? TableAccessDecision.Denied(o.Identifier, "no grant")
                : TableAccessDecision.Allowed(o.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(Decide(request.Object));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(objects.Select(Decide).ToList());

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
