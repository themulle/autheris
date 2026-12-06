using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Common.Quota;
using Autheris.Application.Products;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.State.Caching.TableCache;
using Autheris.Domain.Options.TableCache;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.VirtualFilters.Federation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;
using static Autheris.Tests.Unit.Products.ProductDefinerTests;
using static Autheris.Tests.Unit.VirtualFilters.Federation.FederatedVfPipelineHarness;

namespace Autheris.Tests.Unit.Products;

/// <summary>
/// The product definer load is exempt from the interactive statement-cost gate and the per-principal cost quota, by definer identity only.
/// Every other bound of the federation pipeline stays, and caller requests stay metered.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProductDefinerCostAdmissionTests
{
    private static FederatedServiceHarness.Pipeline Metered(OverCostQuota quota, int? maxStagedRowsPerTable = null) =>
        FederatedServiceHarness.Build(
            [
                (Customers, new StubTableConnector("crm", [Row(("id", "1"), ("name", "Alpha")), Row(("id", "2"), ("name", "Beta")), Row(("id", "3"), ("name", "Gamma"))])),
                (Orders, new StubTableConnector("erp", [Row(("id", "1"), ("total", "10")), Row(("id", "2"), ("total", "20")), Row(("id", "3"), ("total", "30"))]))
            ],
            consents: NSubstitute.Substitute.For<Autheris.Application.Common.Interfaces.IConsentRepository>(),
            maxStagedRowsPerTable: maxStagedRowsPerTable,
            costQuota: quota,
            allowedTransports: [SqlTransports.WebSql, SqlTransports.Trino, SqlTransports.Mcp, SqlTransports.Parquet]);

    private static ProductDefiner Definer(string sql) => new(Product(sql), ProductLimits.Default);

    [Fact]
    public async Task DefinerLoad_DefaultLimits_SkipsCostAdmissionAndQuota()
    {
        var quota = new OverCostQuota();
        var pipeline = Metered(quota);

        var result = await ((IProductDefinerExecutor)pipeline.Service).ExecuteAsync(Definer(Join), Request(Join), default);

        quota.AdmitCalls.ShouldBe(0);
        quota.SettleCalls.ShouldBe(0);
        result.Rows.Count.ShouldBe(3);
    }

    [Fact]
    public async Task DefinerLoad_RowLimitStaysAtMostHardMaxRows()
    {
        var capture = new CapturingExecutor();
        var services = new ServiceCollection();
        services.AddScoped<IProductDefinerExecutor>(_ => capture);
        var runner = new FederationProductQueryRunner(services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>());

        foreach (var limits in new[] { ProductLimits.Default, new ProductLimits(MaxRows: long.MaxValue - 1) })
        {
            await runner.RunAsync(new ProductDefiner(Product(Join), limits), default);

            capture.Last.ShouldNotBeNull();
            capture.Last.RowLimit.ShouldNotBeNull();
            capture.Last.RowLimit.MaxAllowedRows.ShouldBeLessThanOrEqualTo(SqlRowLimit.HardMaxRows);
            capture.Last.Transport.ShouldBe(SqlTransports.ProductLoad);
        }
    }

    [Fact]
    public async Task DefinerLoad_SourceAdmissionStillApplies()
    {
        var quota = new OverCostQuota();
        var limited = Metered(quota, maxStagedRowsPerTable: 1);
        await Should.ThrowAsync<Exception>(() => ((IProductDefinerExecutor)limited.Service).ExecuteAsync(Definer(Join), Request(Join), default));

        const string Unknown = "SELECT c.id FROM crm.public.secrets c JOIN erp.public.orders o ON c.id = o.id";
        var pipeline = Metered(quota);
        await Should.ThrowAsync<Exception>(() => ((IProductDefinerExecutor)pipeline.Service).ExecuteAsync(Definer(Unknown), Request(Unknown), default));
        quota.AdmitCalls.ShouldBe(0);
    }

    [Fact]
    public async Task DefinerLoad_SqlDiffersFromDefinition_Rejected()
    {
        var quota = new OverCostQuota();
        var pipeline = Metered(quota);
        var other = "SELECT c.id FROM crm.public.customers c";

        await Should.ThrowAsync<WebSqlPolicyException>(() => ((IProductDefinerExecutor)pipeline.Service).ExecuteAsync(Definer(Join), Request(other), default));
        await Should.ThrowAsync<WebSqlPolicyException>(() => ((IProductDefinerExecutor)pipeline.Service).ExecuteAsync(Definer(Join), Request(Join, SqlTransports.WebSql), default));
        quota.AdmitCalls.ShouldBe(0);
    }

    [Fact]
    public async Task DefinerLoad_StillWritesProductLoadedAudit_WithoutValues()
    {
        var quota = new OverCostQuota();
        var pipeline = Metered(quota);
        var services = new ServiceCollection();
        services.AddScoped<IProductDefinerExecutor>(_ => (IProductDefinerExecutor)pipeline.Service);
        var runner = new FederationProductQueryRunner(services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>());

        var harness = new ProductHarness();
        var admin = harness.Caller(ProductHarness.Admin, admin: true);
        harness.Owned[ProductHarness.Admin.Value] = [];
        var created = await harness.Service.PutAsync(new ProductPutRequest(admin, "sales", "orders_view", DataProductKind.View, Join, ProductHarness.Bob));
        var loader = new ProductLoadService(harness.Store, runner, new RecordingCacheStore(), new TableCacheCatalog(), ProductHarness.LeasingCluster(), harness.Audit,
            new FakeTimeProvider(new DateTimeOffset(2026, 11, 18, 10, 0, 0, TimeSpan.Zero)));

        await loader.LoadAsync(created with { Tenant = ProductHarness.Tenant });

        var loaded = harness.Audit.Entries.Where(e => e.EventType == Autheris.Domain.Audit.AuditEventTypes.ProductLoaded).ShouldHaveSingleItem();
        using var doc = JsonDocument.Parse(loaded.DetailsJson!);
        var detail = doc.RootElement.GetProperty("detail");
        detail.EnumerateObject().Select(p => p.Name).ShouldBe(["rows"]);
        loaded.DetailsJson.ShouldNotContain("Alpha");
        loaded.DetailsJson.ShouldNotContain("SELECT");
        quota.AdmitCalls.ShouldBe(0);
    }

    [Theory]
    [InlineData("ProductLoad")]
    [InlineData("productload")]
    [InlineData("PRODUCTLOAD")]
    public async Task CallerRequest_WithProductLoadTransportOrCaseVariant_IsRejectedOrMetered(string transport)
    {
        var quota = new OverCostQuota();
        var pipeline = Metered(quota);

        var ex = await Should.ThrowAsync<Exception>(() => pipeline.Service.ExecuteQueryBufferedAsync(Request(Join, transport), User(), Tenant));

        (ex is WebSqlPolicyException || quota.AdmitCalls > 0).ShouldBeTrue("a caller request never runs unmetered");
    }

    [Fact]
    public async Task CallerRequest_ProductLoadTransport_WithoutDefiner_Throws()
    {
        var quota = new OverCostQuota();
        var pipeline = Metered(quota);

        await Should.ThrowAsync<Exception>(() => pipeline.Service.ExecuteQueryBufferedAsync(Request(Join), User(), Tenant));
    }

    [Theory]
    [InlineData(SqlTransports.WebSql)]
    [InlineData(SqlTransports.Trino)]
    [InlineData(SqlTransports.Mcp)]
    [InlineData(SqlTransports.Parquet)]
    public async Task CallerTransports_StillMetered(string transport)
    {
        var quota = new OverCostQuota();
        var pipeline = Metered(quota);

        await Should.ThrowAsync<SqlCostExceededException>(() =>
            pipeline.Service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(Join, Transport: transport), User(), Tenant));

        quota.AdmitCalls.ShouldBe(1);
    }

    [Fact]
    public async Task CallerRequest_NullTransport_NeverRunsUnmetered()
    {
        var quota = new OverCostQuota();
        var pipeline = Metered(quota);

        var ex = await Should.ThrowAsync<Exception>(() =>
            pipeline.Service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(Join, Transport: null), User(), Tenant));

        (ex is WebSqlPolicyException || ex is SqlCostExceededException).ShouldBeTrue();
    }

    private sealed class CapturingExecutor : IProductDefinerExecutor
    {
        public GovernedSqlQueryRequest? Last { get; private set; }

        public Task<GovernedSqlResult> ExecuteAsync(ProductDefiner definer, GovernedSqlQueryRequest request, CancellationToken ct)
        {
            Last = request;
            return Task.FromResult(new GovernedSqlResult(request.Sql, ["id"], [], 0, 0));
        }
    }

    private sealed class OverCostQuota : IQueryCostQuota
    {
        public int AdmitCalls { get; private set; }
        public int SettleCalls { get; private set; }

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
        {
            AdmitCalls++;
            return Task.FromResult(new QueryCostAdmission(
                QueryCostOutcome.OverCost, "S-1-5-21-OVER", ClientQuotaPolicy.ForTier(ClientTier.Standard),
                ReservedCost: 0, MaxAllowedCost: 1, RemainingTokens: 0, RetryAfterSeconds: 0, Scope: "tenant_test"));
        }

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct)
        {
            SettleCalls++;
            return Task.FromResult<CostQuotaResult?>(null);
        }

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }
}
