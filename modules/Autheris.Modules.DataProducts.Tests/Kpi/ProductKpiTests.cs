namespace Autheris.Modules.DataProducts.Tests.Kpi;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.ProductLifecycle;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.DataProducts.Endpoints;
using Autheris.Modules.DataProducts.Kpi;
using Autheris.Modules.DataProducts.Tests;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Shouldly;

public sealed class ProductKpiTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly Sid OwnerGroup = new("S-1-5-21-512");
    private static readonly TableIdentifier Orders = new("crm", "public", "orders");

    private static DataProduct Product(string name, Sid? owner = null) => new(
        Guid.NewGuid(), "sales", name, DataProductKind.View, "SELECT 1", "h", [Orders],
        [new DataProductColumn("id", "bigint", ProductColumnClass.NonPii, [new ColumnLineage(Orders, "id")], null, null)],
        new Sid("S-1-5-21-1"), ProductCreatorAuthority.BaseOwner, DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, null, owner);

    private sealed class Repo(params DataProduct[] products) : IDataProductRepository
    {
        public Task<DataProduct?> GetProductAsync(string schema, string name, CancellationToken ct = default) =>
            Task.FromResult(products.FirstOrDefault(p => p.Schema == schema && p.Name == name));

        public Task<DataProduct?> GetProductByIdAsync(Guid productId, CancellationToken ct = default) => Task.FromResult(products.FirstOrDefault(p => p.Id == productId));

        public Task<IReadOnlyList<DataProduct>> ListProductsAsync(string? afterKey, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataProduct>>([.. products.OrderBy(p => p.Name, StringComparer.Ordinal).Take(limit)]);

        public Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion firstRevision, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct product, int expectedVersion, DataProductVersion? definitionRevision, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(Guid productId, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class Runs(params ProductLoadSummary[] summaries) : IProductLoadRunStore
    {
        public DateTimeOffset? SinceSeen { get; private set; }

        public int Purged { get; private set; }

        public Task RecordAsync(ProductLoadRun run, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<ProductLoadRun>> ListAsync(Guid productId, int limit, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<ProductLoadSummary>> SummarizeAsync(DateTimeOffset since, Guid? productId, int limit, CancellationToken ct = default)
        {
            SinceSeen = since;
            return Task.FromResult<IReadOnlyList<ProductLoadSummary>>([.. summaries.Where(s => productId is null || s.ProductId == productId)]);
        }

        public Task<int> PurgeAsync(DateTimeOffset olderThan, CancellationToken ct = default)
        {
            Purged++;
            return Task.FromResult(0);
        }
    }

    private static ProductKpiService Service(Repo repo, Runs runs) => new(repo, runs, new FakeTimeProvider(Now));

    [Fact]
    public async Task A_product_with_loads_gets_rates_and_averages_and_one_without_gets_zeros()
    {
        var a = Product("a");
        var b = Product("b");
        var runs = new Runs(new ProductLoadSummary(a.Id, 10, 2, Now.AddHours(-1), 5000, 120));

        var all = await Service(new Repo(a, b), runs).OfAllAsync(30);

        var ka = all.Single(k => k.Name == "a");
        ka.Loads.ShouldBe(10);
        ka.Failures.ShouldBe(2);
        ka.SuccessRate.ShouldBe(0.8);
        ka.AverageDurationMs.ShouldBe(500);
        ka.CostMicros.ShouldBe(120);
        ka.LastLoadAt.ShouldBe(Now.AddHours(-1));
        var kb = all.Single(k => k.Name == "b");
        (kb.Loads, kb.SuccessRate, kb.AverageDurationMs, kb.LastLoadAt).ShouldBe((0, null, null, null));
        runs.SinceSeen.ShouldBe(Now.AddDays(-30));
    }

    [Theory]
    [InlineData(null, 30)]
    [InlineData(0, 1)]
    [InlineData(500, 90)]
    [InlineData(7, 7)]
    public void The_window_is_clamped(int? asked, int expected) => ProductKpiService.ClampWindow(asked).ShouldBe(expected);

    [Fact]
    public void The_figures_carry_no_node_names_consumer_identities_or_definitions()
    {
        typeof(ProductLoadKpi).GetProperties().Select(p => p.Name).Order().ShouldBe(
            ["AverageDurationMs", "CostMicros", "Failures", "LastLoadAt", "Loads", "Name", "Schema", "SuccessRate", "WindowDays"]);
    }

    private static (DefaultHttpContext Ctx, FakeRequestContext Security) Http(bool admin, params Sid[] groups)
    {
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-9")], "TestAuth")) };
        ctx.Response.Body = new MemoryStream();
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        var security = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-9"),
            GroupSids = new HashSet<Sid>(groups),
            Roles = new HashSet<string>(admin ? new[] { "GovernanceAdmin" } : Array.Empty<string>()),
            AuthenticationScheme = "Bearer",
        };
        return (ctx, new FakeRequestContext { Context = security });
    }

    private static async Task<int> StatusAsync(IResult result, HttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        return ctx.Response.StatusCode;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_owner_group_and_a_governance_administrator_read_and_everyone_else_gets_not_found()
    {
        var product = Product("a", OwnerGroup);
        var service = Service(new Repo(product), new Runs());
        var repo = new Repo(product);

        var owner = Http(false, OwnerGroup);
        var admin = Http(true);
        var stranger = Http(false, new Sid("S-1-5-21-777"));
        var unknown = Http(true);

        (await StatusAsync(await ProductKpiEndpoints.OneAsync(owner.Ctx, product.Id, null, service, repo, owner.Security, default), owner.Ctx)).ShouldBe(200);
        (await StatusAsync(await ProductKpiEndpoints.OneAsync(admin.Ctx, product.Id, null, service, repo, admin.Security, default), admin.Ctx)).ShouldBe(200);
        (await StatusAsync(await ProductKpiEndpoints.OneAsync(stranger.Ctx, product.Id, null, service, repo, stranger.Security, default), stranger.Ctx)).ShouldBe(404);
        (await StatusAsync(await ProductKpiEndpoints.OneAsync(unknown.Ctx, Guid.NewGuid(), null, service, repo, unknown.Security, default), unknown.Ctx)).ShouldBe(404);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_global_view_needs_a_governance_administrator()
    {
        var service = Service(new Repo(Product("a")), new Runs());
        var admin = Http(true);
        var other = Http(false);

        (await StatusAsync(await ProductKpiEndpoints.AllAsync(admin.Ctx, null, service, admin.Security, default), admin.Ctx)).ShouldBe(200);
        (await StatusAsync(await ProductKpiEndpoints.AllAsync(other.Ctx, null, service, other.Security, default), other.Ctx)).ShouldBe(403);
    }
}

/// <summary>A load run store that holds nothing; it counts purges.</summary>
internal sealed class NoRuns : IProductLoadRunStore
{
    public Task RecordAsync(ProductLoadRun run, CancellationToken ct = default) => Task.CompletedTask;

    public Task<IReadOnlyList<ProductLoadRun>> ListAsync(Guid productId, int limit, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ProductLoadRun>>([]);

    public Task<IReadOnlyList<ProductLoadSummary>> SummarizeAsync(DateTimeOffset since, Guid? productId, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ProductLoadSummary>>([]);

    public Task<int> PurgeAsync(DateTimeOffset olderThan, CancellationToken ct = default) => Task.FromResult(0);
}
