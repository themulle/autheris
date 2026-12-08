using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Api.Endpoints;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

[Trait("Category", "Security")]
public sealed partial class ProductAddressEndpointTests
{
    private const string ProductAddress = "sales.orders_view";
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private static readonly TenantId OtherTenant = new("tenant-b");

    private static async Task<ProductHarness> SeedAsync()
    {
        var harness = new ProductHarness();
        harness.Owned[ProductHarness.Alice.Value] = [ProductHarness.Customers, ProductHarness.Orders];
        await harness.Service.PutAsync(harness.Put(harness.Caller(ProductHarness.Alice, admin: true), ProductHarness.CustomerOrders));
        return harness;
    }

    private static DefaultHttpContext Ctx(TenantId tenant, string? body = null, AuditContext? audit = null)
    {
        var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, ProductHarness.Alice.Value), new("tenant_id", tenant.Value!), new(ClaimTypes.Role, "DataProductAdmin") };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        var context = new DefaultHttpContext { User = principal, RequestServices = services, TraceIdentifier = "trace" };
        var security = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: tenant) with
        {
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string> { "DataProductAdmin" },
            ClusterRoles = new HashSet<string>(),
            GroupResolutionStatus = GroupResolutionStatus.Complete,
        };
        context.Items[SecurityPrincipalContext.ItemKey] = security;
        context.Items[SecurityPrincipalContext.TenantIdItemKey] = tenant;
        if (audit is not null)
        {
            context.Features.Set(audit);
        }

        if (body is not null)
        {
            context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            context.Request.ContentType = "application/json";
        }

        return context;
    }

    private static async Task<(int Status, string Body)> Render(HttpContext context, IResult result)
    {
        var status = (result as IStatusCodeHttpResult)?.StatusCode ?? 0;
        context.Response.Body = new MemoryStream();
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        var text = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (status, Correlation().Replace(text, "\"$1\":\"-\""));
    }

    [GeneratedRegex("\"(traceId|correlationId)\"\\s*:\\s*\"[^\"]*\"")]
    private static partial Regex Correlation();

    private static async Task<(int Status, string Body)> GetAsync(ProductHarness h, string productId, TenantId? tenant = null)
    {
        var ctx = Ctx(tenant ?? ProductHarness.Tenant);
        return await Render(ctx, await ProductEndpoints.GetAsync(productId, ctx, h.Service));
    }

    [Fact]
    public async Task Get_GuidProductId_Returns400BeforeService()
    {
        var h = await SeedAsync();
        var before = h.Store.GetProductCalls;
        var guid = Guid.NewGuid().ToString("D");

        var (status, body) = await GetAsync(h, guid);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain(guid);
        h.Store.GetProductCalls.ShouldBe(before);
    }

    [Fact]
    public async Task Get_ThreePart_Returns400()
    {
        var h = await SeedAsync();

        (await GetAsync(h, "sales.orders.view")).Status.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task Get_DoubleEncoded_Returns400()
    {
        var h = await SeedAsync();
        var before = h.Store.GetProductCalls;

        (await GetAsync(h, "sales.orders_view%252E")).Status.ShouldBe(StatusCodes.Status400BadRequest);
        h.Store.GetProductCalls.ShouldBe(before);
    }

    [Fact]
    public async Task Put_InvalidProductId_Returns400BeforeService()
    {
        var h = await SeedAsync();
        var before = h.Store.GetProductCalls;
        var ctx = Ctx(ProductHarness.Tenant, """{"kind":"View","definition":"SELECT id FROM crm.public.orders"}""");

        var (status, _) = await Render(ctx, await ProductEndpoints.PutAsync("sales", ctx, h.Service));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        h.Store.GetProductCalls.ShouldBe(before);
    }

    [Fact]
    public async Task Get_InvalidId_ResponseBodyDoesNotEchoInput()
    {
        var h = await SeedAsync();

        var (status, body) = await GetAsync(h, "sales.or%ders<script>");

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("script");
        body.ShouldNotContain("ders");
    }

    [Fact]
    public async Task Get_ForeignTenantProduct_Returns404SameAsUnknown()
    {
        var h = await SeedAsync();

        var foreign = await GetAsync(h, ProductAddress, OtherTenant);
        var unknown = await GetAsync(h, "sales.no_such_product");

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        unknown.ShouldBe(foreign);
    }

    [Fact]
    public async Task Get_UnknownAndForeignTenant_BodiesAreByteIdentical()
    {
        var h = await SeedAsync();

        var foreign = await GetAsync(h, ProductAddress, OtherTenant);
        var unknown = await GetAsync(h, "sales.no_such_product");
        var badGrammar = await GetAsync(h, "sales.Bad-Name");

        Encoding.UTF8.GetBytes(unknown.Body).ShouldBe(Encoding.UTF8.GetBytes(foreign.Body));
        Encoding.UTF8.GetBytes(badGrammar.Body).ShouldBe(Encoding.UTF8.GetBytes(foreign.Body));
        badGrammar.Status.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task Get_AuditTarget_IsCanonicalIdOrFixedLiteral()
    {
        var h = await SeedAsync();

        var ok = new AuditContext();
        var okCtx = Ctx(ProductHarness.Tenant, audit: ok);
        await ProductEndpoints.GetAsync(ProductAddress, okCtx, h.Service);

        var bad = new AuditContext();
        var badCtx = Ctx(ProductHarness.Tenant, audit: bad);
        await ProductEndpoints.GetAsync("sales.or%ders", badCtx, h.Service);

        ok.Target.ShouldBe(ProductAddress);
        bad.Target.ShouldBe(CatalogApiEndpoints.InvalidIdentifierAuditTarget);
    }

    [Fact]
    public async Task Classify_UsesProductIdAndColumnSegment()
    {
        var h = await SeedAsync();
        var ctx = Ctx(ProductHarness.Tenant, """{"class":"PiiMasked"}""");

        var (status, body) = await Render(ctx, await ProductEndpoints.ClassifyAsync(ProductAddress, "total", ctx, h.Service));

        status.ShouldBe(StatusCodes.Status200OK, body);
        using var json = JsonDocument.Parse(body);
        json.RootElement.GetProperty("product_id").GetString().ShouldBe(ProductAddress);
    }

    [Fact]
    public async Task ListAndDetail_CarryProductId()
    {
        var h = await SeedAsync();

        var detail = await GetAsync(h, ProductAddress);
        var listCtx = Ctx(ProductHarness.Tenant);
        var list = await Render(listCtx, await ProductEndpoints.ListAsync(listCtx, h.Service));

        using var detailJson = JsonDocument.Parse(detail.Body);
        detailJson.RootElement.GetProperty("product_id").GetString().ShouldBe(ProductAddress);
        using var listJson = JsonDocument.Parse(list.Body);
        listJson.RootElement.GetProperty("items")[0].GetProperty("product_id").GetString().ShouldBe(ProductAddress);
    }

    [Fact]
    public void DiscoveryItem_SerializesProductId()
    {
        var item = new ProductDiscoveryItem("sales", "orders_view", "View", "Active", "OnDemand", null, null, null, []);

        var json = JsonSerializer.Serialize(item, Web);

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("productId").GetString().ShouldBe(ProductAddress);
    }
}
