using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Common;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>
/// Optional <c>If-Match</c> (the row version) and <c>?dryRun</c> on the product writes: a stale or malformed precondition answers 412 after
/// the authorization and writes nothing, a dry run validates and authorizes like the write and changes nothing.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProductWriteConditionTests
{
    private readonly ProductHarness _h = new();

    private async Task<DataProduct> SeedAsync()
    {
        _h.Owned[ProductHarness.Alice.Value] = [ProductHarness.Orders, ProductHarness.Customers];
        return await _h.Service.PutAsync(_h.Put(_h.Caller(ProductHarness.Alice), ProductHarness.CustomerOrders));
    }

    [Fact]
    public async Task Product_stale_if_match_returns_412_without_write()
    {
        var product = await SeedAsync();
        var admin = _h.Caller(ProductHarness.Admin, admin: true);

        await Should.ThrowAsync<ResourcePreconditionFailedException>(() =>
            _h.Service.SetOwnerGroupAsync(admin, "sales", "orders_view", ProductHarness.Bob, ifMatch: ["999"]));
        await Should.ThrowAsync<ResourcePreconditionFailedException>(() =>
            _h.Service.UpdateSettingsAsync(_h.Caller(ProductHarness.Alice), "sales", "orders_view", "x", null, ifMatch: ["999"]));

        var stored = await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view");
        stored!.Version.ShouldBe(product.Version);
        stored.OwnerGroupSid.ShouldBe(ProductHarness.Alice);
        _h.Audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.OwnerGroupAssigned || e.EventType == AuditEventTypes.ProductSettingsChanged);
    }

    [Fact]
    public async Task Matching_if_match_writes_and_the_tag_is_the_row_version()
    {
        var product = await SeedAsync();
        var admin = _h.Caller(ProductHarness.Admin, admin: true);

        var moved = await _h.Service.SetOwnerGroupAsync(admin, "sales", "orders_view", ProductHarness.Bob, ifMatch: [DataProductService.EntityTag(product)]);

        moved.OwnerGroupSid.ShouldBe(ProductHarness.Bob);
        DataProductService.EntityTag(moved).ShouldBe((product.Version + 1).ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task Unauthorized_caller_with_stale_if_match_gets_403_not_412()
    {
        await SeedAsync();

        var denied = await Should.ThrowAsync<ProductException>(() =>
            _h.Service.SetOwnerGroupAsync(_h.Caller(ProductHarness.Carol), "sales", "orders_view", ProductHarness.Bob, ifMatch: ["999"]));

        denied.Failure.ShouldBe(ProductFailure.Forbidden);
    }

    [Fact]
    public async Task Star_on_missing_product_returns_412_and_creates_nothing()
    {
        _h.Owned[ProductHarness.Alice.Value] = [ProductHarness.Orders, ProductHarness.Customers];

        await Should.ThrowAsync<ResourcePreconditionFailedException>(() =>
            _h.Service.PutAsync(_h.Put(_h.Caller(ProductHarness.Alice), ProductHarness.CustomerOrders) with { IfMatch = [EntityTagMatch.Any] }));

        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
    }

    [Fact]
    public async Task DryRun_writes_nothing_and_needs_same_authorization()
    {
        var product = await SeedAsync();
        var admin = _h.Caller(ProductHarness.Admin, admin: true);
        var auditBefore = _h.Audit.Entries.Count;

        var preview = await _h.Service.SetOwnerGroupAsync(admin, "sales", "orders_view", ProductHarness.Bob, dryRun: true);
        var settings = await _h.Service.UpdateSettingsAsync(_h.Caller(ProductHarness.Alice), "sales", "orders_view", "preview", null, dryRun: true);
        var put = await _h.Service.PutAsync(_h.Put(_h.Caller(ProductHarness.Alice), ProductHarness.CustomerOrders) with { DryRun = true, Description = "preview" });

        preview.OwnerGroupSid.ShouldBe(ProductHarness.Bob);
        settings.Description.ShouldBe("preview");
        put.Description.ShouldBe("preview");
        var stored = await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view");
        stored!.Version.ShouldBe(product.Version);
        stored.OwnerGroupSid.ShouldBe(ProductHarness.Alice);
        stored.Description.ShouldBe(product.Description);
        _h.Audit.Entries.Count.ShouldBe(auditBefore);

        var denied = await Should.ThrowAsync<ProductException>(() =>
            _h.Service.SetOwnerGroupAsync(_h.Caller(ProductHarness.Carol), "sales", "orders_view", ProductHarness.Bob, dryRun: true));
        denied.Failure.ShouldBe(ProductFailure.Forbidden);
    }

    [Theory]
    [InlineData("?dryRun=yes")]
    [InlineData("?dryRun=true&dryRun=true")]
    public async Task Invalid_dryRun_returns_400_and_never_applies(string query)
    {
        await SeedAsync();
        var context = AdminContext("""{"ownerGroupSid":"S-1-5-21-1002"}""", query);

        var result = await ProductEndpoints.SetOwnerGroupAsync("sales.orders_view", context, _h.Service);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.OwnerGroupSid.ShouldBe(ProductHarness.Alice);
    }

    [Fact]
    public async Task Endpoint_answers_stale_and_malformed_if_match_with_one_412_code_and_no_state()
    {
        var product = await SeedAsync();

        foreach (var header in new[] { "\"999\"", "not-quoted" })
        {
            var context = AdminContext("""{"ownerGroupSid":"S-1-5-21-1002"}""", ifMatch: header);
            var result = await ProductEndpoints.SetOwnerGroupAsync("sales.orders_view", context, _h.Service);
            var body = await ExecuteAsync(context, result);

            context.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
            body.ShouldContain("PRECONDITION_FAILED");
            body.ShouldNotContain("VERSION_MISMATCH");
            body.ShouldNotContain("\"" + product.Version + "\"");
            context.Response.Headers.ETag.ToString().ShouldBeEmpty();
        }

        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.OwnerGroupSid.ShouldBe(ProductHarness.Alice);
    }

    [Fact]
    public async Task Endpoint_get_and_write_carry_the_version_entity_tag()
    {
        var product = await SeedAsync();

        var get = AdminContext(string.Empty);
        await ExecuteAsync(get, await ProductEndpoints.GetAsync("sales.orders_view", get, _h.Service));
        get.Response.Headers.ETag.ToString().ShouldBe("\"" + product.Version + "\"");

        var put = AdminContext("""{"ownerGroupSid":"S-1-5-21-1002"}""", ifMatch: get.Response.Headers.ETag.ToString());
        await ExecuteAsync(put, await ProductEndpoints.SetOwnerGroupAsync("sales.orders_view", put, _h.Service));
        put.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        put.Response.Headers.ETag.ToString().ShouldBe("\"" + (product.Version + 1) + "\"");
    }

    [Fact]
    public async Task DryRun_etag_is_the_stored_row_etag_and_still_writes_when_nothing_changed()
    {
        var product = await SeedAsync();
        var stored = "\"" + product.Version + "\"";

        // GOV-3: the dry run names the stored row's tag, never the prospective version + 1.
        var dry = AdminContext("""{"ownerGroupSid":"S-1-5-21-1002"}""", "?dryRun=true", ifMatch: stored);
        await ExecuteAsync(dry, await ProductEndpoints.SetOwnerGroupAsync("sales.orders_view", dry, _h.Service));
        dry.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        dry.Response.Headers.ETag.ToString().ShouldBe(stored);
        (await _h.Service.SetOwnerGroupAsync(_h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", ProductHarness.Bob, dryRun: true))
            .Version.ShouldBe(product.Version);
        (await _h.Service.UpdateSettingsAsync(_h.Caller(ProductHarness.Alice), "sales", "orders_view", "preview", null, dryRun: true))
            .Version.ShouldBe(product.Version);

        // The dry-run tag is a valid precondition for the real write while nothing changed in between.
        var write = AdminContext("""{"ownerGroupSid":"S-1-5-21-1002"}""", ifMatch: dry.Response.Headers.ETag.ToString());
        await ExecuteAsync(write, await ProductEndpoints.SetOwnerGroupAsync("sales.orders_view", write, _h.Service));
        write.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);

        // A second use of the same tag is stale now: 412 and nothing written.
        var stale = AdminContext("""{"ownerGroupSid":"S-1-5-21-1003"}""", ifMatch: dry.Response.Headers.ETag.ToString());
        await ExecuteAsync(stale, await ProductEndpoints.SetOwnerGroupAsync("sales.orders_view", stale, _h.Service));
        stale.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.Version.ShouldBe(product.Version + 1);
    }

    [Fact]
    public async Task DryRun_create_carries_no_etag_for_a_row_that_does_not_exist()
    {
        _h.Owned[ProductHarness.Alice.Value] = [ProductHarness.Orders, ProductHarness.Customers];

        var preview = await _h.Service.PutAsync(_h.Put(_h.Caller(ProductHarness.Alice), ProductHarness.CustomerOrders) with { DryRun = true });

        preview.Version.ShouldBe(0);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
    }

    private static DefaultHttpContext AdminContext(string body, string query = "", string? ifMatch = null)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, ProductHarness.Admin.Value)], "test");
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = ProductHarness.Admin,
            TenantId = ProductHarness.Tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(["DataProductAdmin"]),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Test"
        };
        context.Request.QueryString = new QueryString(query);
        if (ifMatch is not null)
        {
            context.Request.Headers.IfMatch = ifMatch;
        }

        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        context.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static async Task<string> ExecuteAsync(HttpContext context, IResult result)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return await new StreamReader(context.Response.Body).ReadToEndAsync();
    }
}
