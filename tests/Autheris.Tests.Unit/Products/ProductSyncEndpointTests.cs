using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.Security;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>The sync routes of the data products, at the endpoint handler: the sync role is required and a read-only token never applies.</summary>
[Trait("Category", "Security")]
public sealed class ProductSyncEndpointTests
{
    private const string Body = """{"commit":"0123456789abcdef","allowEmpty":true,"files":[]}""";

    private readonly ProductHarness _h = new();

    private static DefaultHttpContext ContextOf(bool readOnly, string body = Body)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, ProductHarness.SyncIdentity.Value)], "test");
        if (readOnly)
        {
            TokenAccessScope.MarkReadOnly(identity);
        }

        var context = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = ProductHarness.SyncIdentity,
            TenantId = ProductHarness.Tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(["DataProductSync"]),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Test"
        };
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        return context;
    }

    private Task<IResult> SyncAsync(HttpContext context, bool apply)
    {
        if (!apply)
        {
            context.Request.QueryString = new QueryString("?dryRun=true");
        }

        return ProductEndpoints.SyncAsync(context, new ProductSyncService(_h.Service, _h.Store, _h.Audit));
    }

    private static int StatusOf(IResult result) => ((IStatusCodeHttpResult)result).StatusCode ?? 0;

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReadOnly_token_apply_is_403_and_dryRun_allowed_as_before()
    {
        var refused = await SyncAsync(ContextOf(readOnly: true), apply: true);

        StatusOf(refused).ShouldBe(StatusCodes.Status403Forbidden);
        _h.Audit.Entries.ShouldNotContain(e => e.EventType == Autheris.Domain.Audit.AuditEventTypes.ProductSyncApplied);

        // a read-only token may still plan (nothing is written), and a normal token applies with matching planHash
        var planResult = await SyncAsync(ContextOf(readOnly: true), apply: false);
        StatusOf(planResult).ShouldBe(StatusCodes.Status200OK);
        var planHash = System.Text.Json.JsonSerializer.SerializeToElement(((IValueHttpResult)planResult).Value!).GetProperty("planHash").GetString();
        var applyBody = $$"""{"commit":"0123456789abcdef","allowEmpty":true,"planHash":"{{planHash}}","files":[]}""";
        StatusOf(await SyncAsync(ContextOf(readOnly: false, body: applyBody), apply: true)).ShouldBe(StatusCodes.Status200OK);
    }
}
