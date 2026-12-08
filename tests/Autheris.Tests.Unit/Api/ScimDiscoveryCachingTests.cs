namespace Autheris.Tests.Unit.Api;

using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

public sealed class ScimDiscoveryCachingTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void Discovery_304_OnlyAfterScimAuthorization()
    {
        // SEC-1626-14: the Scim policy and guard are endpoint metadata evaluated before the handler, so a 304 never skips them.
        var map = EndpointMapTestKit.Create();
        ScimDiscoveryEndpoints.MapScimDiscoveryEndpoints(map);

        var endpoints = map.Endpoints;
        endpoints.Count.ShouldBe(3);
        foreach (var endpoint in endpoints)
        {
            endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().Select(a => a.Policy).ShouldContain(GatewayPolicies.Scim, endpoint.RoutePattern.RawText);
            endpoint.Metadata.GetMetadata<IAllowAnonymous>().ShouldBeNull(endpoint.RoutePattern.RawText);
        }
    }

    [Fact]
    public async Task Discovery_Returns200WithWeakETag_Then304ForSameTag()
    {
        var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        async Task<(int Status, string Tag, string Body)> CallAsync(string? ifNoneMatch)
        {
            var ctx = new DefaultHttpContext { RequestServices = services };
            ctx.Response.Body = new MemoryStream();
            if (ifNoneMatch is not null)
            {
                ctx.Request.Headers.IfNoneMatch = ifNoneMatch;
            }
            var result = await Autheris.Api.Endpoints.Caching.ConditionalGet.RespondAsync(ctx, ScimDiscoveryEndpoints.GetSchemas());
            await result.ExecuteAsync(ctx);
            ctx.Response.Body.Position = 0;
            return (ctx.Response.StatusCode, ctx.Response.Headers.ETag.ToString(), await new StreamReader(ctx.Response.Body).ReadToEndAsync());
        }

        var first = await CallAsync(null);
        first.Status.ShouldBe(200);
        first.Tag.ShouldStartWith("W/\"");

        var second = await CallAsync(first.Tag);
        second.Status.ShouldBe(304);
        second.Body.ShouldBeEmpty();
    }
}
