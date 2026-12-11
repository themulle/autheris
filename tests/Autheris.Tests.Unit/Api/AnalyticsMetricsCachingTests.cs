namespace Autheris.Tests.Unit.Api;

using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Hosting;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;
using Kit = DbtSemanticManifestEndpointTests;

public sealed class AnalyticsMetricsCachingTests
{
    private static async Task<(int Status, string Tag, string Body)> ListAsync(Kit.Host host, System.Security.Claims.ClaimsPrincipal user, string? ifNoneMatch = null)
    {
        var ctx = Kit.Context(user);
        if (ifNoneMatch is not null)
        {
            ctx.Request.Headers.IfNoneMatch = ifNoneMatch;
        }
        var result = await AnalyticsEndpoints.HandleListMetricsCachedAsync(ctx, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All());
        var (status, body) = await Kit.RunAsync(result, ctx);
        return (status, ctx.Response.Headers.ETag.ToString(), body);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Etag_HashesProjectedBodyOnly_DiffersPerVisibility()
    {
        // SEC-1626-14: the filter template is only visible to admins, so the tags must differ and a tag never confirms hidden content.
        var host = Kit.NewHost(TenancyShape.Multi);
        var import = Kit.Context(Kit.Principal("tenant-a", "GovernanceAdmin"), Kit.Manifest);
        await Kit.RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(
            import, new ModuleRequestContext(), host.Ingestion, host.Tenancy), import);

        var analyst = await ListAsync(host, Kit.Principal("tenant-a", "Analyst"));
        var admin = await ListAsync(host, Kit.Principal("tenant-a", "GovernanceAdmin"));

        analyst.Status.ShouldBe(200);
        analyst.Tag.ShouldStartWith("W/\"");
        analyst.Body.ShouldNotContain("secret_filter");
        admin.Body.ShouldContain("secret_filter");
        analyst.Tag.ShouldNotBe(admin.Tag);

        // The analyst's tag does not produce a 304 for the admin body.
        (await ListAsync(host, Kit.Principal("tenant-a", "GovernanceAdmin"), analyst.Tag)).Status.ShouldBe(200);
        // The same caller can revalidate.
        var again = await ListAsync(host, Kit.Principal("tenant-a", "Analyst"), analyst.Tag);
        again.Status.ShouldBe(304);
        again.Body.ShouldBeEmpty();
    }
}
