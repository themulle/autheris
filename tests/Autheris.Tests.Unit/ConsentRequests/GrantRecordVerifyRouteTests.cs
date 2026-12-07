namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Governance.Grants.Records;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>The one grant-record verify route: policy GrantRecordVerify (GrantVerify or AuditRead), the tenant rule for every caller type, the Proof bucket.</summary>
[Trait("Category", "Security")]
public sealed class GrantRecordVerifyRouteTests
{
    private const string Route = "/api/v1/consent/grant-records/verify";
    private static readonly GrantRecordVerifyRequest Range = new(FromSeq: 1, ToSeq: 1);

    private static async Task<ConsentApiTestHarness> SeededAsync(int? proofPerMinute = null)
    {
        var harness = ConsentApiTestHarness.Create(proofPerMinute: proofPerMinute);
        var req = harness.SeedExternalRequest("tenant-a", harness.RegisteredSystemId, "ext-verify-1");
        var decideClient = ConsentApiTestHarness.BuildAppPrincipal("tenant-a", harness.RegisteredClientId, ExternalApiPermissions.ConsentDecide);
        (await harness.DecideAsync(decideClient, req.Id, "APPROVE", "idem-verify-1", "\"r1\"", approverSid: "S-1-5-21-APPR-1")).StatusCode.ShouldBe(StatusCodes.Status200OK);
        return harness;
    }

    private static ClaimsPrincipal ServicePrincipal(ConsentApiTestHarness harness, string tenant = "tenant-a")
        => ConsentApiTestHarness.BuildAppPrincipal(tenant, harness.RegisteredClientId, ExternalApiPermissions.GrantsVerify);

    private static ClaimsPrincipal Auditor(string tenant = "tenant-a")
        => ConsentApiTestHarness.BuildUserPrincipal(tenant, "S-1-5-21-AUDITOR", "SecurityAuditor");

    private static ClaimsPrincipal ClusterAdmin()
        => ConsentApiTestHarness.BuildUserPrincipal("tenant-a", "S-1-5-21-ROOT", "ClusterAdmin");

    [Fact]
    public async Task GrantVerifyCaller_Allowed()
    {
        // SEC-1622-10
        await using var harness = await SeededAsync();

        (await harness.VerifyGrantRecordsRangeAsync(ServicePrincipal(harness), Range)).StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task AuditReadCaller_Allowed()
    {
        // SEC-1622-10
        await using var harness = await SeededAsync();

        (await harness.VerifyGrantRecordsRangeAsync(Auditor(), Range)).StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task NeitherRole_Returns403()
    {
        // SEC-1622-10
        await using var harness = await SeededAsync();
        var catalogOnly = ConsentApiTestHarness.BuildAppPrincipal("tenant-a", harness.RegisteredClientId, ExternalApiPermissions.CatalogRead);
        var consumer = ConsentApiTestHarness.BuildUserPrincipal("tenant-a", "S-1-5-21-CONSUMER", "Consumer");

        (await harness.VerifyGrantRecordsRangeAsync(catalogOnly, Range)).StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        (await harness.VerifyGrantRecordsRangeAsync(consumer, Range)).StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task ServicePrincipal_GrantVerify_ForeignTenant_Returns403CrossTenant()
    {
        // SEC-1622-12
        await using var harness = await SeededAsync();

        var response = await harness.VerifyGrantRecordsRangeAsync(ServicePrincipal(harness), Range with { TenantId = "tenant-b" });

        response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        response.Body.ShouldContain("CROSS_TENANT_ACCESS_FORBIDDEN");
    }

    [Fact]
    public async Task Auditor_ForeignTenant_Returns403CrossTenant_NoEcho()
    {
        // SEC-1622-12, SEC-1622-14
        await using var harness = await SeededAsync();

        var response = await harness.VerifyGrantRecordsRangeAsync(Auditor(), Range with { TenantId = "tenant-zzz-secret" });

        response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        response.Body.ShouldContain("CROSS_TENANT_ACCESS_FORBIDDEN");
        response.Body.ShouldNotContain("tenant-zzz-secret");
        response.Body.ShouldNotContain("SecurityAuditor");
    }

    [Fact]
    public async Task OwnTenant_Explicit_IsAccepted_ForEveryCallerType()
    {
        // SEC-1622-12
        await using var harness = await SeededAsync();

        (await harness.VerifyGrantRecordsRangeAsync(ServicePrincipal(harness), Range with { TenantId = "tenant-a" })).StatusCode.ShouldBe(StatusCodes.Status200OK);
        (await harness.VerifyGrantRecordsRangeAsync(Auditor(), Range with { TenantId = "tenant-a" })).StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task ClusterAdmin_BodyTenant_Used()
    {
        // SEC-1622-12: the canonical ClusterAdmin addresses another tenant; that tenant has no records, so the answer is the not-found of tenant-b.
        await using var harness = await SeededAsync();

        var own = await harness.VerifyGrantRecordsRangeAsync(ClusterAdmin(), Range);
        var foreign = await harness.VerifyGrantRecordsRangeAsync(ClusterAdmin(), Range with { TenantId = "tenant-b" });

        own.StatusCode.ShouldBe(StatusCodes.Status200OK);
        foreign.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task InvalidTenant_Returns400()
    {
        // SEC-1622-12
        await using var harness = await SeededAsync();

        var response = await harness.VerifyGrantRecordsRangeAsync(Auditor(), Range with { TenantId = "bad tenant!!" });

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldContain("INVALID_TENANT_ID");
    }

    [Fact]
    public async Task ProofRateLimit_AppliesToBothCallerTypes()
    {
        // SEC-1622-13
        await using var harness = await SeededAsync(proofPerMinute: 1);

        foreach (var caller in new[] { ServicePrincipal(harness), Auditor() })
        {
            (await harness.VerifyGrantRecordsRangeAsync(caller, Range)).StatusCode.ShouldBe(StatusCodes.Status200OK);
            (await harness.VerifyGrantRecordsRangeAsync(caller, Range)).StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        }
    }

    [Fact]
    public async Task ResponseShape_Identical_ForBothCallerTypes()
    {
        // SEC-1622-11
        await using var harness = await SeededAsync();

        var service = await harness.VerifyGrantRecordsRangeAsync(ServicePrincipal(harness), Range);
        var auditor = await harness.VerifyGrantRecordsRangeAsync(Auditor(), Range);

        service.StatusCode.ShouldBe(StatusCodes.Status200OK);
        auditor.StatusCode.ShouldBe(StatusCodes.Status200OK);
        PropertyNames(auditor.ReadJson()).ShouldBe(PropertyNames(service.ReadJson()));

        var noMatchService = await harness.VerifyGrantRecordsRangeAsync(ServicePrincipal(harness), new GrantRecordVerifyRequest(GrantId: Guid.NewGuid()));
        var noMatchAuditor = await harness.VerifyGrantRecordsRangeAsync(Auditor(), new GrantRecordVerifyRequest(GrantId: Guid.NewGuid()));
        noMatchAuditor.StatusCode.ShouldBe(noMatchService.StatusCode);
        if (noMatchService.StatusCode == StatusCodes.Status404NotFound)
        {
            noMatchService.Body.ShouldContain("GRANT_NOT_FOUND");
            noMatchAuditor.Body.ShouldContain("GRANT_NOT_FOUND");
        }
    }

    [Fact]
    public async Task Route_UsesGrantRecordVerifyPolicy()
    {
        // SEC-1622-10
        await using var harness = ConsentApiTestHarness.Create();

        var endpoint = harness.GetMappedRouteEndpoints().Single(e => e.RoutePattern.RawText == Route && e.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods.Contains("POST"));

        endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().Single().Policy.ShouldBe(GatewayPolicies.GrantRecordVerify);
    }

    [Fact]
    public void AdminVerifyRoute_IsNotRegistered()
    {
        // SEC-1622-9
        using var routes = new Autheris.Tests.Common.Fakes.TestEndpointRouteBuilder(services => services.AddSingleton(TimeProvider.System), permissiveServices: true);
        routes.MapConsentWorkflowAdminEndpoints();

        var patterns = routes.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().Select(e => e.RoutePattern.RawText).ToList();

        patterns.ShouldNotContain("/api/v1/admin/consent/grant-records:verify");
        patterns.ShouldNotContain("/api/v1/admin/consent/grant-records/verify");
        patterns.ShouldContain("/api/v1/admin/consent/grant-records/{grantId:guid}/export");
    }

    private static string[] PropertyNames(JsonElement element) => [.. element.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal)];
}
