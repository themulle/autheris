namespace Autheris.Tests.Unit.Security;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SubjectLifecycleEndpointsSecurityTests
{
    [Fact]
    public void TenantAdmin_CannotReachOtherTenant_ViaHeader()
    {
        endpoints.ShouldNotBeEmpty();
        foreach (var endpoint in endpoints)
        {
            endpoint.RoutePattern.RawText.ShouldStartWith("/api/v1/lifecycle");
        }

        var sp = new ServiceCollection().BuildServiceProvider();
        Should.Throw<CrossTenantHeaderException>(() => SecurityContextFactory.CreateFromHttpContext(ctx));
    }

    [Fact]
    public async Task RealmIdRoute_IsNeverUsedAsTenant()
    {
        var sp = new ServiceCollection().AddLogging().AddSingleton(store).BuildServiceProvider();
        ctx.Request.RouteValues["realmId"] = "tenant-evil";
        ctx.Request.RouteValues["userKey"] = "user-1";

        await endpoint.RequestDelegate!(ctx);

        var call = proxy.Calls.ShouldHaveSingleItem();
        call.Name.ShouldBe(nameof(IIdentityStoreRepository.IsSubjectLockedAsync));
        ((TenantId)call.Args[0]!).Value.ShouldBe("tenant-a");
        call.Args[1].ShouldBe("tenant-evil");
        call.Args[2].ShouldBe("user-1");
    }

    [Theory]
    [InlineData("GovernanceAdmin", false)]
    [InlineData("ClusterAdmin", true)]
    public async Task Deprovision_revokes_globally_only_for_a_canonical_cluster_admin(string role, bool expectedGlobal)
    {
        var sp = new ServiceCollection().AddLogging().BuildServiceProvider();

        await SubjectLifecycleEndpoints.DeprovisionAsync(new SubjectLifecycleEndpoints.DeprovisionRequest("victim", "realm-x", "r"), ctx, service, CancellationToken.None);

        var call = proxy.Calls.ShouldHaveSingleItem();
        call.Name.ShouldBe(nameof(Autheris.Application.Identity.Services.IIdentityDeprovisioningService.DeprovisionAsync));
        call.Args.Length.ShouldBe(7);
        call.Args[2].ShouldBe("victim");
        call.Args[5].ShouldBe(expectedGlobal);
    }
}
