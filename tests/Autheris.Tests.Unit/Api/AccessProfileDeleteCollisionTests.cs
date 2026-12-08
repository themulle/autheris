using Autheris.Tests.Unit.AccessProfiles;
using Autheris.Tests.Unit.TestDoubles;
namespace Autheris.Tests.Unit.Api;

using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Policy.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The former virtual-filter path <c>DELETE /api/v1/governance/access-profiles/{name}</c> now reaches the access-profile
/// delete route (<c>{id}</c>). A virtual-filter profile name is not an access-profile id, so the call is a 404 that
/// deletes nothing.
/// </summary>
public sealed class AccessProfileDeleteCollisionTests
{
    private static DefaultHttpContext Context(StubAccessProfileCache cache)
    {
        var services = new ServiceCollection().AddLogging()
            .AddSingleton<IAuditWriter>(new InMemoryAuditWriter())
            .AddSingleton<IAccessProfileCache>(cache)
            .BuildServiceProvider();
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "caller"),
            new(ClaimTypes.NameIdentifier, "S-1-5-21-CALLER"),
            new("user_sid", "S-1-5-21-CALLER"),
            new(ClaimTypes.Role, "GovernanceAdmin"),
        };
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")),
            RequestServices = services,
        };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-CALLER"),
            TenantId = new TenantId("tenant-1"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string> { "GovernanceAdmin" },
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
        };
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Delete_WithFormerVirtualFilterProfileName_Returns404_AndMutatesNothing()
    {
        var tenant = new TenantId("tenant-1");
        var repo = new InMemoryAccessProfileRepository();
        await repo.UpsertProfileAsync(new AccessProfile
        {
            ProfileId = "p1", Name = "finance-readers", TenantId = tenant, TargetTables = ["a.b"], Assignments = TestAssign.Users(),
        });
        var ctx = Context(new StubAccessProfileCache());

        // "finance-readers" is the name of a virtual-filter profile (the old route key), not an access-profile id.
        var result = await GovernanceEndpoints.DeleteProfileAsync("finance-readers", ctx, repo, CancellationToken.None);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
        (await repo.GetProfileAsync(tenant, "p1", CancellationToken.None)).ShouldNotBeNull();
        (await repo.GetAllProfilesAsync(tenant, CancellationToken.None)).Count.ShouldBe(1);
    }
}
