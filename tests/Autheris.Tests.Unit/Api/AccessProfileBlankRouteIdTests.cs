using Autheris.Tests.Unit.AccessProfiles;
using Autheris.Tests.Unit.TestDoubles;
namespace Autheris.Tests.Unit.Api;

using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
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
/// A whitespace-only route id (for example <c>%0D</c>) of the access-profile read and delete routes answers exactly like an unknown id
/// (404, byte-identical body) instead of reaching the repository guard and failing with 500. Nothing is deleted or audited.
/// </summary>
public sealed class AccessProfileBlankRouteIdTests
{
    private const string Tenant = "tenant-1";

    private static DefaultHttpContext Context(InMemoryAuditWriter audit)
    {
        var services = new ServiceCollection().AddLogging()
            .AddSingleton<IAuditWriter>(audit)
            .AddSingleton<IAccessProfileCache>(new StubAccessProfileCache())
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
            TraceIdentifier = "trace-1",
        };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-CALLER"),
            TenantId = new TenantId(Tenant),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string> { "GovernanceAdmin" },
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
        };
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<InMemoryAccessProfileRepository> SeededRepoAsync()
    {
        var repo = new InMemoryAccessProfileRepository();
        await repo.UpsertProfileAsync(new AccessProfile
        {
            ProfileId = "p1", Name = "finance-readers", TenantId = new TenantId(Tenant), TargetTables = ["a.b"], Assignments = TestAssign.Users(),
        });
        return repo;
    }

    private static async Task<(int Status, string Body)> RunAsync(HttpContext ctx, IResult result)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        using var reader = new StreamReader(ctx.Response.Body, Encoding.UTF8, leaveOpen: true);
        return (ctx.Response.StatusCode, await reader.ReadToEndAsync());
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("\r")]
    [InlineData(" ")]
    [InlineData("\t\n")]
    public async Task Get_BlankId_ByteIdenticalToUnknownId(string blankId)
    {
        var repo = await SeededRepoAsync();

        var unknownCtx = Context(new InMemoryAuditWriter());
        var unknown = await RunAsync(unknownCtx, await GovernanceEndpoints.GetProfileByIdAsync("no-such-profile", unknownCtx, repo, CancellationToken.None));
        var blankCtx = Context(new InMemoryAuditWriter());
        var blank = await RunAsync(blankCtx, await GovernanceEndpoints.GetProfileByIdAsync(blankId, blankCtx, repo, CancellationToken.None));

        unknown.Status.ShouldBe(StatusCodes.Status404NotFound);
        blank.ShouldBe(unknown);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("\r")]
    [InlineData(" ")]
    [InlineData("\t\n")]
    public async Task Delete_BlankId_ByteIdenticalToUnknownId_AndMutatesNothing(string blankId)
    {
        var repo = await SeededRepoAsync();

        var unknownCtx = Context(new InMemoryAuditWriter());
        var unknown = await RunAsync(unknownCtx, await GovernanceEndpoints.DeleteProfileAsync("no-such-profile", unknownCtx, repo, CancellationToken.None));
        var blankAudit = new InMemoryAuditWriter();
        var blankCtx = Context(blankAudit);
        var blank = await RunAsync(blankCtx, await GovernanceEndpoints.DeleteProfileAsync(blankId, blankCtx, repo, CancellationToken.None));

        unknown.Status.ShouldBe(StatusCodes.Status404NotFound);
        blank.ShouldBe(unknown);
        (await repo.GetAllProfilesAsync(new TenantId(Tenant), CancellationToken.None)).Count.ShouldBe(1);
        blankAudit.Entries.ShouldBeEmpty();
    }
}
