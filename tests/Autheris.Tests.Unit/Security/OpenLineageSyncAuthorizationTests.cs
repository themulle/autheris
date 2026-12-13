namespace Autheris.Tests.Unit.Security;

using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.Lineage;
using Autheris.Modules.Abstractions;
using Autheris.Modules.Lineage.Endpoints;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class OpenLineageSyncAuthorizationTests
{
    private static async Task<int> GetStatusCodeAsync(IResult result, HttpContext context)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        context.RequestServices ??= services.BuildServiceProvider();
        await result.ExecuteAsync(context);
        return context.Response.StatusCode;
    }

    [Fact]
    public async Task Sync_GovernanceAdmin_PushesTheLineageGraph()
    {
        var client = Substitute.For<IOpenLineageClient>();
        client.PushLineageGraphAsync(Arg.Any<CancellationToken>()).Returns(true);

        var context = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"),
                new Claim(ClaimTypes.Role, "GovernanceAdmin")
            ], "TestAuth"))
        };

        IModuleRequestContext requestContext = new ModuleRequestContext();
        var result = await LineageEndpoints.SyncOpenLineageAsync(client, requestContext, context, CancellationToken.None);

        (await GetStatusCodeAsync(result, context)).ShouldBe(StatusCodes.Status200OK);
        await client.Received(1).PushLineageGraphAsync(Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Sync_DataOwnerOnly_Returns403()
    {
        var client = Substitute.For<IOpenLineageClient>();

        var context = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-OWNER"),
                new Claim(ClaimTypes.Role, "DataOwner") // Not GovernanceAdmin
            ], "TestAuth"))
        };

        IModuleRequestContext requestContext = new ModuleRequestContext();
        var result = await LineageEndpoints.SyncOpenLineageAsync(client, requestContext, context, CancellationToken.None);

        (await GetStatusCodeAsync(result, context)).ShouldBe(StatusCodes.Status403Forbidden);
        await client.DidNotReceiveWithAnyArgs().PushLineageGraphAsync(default);
    }
}
