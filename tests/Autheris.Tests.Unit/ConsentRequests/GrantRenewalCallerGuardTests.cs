using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.ConsentRequests;

[Trait("Category", "Security")]
public sealed class GrantRenewalCallerGuardTests
{
    [Fact]
    public async Task An_application_token_cannot_renew_a_grant()
    {
        var ctx = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("idtyp", "app"), new Claim("sub", "client-1")], "test"))
        };
        ctx.Response.Body = new System.IO.MemoryStream();

        var result = await ConsentApiEndpoints.RenewGrantAsync(
            System.Guid.NewGuid(), new RenewGrantRequestBody(System.DateTimeOffset.UtcNow.AddDays(5), "Quarterly renewal after review."), ctx, null!, CancellationToken.None);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
    }
}
