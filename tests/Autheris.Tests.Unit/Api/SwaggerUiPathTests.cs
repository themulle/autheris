namespace Autheris.Tests.Unit.Api;

using System.IO;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

public sealed class SwaggerUiPathTests
{
    private static IWebHostEnvironment Env(string name) => new StubWebHostEnvironment(name);

    private static async Task<int> StatusOfAsync(IResult result, DefaultHttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        return ctx.Response.StatusCode;
    }

    private static DefaultHttpContext Context(string path, ClaimsPrincipal? user = null)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Request.Path = path;
        if (user is not null)
        {
            ctx.User = user;
        }
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task AssetPath_TraversalAndNonAllowlist_Returns404()
    {
        // SEC-1626-15: reject, never normalize.
        foreach (var path in new[]
        {
            "assets/../appsettings.json", "assets/..%2Fappsettings.json", "assets/%2e%2e/x", "assets\\swagger-ui.css",
            "assets/swagger-ui.css/", "assets/sub/swagger-ui.css", "assets/swagger-ui.css\0", "assets/SWAGGER-UI.CSS",
            "assets/", "assets", "other/swagger-ui.css", "../assets/swagger-ui.css", "assets/does-not-exist.js", "/assets/swagger-ui.css",
        })
        {
            var ctx = Context("/ui/swagger/" + path);
            var result = Autheris.Api.Endpoints.ODataEndpoints.ServeSwagger(path, new GatewayOptions(), ctx, Env("Development"));
            (await StatusOfAsync(result, ctx)).ShouldBe(404, path);
        }
    }

    [Fact]
    public void AssetPath_Allowlisted_ServesStream()
    {
        var result = Autheris.Api.Endpoints.ODataEndpoints.ServeSwagger("assets/swagger-ui.css", new GatewayOptions(), Context("/ui/swagger/assets/swagger-ui.css"), Env("Production"));
        result.ShouldBeOfType<FileStreamHttpResult>();
    }

    [Fact]
    public async Task TrailingSlashOnPage_Returns404()
    {
        var ctx = Context("/ui/swagger/");
        var result = Autheris.Api.Endpoints.ODataEndpoints.ServeSwagger("", new GatewayOptions(), ctx, Env("Development"));
        (await StatusOfAsync(result, ctx)).ShouldBe(404);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void EmptyPath_RequiresSwaggerAuthOutsideDevelopment()
    {
        // SEC-1626-15: the page keeps the old /ui/swagger check.
        var anon = Autheris.Api.Endpoints.ODataEndpoints.ServeSwagger(null, new GatewayOptions(), Context("/ui/swagger"), Env("Production"));
        anon.ShouldBeOfType<ChallengeHttpResult>();

        var nonAdmin = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "Analyst")], "TestAuth"));
        Autheris.Api.Endpoints.ODataEndpoints.ServeSwagger("", new GatewayOptions(), Context("/ui/swagger", nonAdmin), Env("Production"))
            .ShouldBeOfType<ProblemHttpResult>().StatusCode.ShouldBe(StatusCodes.Status403Forbidden);

        var admin = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "ClusterAdmin")], "TestAuth"));
        Autheris.Api.Endpoints.ODataEndpoints.ServeSwagger("", new GatewayOptions(), Context("/ui/swagger", admin), Env("Production"))
            .ShouldBeOfType<ContentHttpResult>();

        Autheris.Api.Endpoints.ODataEndpoints.ServeSwagger("", new GatewayOptions(), Context("/ui/swagger"), Env("Development"))
            .ShouldBeOfType<ContentHttpResult>();
    }
}
