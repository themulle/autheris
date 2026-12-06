namespace Autheris.Tests.Unit.Security;

using System.IO;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GatewayAuthorizationResultHandlerTests
{
    private static readonly AuthorizationPolicy AnyPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();

    private static DefaultHttpContext Ctx(bool authenticated, params object[] metadata)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var identity = authenticated
            ? new ClaimsIdentity(
                [new Claim(ClaimTypes.Name, "alice"), new Claim(ClaimTypes.Role, "Analyst"), new Claim("tenant_id", "tenant-secret")],
                "Basic", ClaimTypes.Name, ClaimTypes.Role)
            : new ClaimsIdentity();
        context.User = new ClaimsPrincipal(identity);
        context.SetEndpoint(new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(metadata), "test"));
        return context;
    }

    private static async Task<string> BodyAsync(HttpContext context)
    {
        context.Response.Body.Position = 0;
        return await new StreamReader(context.Response.Body).ReadToEndAsync();
    }

    private static Task Run(HttpContext context, PolicyAuthorizationResult result, Action? onNext = null) =>
        new GatewayAuthorizationResultHandler().HandleAsync(_ => { onNext?.Invoke(); return Task.CompletedTask; }, context, AnyPolicy, result);

    [Fact]
    public async Task Forbidden_WritesAccessDeniedProblemWithPolicyNameOnly()
    {
        var context = Ctx(true, new AuthorizeAttribute(GatewayPolicies.ClusterAdmin), new AuthorizeAttribute(GatewayPolicies.ClusterAdmin));

        await Run(context, PolicyAuthorizationResult.Forbid());

        context.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        context.Response.ContentType.ShouldStartWith("application/problem+json");
        using var doc = JsonDocument.Parse(await BodyAsync(context));
        doc.RootElement.GetProperty("code").GetString().ShouldBe("ACCESS_DENIED");
        doc.RootElement.GetProperty("requiredPolicy").GetString().ShouldBe(GatewayPolicies.ClusterAdmin);
        doc.RootElement.GetProperty("help").GetString().ShouldBe("/api/v1/docs/errors/ACCESS_DENIED");
    }

    [Fact]
    public async Task Forbidden_ProblemContainsNoRolesTenantOrUserData()
    {
        var context = Ctx(true, new AuthorizeAttribute(GatewayPolicies.ClusterAdmin));

        await Run(context, PolicyAuthorizationResult.Forbid());

        var raw = await BodyAsync(context);
        raw.ShouldNotContain("alice");
        raw.ShouldNotContain("Analyst");
        raw.ShouldNotContain("tenant-secret");
        using var doc = JsonDocument.Parse(raw);
        doc.RootElement.TryGetProperty("roles", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("tenant", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("user", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task ForbiddenWithoutNamedPolicy_OmitsRequiredPolicy()
    {
        var context = Ctx(true, new AuthorizeAttribute());

        await Run(context, PolicyAuthorizationResult.Forbid());

        context.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        using var doc = JsonDocument.Parse(await BodyAsync(context));
        doc.RootElement.TryGetProperty("requiredPolicy", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task ForbiddenUnauthenticated_DelegatesToDefaultHandler()
    {
        var context = Ctx(false, new AuthorizeAttribute(GatewayPolicies.ClusterAdmin));
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication("Basic").AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, ChallengeHandler>("Basic", _ => { });
        context.RequestServices = services.BuildServiceProvider();

        await Run(context, PolicyAuthorizationResult.Forbid());

        // The framework default forbids with 403 and no body for the unauthenticated principal.
        context.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        (await BodyAsync(context)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Challenge_StillReturns401WithChallengeHeader()
    {
        var context = Ctx(false);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication("Basic").AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, ChallengeHandler>("Basic", _ => { });
        context.RequestServices = services.BuildServiceProvider();

        await Run(context, PolicyAuthorizationResult.Challenge());

        context.Response.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
        context.Response.Headers.WWWAuthenticate.ToString().ShouldContain("Basic");
    }

    [Fact]
    public async Task Success_CallsNext()
    {
        var context = Ctx(true);
        var called = false;

        await Run(context, PolicyAuthorizationResult.Success(), () => called = true);

        called.ShouldBeTrue();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task ResponseAlreadyStarted_WritesNothing()
    {
        var context = Ctx(true, new AuthorizeAttribute(GatewayPolicies.ClusterAdmin));
        context.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());

        await Run(context, PolicyAuthorizationResult.Forbid());

        context.Response.Body.Length.ShouldBe(0);
    }

    [Theory]
    [InlineData(false, typeof(GatewayAuthorizationResultHandler))]
    [InlineData(true, typeof(DevAuthorizationResultHandler))]
    public void Registration_UsesDevHandlerOnlyWhenVerboseErrors(bool verbose, Type expected)
    {
        var services = new ServiceCollection();
        var options = new GatewayOptions { Dev = new DevOptions { VerboseErrors = verbose } };
        GatewayServiceCollectionExtensions.ConfigureAuthorizationAndErrorHandling(services, options, new Env(verbose ? "Development" : "Production"));

        var registrations = services.Where(d => d.ServiceType == typeof(IAuthorizationMiddlewareResultHandler)).ToList();
        // AddAuthorization contributes the framework default; the last registration is the one that resolves.
        registrations.Count(d => d.ImplementationType != typeof(AuthorizationMiddlewareResultHandler)).ShouldBe(1);
        registrations[^1].ImplementationType.ShouldBe(expected);
    }

    private sealed class StartedResponseFeature : HttpResponseFeature
    {
        public override bool HasStarted => true;
    }

    private sealed class ChallengeHandler(
        Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions> options,
        Microsoft.Extensions.Logging.ILoggerFactory logger,
        System.Text.Encodings.Web.UrlEncoder encoder)
        : Microsoft.AspNetCore.Authentication.AuthenticationHandler<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<Microsoft.AspNetCore.Authentication.AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(Microsoft.AspNetCore.Authentication.AuthenticateResult.NoResult());

        protected override Task HandleChallengeAsync(Microsoft.AspNetCore.Authentication.AuthenticationProperties properties)
        {
            Response.StatusCode = StatusCodes.Status401Unauthorized;
            Response.Headers.WWWAuthenticate = "Basic realm=\"autheris\"";
            return Task.CompletedTask;
        }
    }

    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
