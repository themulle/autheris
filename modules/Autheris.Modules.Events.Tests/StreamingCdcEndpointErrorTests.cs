#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Events.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Webhooks;

[Trait("Category", "Security")]
public sealed class StreamingCdcEndpointErrorTests
{
    private static DefaultHttpContext CreateAdminContext(ICloudEventSubscriptionStore store)
    {
        var services = new ServiceCollection();
        services.AddSingleton<Autheris.Modules.Abstractions.IModuleRequestContext, Autheris.Api.Hosting.ModuleRequestContext>();
        services.AddLogging();
        services.AddSingleton<IOptions<CdcWebhooksOptions>>(Options.Create(new CdcWebhooksOptions { Enabled = true }));
        services.AddSingleton(store);
        var protector = Substitute.For<Autheris.Application.Webhooks.IWebhookSecretProtector>();
        protector.IsAvailable.Returns(true);
        protector.Protect(default!, default!).ReturnsForAnyArgs("enc:v1:test");
        services.AddSingleton(protector);
        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-ADMIN"),
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(),
            AuthenticationScheme = "Test"
        };
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-ADMIN"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"),
            new Claim(ClaimTypes.Name, "admin"),
            new Claim("tenant", "tenant-a"),
            new Claim(ClaimTypes.Role, "GovernanceAdmin"),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(), Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete)
        ], "Test"));
        return context;
    }

    private static CloudEventWebhookSubscription Subscription(string url) =>
        new("client-id", url, "public.orders", [], new string('s', 40));

    [Fact]
    public async Task CdcSubscription_PrivateAddressTarget_ResponseDoesNotContainResolverDetails()
    {
        var store = Substitute.For<ICloudEventSubscriptionStore>();

        var privateResult = await StreamingCdcEndpoints.CreateSubscriptionAsync(
            CreateAdminContext(store), Subscription("http://127.0.0.1/hook"));
        var unresolvableResult = await StreamingCdcEndpoints.CreateSubscriptionAsync(
            CreateAdminContext(store), Subscription("http://does-not-resolve.invalid/hook"));

        var privateProblem = privateResult.ShouldBeOfType<ProblemHttpResult>();
        var unresolvableProblem = unresolvableResult.ShouldBeOfType<ProblemHttpResult>();
        privateProblem.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        privateProblem.ProblemDetails.Detail.ShouldNotBeNull();
        privateProblem.ProblemDetails.Detail.ShouldNotContain("SSRF");
        privateProblem.ProblemDetails.Detail.ShouldNotContain("127.0.0.1");
        privateProblem.ProblemDetails.Extensions["code"].ShouldBe("CDC_TARGET_URL_NOT_ALLOWED");
        // Identical body for both failure classes: the endpoint must not act as a resolver/network oracle.
        unresolvableProblem.ProblemDetails.Detail.ShouldBe(privateProblem.ProblemDetails.Detail);
        unresolvableProblem.ProblemDetails.Extensions["code"].ShouldBe(privateProblem.ProblemDetails.Extensions["code"]);
        await store.DidNotReceiveWithAnyArgs().RegisterSubscriptionAsync(default!, default(int), default);
    }

    [Fact]
    public async Task CdcSubscription_QuotaExceeded_ReturnsFixedTooManyRequests()
    {
        const string internalDetail = "INTERNAL subscription limit of 7 for tenant tenant-a";
        var store = Substitute.For<ICloudEventSubscriptionStore>();
        store.RegisterSubscriptionAsync(Arg.Any<CloudEventWebhookSubscription>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns<ValueTask>(_ => throw new InvalidOperationException(internalDetail));

        // A public literal address passes the egress policy without DNS resolution.
        var result = await StreamingCdcEndpoints.CreateSubscriptionAsync(
            CreateAdminContext(store), Subscription("https://93.184.216.34/hook"));

        var problem = result.ShouldBeOfType<ProblemHttpResult>();
        problem.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        problem.ProblemDetails.Detail.ShouldNotBeNull();
        problem.ProblemDetails.Detail.ShouldNotContain(internalDetail);
        problem.ProblemDetails.Extensions["code"].ShouldBe("CDC_SUBSCRIPTION_QUOTA_EXCEEDED");
    }

    [Theory]
    [InlineData(true, StatusCodes.Status503ServiceUnavailable)]
    [InlineData(false, StatusCodes.Status202Accepted)]
    public async Task CdcIngestion_OfAnEventThatReachedThisReplicaOnly_AsksTheSenderToRepeat(bool broadcastFails, int expected)
    {
        var builder = Microsoft.AspNetCore.Builder.WebApplication.CreateSlimBuilder();
        builder.Services.AddSingleton<Autheris.Modules.Abstractions.IModuleRequestContext, Autheris.Api.Hosting.ModuleRequestContext>();
        builder.Services.AddSingleton<Autheris.Application.Streaming.Interfaces.ICdcEventIngestionService>(new Ingestion(broadcastFails));
        await using var app = builder.Build();
        StreamingCdcEndpoints.MapEndpoints(((Microsoft.AspNetCore.Routing.IEndpointRouteBuilder)app).MapGroup("/api/v1/events-test"));
        var endpoint = ((Microsoft.AspNetCore.Routing.IEndpointRouteBuilder)app).DataSources.SelectMany(d => d.Endpoints)
            .Single(e => e.DisplayName!.Contains("POST /api/v1/events-test/events", StringComparison.Ordinal));
        var context = new DefaultHttpContext { RequestServices = app.Services, User = CreateAdminContext(Substitute.For<ICloudEventSubscriptionStore>()).User };
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";
        context.Request.Body = new System.IO.MemoryStream(System.Text.Encoding.UTF8.GetBytes(
            """{ "op": "c", "after": { "id": 1 }, "source": { "connector": "postgresql", "name": "srv", "db": "sales", "schema": "public", "table": "orders", "lsn": 7 } }"""));
        context.Response.Body = new System.IO.MemoryStream();

        await endpoint.RequestDelegate!(context);

        context.Response.StatusCode.ShouldBe(expected);
    }

    private sealed class Ingestion(bool broadcastFails) : Autheris.Application.Streaming.Interfaces.ICdcEventIngestionService
    {
        public ValueTask PublishEventAsync(CdcEvent cdcEvent, CancellationToken ct = default) => broadcastFails
            ? throw new Autheris.Application.Streaming.Interfaces.CdcBroadcastFailedException("local only")
            : ValueTask.CompletedTask;
    }
}
