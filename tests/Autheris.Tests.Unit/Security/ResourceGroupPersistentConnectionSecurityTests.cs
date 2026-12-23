namespace Autheris.Tests.Unit.Security;

using System;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.Runtime.ResourceGroups;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ResourceGroupPersistentConnectionSecurityTests
{
    private sealed class FakeHttpUpgradeFeature(bool isUpgradable) : IHttpUpgradeFeature
    {
        public bool IsUpgradableRequest => isUpgradable;
        public Task<Stream> UpgradeAsync() => throw new NotSupportedException();
    }

    private sealed class FakeExtendedConnectFeature(bool isExtendedConnect) : IHttpExtendedConnectFeature
    {
        public bool IsExtendedConnect => isExtendedConnect;
        public string? Protocol => isExtendedConnect ? "websocket" : null;
        public ValueTask<Stream> AcceptAsync() => throw new NotSupportedException();
    }

    private static ClaimsPrincipal AuthenticatedUser(string sid) =>
        new(new ClaimsIdentity([new Claim("sid", sid)], "TestAuth"));

    [Fact]
    public void ClassifyRequest_PostWithEventStreamAccept_StillUsesTierLease()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = "/graphql";
        context.Request.Headers.Accept = "text/event-stream";

        ResourceGroupMiddleware.IsPersistentConnectionRequest(context).ShouldBeFalse();

        // Even GET /graphql without persistent endpoint metadata or server upgrade feature uses tier leases.
        var getContext = new DefaultHttpContext();
        getContext.Request.Method = HttpMethods.Get;
        getContext.Request.Path = "/graphql";
        getContext.Request.Headers.Accept = "text/event-stream";

        ResourceGroupMiddleware.IsPersistentConnectionRequest(getContext).ShouldBeFalse();
    }

    [Fact]
    public void ClassifyRequest_PostWithWebSocketUpgradeHeader_StillUsesTierLease()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = "/graphql";
        context.Request.Headers.Upgrade = "websocket";
        context.Request.Headers.Connection = "Upgrade";
        context.Features.Set<IHttpUpgradeFeature>(new FakeHttpUpgradeFeature(isUpgradable: false));

        ResourceGroupMiddleware.IsPersistentConnectionRequest(context).ShouldBeFalse();

        // Even if an underlying feature reported upgradable on POST, non-GET/CONNECT methods must stay in resource group slots.
        var spoofedPost = new DefaultHttpContext();
        spoofedPost.Request.Method = HttpMethods.Post;
        spoofedPost.Request.Path = "/api/v1/query";
        spoofedPost.Features.Set<IHttpUpgradeFeature>(new FakeHttpUpgradeFeature(isUpgradable: true));

        ResourceGroupMiddleware.IsPersistentConnectionRequest(spoofedPost).ShouldBeFalse();
    }

    [Fact]
    public void ClassifyRequest_EndpointMetadataAndServerUpgradeFeatures_ClassifyLegitimatePersistentConnections()
    {
        var wsGet = new DefaultHttpContext();
        wsGet.Request.Method = HttpMethods.Get;
        wsGet.Features.Set<IHttpUpgradeFeature>(new FakeHttpUpgradeFeature(isUpgradable: true));
        wsGet.SetEndpoint(new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(UpgradeAcceptingMetadata.Instance), "graphql"));
        ResourceGroupMiddleware.IsPersistentConnectionRequest(wsGet).ShouldBeTrue();

        var http2Connect = new DefaultHttpContext();
        http2Connect.SetEndpoint(new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(UpgradeAcceptingMetadata.Instance), "graphql"));
        http2Connect.Request.Method = HttpMethods.Connect;
        http2Connect.Features.Set<IHttpExtendedConnectFeature>(new FakeExtendedConnectFeature(isExtendedConnect: true));
        ResourceGroupMiddleware.IsPersistentConnectionRequest(http2Connect).ShouldBeTrue();

        var mcpGet = new DefaultHttpContext();
        mcpGet.Request.Method = HttpMethods.Get;
        mcpGet.Request.Path = "/mcp";
        mcpGet.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new IngressTransportMetadata(DataSourceTransportFlags.Mcp)),
            "mcp"));
        ResourceGroupMiddleware.IsPersistentConnectionRequest(mcpGet).ShouldBeTrue();

        var mcpPost = new DefaultHttpContext();
        mcpPost.Request.Method = HttpMethods.Post;
        mcpPost.Request.Path = "/mcp";
        mcpPost.Request.Headers.Accept = "text/event-stream";
        mcpPost.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new IngressTransportMetadata(DataSourceTransportFlags.Mcp)),
            "mcp"));
        ResourceGroupMiddleware.IsPersistentConnectionRequest(mcpPost).ShouldBeFalse();

        var explicitPersistent = new DefaultHttpContext();
        explicitPersistent.Request.Method = HttpMethods.Get;
        explicitPersistent.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new PersistentConnectionMetadata(HttpMethods.Get)),
            "sse"));
        ResourceGroupMiddleware.IsPersistentConnectionRequest(explicitPersistent).ShouldBeTrue();
    }

    [Fact]
    public void ClassifyRequest_UpgradeRequestToAnEndpointThatDoesNotAcceptUpgrades_UsesTierLease()
    {
        var dataGet = new DefaultHttpContext();
        dataGet.Request.Method = HttpMethods.Get;
        dataGet.Request.Path = "/api/v1/data/sales/orders";
        dataGet.Request.Headers.Connection = "Upgrade";
        dataGet.Features.Set<IHttpUpgradeFeature>(new FakeHttpUpgradeFeature(isUpgradable: true));
        dataGet.SetEndpoint(new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(), "data"));

        ResourceGroupMiddleware.IsPersistentConnectionRequest(dataGet).ShouldBeFalse();
    }

    [Fact]
    public async Task InvokeAsync_PostWithEventStreamAcceptOrUpgradeHeader_CannotBypassSaturatedTierSlots()
    {
        var options = Options.Create(new GatewayOptions
        {
            ResourceGroups = new ResourceGroupsOptions
            {
                Interactive = new ResourceGroupTierConfigOptions(MaxConcurrency: 1, MaxQueueDepth: 0, TimeoutSeconds: 1)
            }
        });
        using var manager = new ResourceGroupManager(options, NullLogger<ResourceGroupManager>.Instance);
        var limiter = new PersistentConnectionLimiter(options.Value.ResourceGroups);

        // Saturate the Interactive tier slot.
        var interactiveLease = await manager.TryAcquireLeaseAsync(ResourceGroupTier.Interactive, CancellationToken.None);
        interactiveLease.Success.ShouldBeTrue();

        await using var _ = interactiveLease.Lease!;

        var nextInvoked = false;
        var middleware = new ResourceGroupMiddleware(
            _ => { nextInvoked = true; return Task.CompletedTask; },
            manager,
            options,
            NullLogger<ResourceGroupMiddleware>.Instance,
            limiter);

        var postAcceptCtx = new DefaultHttpContext();
        postAcceptCtx.Request.Method = HttpMethods.Post;
        postAcceptCtx.Request.Path = "/graphql";
        postAcceptCtx.Request.Headers.Accept = "text/event-stream";
        postAcceptCtx.Request.Headers.Upgrade = "websocket";
        postAcceptCtx.User = AuthenticatedUser("S-1-5-21-BYPASS");
        postAcceptCtx.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(postAcceptCtx);

        nextInvoked.ShouldBeFalse();
        postAcceptCtx.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
    }
}
