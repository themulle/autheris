namespace Autheris.Tests.Unit.Api;

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The dbt Cloud webhook on its versioned route: anonymous, HMAC verified before the body is read or any handler resolved.</summary>
[Trait("Category", "Security")]
public sealed class DbtCloudWebhookTests
{
    private const string Secret = "dbt-cloud-secret-for-v1-route-tests";
    private const string Payload = """{"eventId":"evt_9","eventType":"job_run.completed"}""";
    private const string V1Route = "/api/v1/webhooks/dbt-cloud";

    private sealed class RecordingHandler : IDbtCloudWebhookHandler
    {
        public int Calls { get; private set; }

        public Task<DbtWebhookProcessingResult> HandleVerifiedAsync(string payload, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new DbtWebhookProcessingResult(true, "Processed", "job_run.completed", 1L));
        }
    }

    private sealed class TrackingStream(byte[] data) : MemoryStream(data)
    {
        public bool WasRead { get; private set; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            WasRead = true;
            return base.Read(buffer, offset, count);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WasRead = true;
            return base.ReadAsync(buffer, cancellationToken);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            WasRead = true;
            return base.ReadAsync(buffer, offset, count, cancellationToken);
        }
    }

    private sealed class RouteHost : IEndpointRouteBuilder, IDisposable
    {
        private readonly ServiceProvider _provider = new ServiceCollection().AddRouting().AddLogging().AddAuthorization().BuildServiceProvider();

        public IServiceProvider ServiceProvider => _provider;
        public System.Collections.Generic.ICollection<EndpointDataSource> DataSources { get; } = new System.Collections.Generic.List<EndpointDataSource>();
        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
        public void Dispose() => _provider.Dispose();
    }

    private static string Hex(string payload, string secret) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(payload)));

    private static async Task<(int Status, RecordingHandler Handler, TrackingStream Body, int Resolutions)> InvokeAsync(string? signature)
    {
        var handler = new RecordingHandler();
        var resolutions = 0;
        var services = new ServiceCollection();
        services.AddSingleton<Microsoft.Extensions.Logging.ILoggerFactory>(NullLoggerFactory.Instance);
        services.AddSingleton<Autheris.Application.State.IDistributedClusterStateProvider>(new Autheris.Application.State.InMemoryClusterStateProvider());
        services.AddScoped<IDbtCloudWebhookHandler>(_ =>
        {
            resolutions++;
            return handler;
        });
        services.AddSingleton<IOptions<GatewayOptions>>(Options.Create(new GatewayOptions { Dbt = new DbtOptions { WebhookSecret = Secret } }));

        using var host = new RouteHost();
        WebhookEndpoints.MapWebhookEndpoints(host, new GatewayOptions());
        var routes = host.DataSources.SelectMany(ds => ds.Endpoints).OfType<RouteEndpoint>().ToList();
        routes.ShouldNotContain(e => string.Equals(e.RoutePattern.RawText, "/api/webhooks/dbt-cloud", StringComparison.Ordinal));
        var endpoint = routes.Single(e => string.Equals(e.RoutePattern.RawText, V1Route, StringComparison.Ordinal));
        endpoint.Metadata.GetMetadata<IAllowAnonymous>().ShouldNotBeNull();

        var stream = new TrackingStream(Encoding.UTF8.GetBytes(Payload));
        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider().CreateScope().ServiceProvider };
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = V1Route;
        context.Request.Body = stream;
        context.Request.ContentLength = stream.Length;
        context.Response.Body = new MemoryStream();
        if (signature is not null)
        {
            context.Request.Headers["X-Dbt-Signature"] = signature;
        }

        await endpoint.RequestDelegate!(context);
        return (context.Response.StatusCode, handler, stream, resolutions);
    }

    [Fact]
    public async Task V1Path_InvalidSignature_Rejected()
    {
        // SEC-1624-09
        var result = await InvokeAsync(Hex(Payload, "wrong-secret"));

        result.Status.ShouldBe(StatusCodes.Status401Unauthorized);
        result.Handler.Calls.ShouldBe(0);
        result.Resolutions.ShouldBe(0);
    }

    [Fact]
    public async Task V1Path_IsAnonymousAndHmacVerifiedBeforeBodyParse()
    {
        // SEC-1624-09: no signature means 401 before the body is read or the handler is resolved; a valid one reaches the handler.
        var unsigned = await InvokeAsync(null);
        unsigned.Status.ShouldBe(StatusCodes.Status401Unauthorized);
        unsigned.Body.WasRead.ShouldBeFalse();
        unsigned.Resolutions.ShouldBe(0);

        var valid = await InvokeAsync(Hex(Payload, Secret));
        valid.Status.ShouldBe(StatusCodes.Status200OK);
        valid.Handler.Calls.ShouldBe(1);
    }
}
