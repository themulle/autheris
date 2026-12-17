using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Autheris.Application.Runtime.Cluster;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Middleware;

/// <summary>Issue #1854: several replicas without shared cluster state fail requests closed; probes and metrics stay reachable.</summary>
public sealed class ClusterTopologyGateMiddlewareTests
{
    private static ClusterPeerState State(ClusterTopologyStatus status, bool enforced = true)
    {
        var state = new ClusterPeerState();
        state.SetEnforced(enforced);
        state.Record(new ClusterTopologyVerdict(status, 2));
        return state;
    }

    private static async Task<(DefaultHttpContext Context, bool NextCalled, string Body)> InvokeAsync(ClusterPeerState? state, string path)
    {
        var nextCalled = false;
        var middleware = new ClusterTopologyGateMiddleware(_ =>
        {
            nextCalled = true;
            return Task.CompletedTask;
        }, state);
        var context = new DefaultHttpContext();
        context.Request.Path = path;
        context.TraceIdentifier = "trace-1";
        context.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(context);

        context.Response.Body.Position = 0;
        var body = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (context, nextCalled, body);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Conflict_rejects_requests_with_503_and_fixed_text()
    {
        var (context, nextCalled, body) = await InvokeAsync(State(ClusterTopologyStatus.Conflict), "/graphql");

        nextCalled.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().ShouldBe(ClusterTopologyGateMiddleware.RetryAfterSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
        context.Response.ContentType.ShouldBe("application/problem+json");
        using var json = JsonDocument.Parse(body);
        json.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ClusterTopologyConflict);
        json.RootElement.GetProperty("title").GetString().ShouldBe(ClusterTopologyGateMiddleware.Title);
        body.ShouldNotContain(System.Environment.MachineName, Case.Insensitive);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/health/ready")]
    [InlineData("/health/live")]
    [InlineData("/metrics")]
    public async Task Health_probes_pass_during_a_conflict(string path)
    {
        var (_, nextCalled, _) = await InvokeAsync(State(ClusterTopologyStatus.Conflict), path);

        nextCalled.ShouldBeTrue();
    }

    [Theory]
    [InlineData(ClusterTopologyStatus.Unknown)]
    [InlineData(ClusterTopologyStatus.SingleNode)]
    [InlineData(ClusterTopologyStatus.Clustered)]
    [InlineData(ClusterTopologyStatus.RolloutOverlap)]
    public async Task Requests_pass_without_a_conflict(ClusterTopologyStatus status)
    {
        var (_, nextCalled, _) = await InvokeAsync(State(status), "/graphql");

        nextCalled.ShouldBeTrue();
    }

    [Fact]
    public async Task A_conflict_in_development_is_not_enforced()
    {
        var (_, nextCalled, _) = await InvokeAsync(State(ClusterTopologyStatus.Conflict, enforced: false), "/graphql");

        nextCalled.ShouldBeTrue();
    }

    [Fact]
    public async Task A_host_without_peer_state_is_never_gated()
    {
        var (_, nextCalled, _) = await InvokeAsync(null, "/graphql");

        nextCalled.ShouldBeTrue();
    }
}
