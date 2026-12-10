namespace Autheris.Tests.Unit.Hosting;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Hosting;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Shouldly;
using Xunit;

/// <summary>
/// Module SDK convention for the optional <c>Idempotency-Key</c>: a module opts a route in with a marker, and the host applies its own filter to
/// marked routes only (the module cannot reach or change the filter).
/// </summary>
[Trait("Category", "Security")]
public sealed class ModuleIdempotencyKeyConventionTests
{
    [Fact]
    public async Task Marked_module_route_runs_the_host_filter_and_unmarked_route_does_not()
    {
        var calls = 0;
        EndpointFilterDelegate next = _ =>
        {
            calls++;
            return ValueTask.FromResult<object?>(Results.Ok());
        };

        // An invalid key is refused by the host filter before the handler runs; on an unmarked route the header means nothing.
        var marked = Invocation(new ModuleIdempotencyKeyMetadataEndpoint(true).Endpoint);
        var refused = await ModuleEndpointRegistrar.ModuleIdempotencyKeyFilter.InvokeAsync(marked, next);
        var unmarked = Invocation(new ModuleIdempotencyKeyMetadataEndpoint(false).Endpoint);
        await ModuleEndpointRegistrar.ModuleIdempotencyKeyFilter.InvokeAsync(unmarked, next);

        ((IStatusCodeHttpResult)refused!).StatusCode.ShouldBe(StatusCodes.Status428PreconditionRequired);
        calls.ShouldBe(1, "only the unmarked route reached its handler");
    }

    [Fact]
    public void Marked_module_route_carries_the_host_marker()
    {
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "dbt");
        var group = registrar.MapGroup("/api/v1/integrations/dbt");
        group.MapPost("/proposals/{id:guid}/decision", () => Results.Ok())
            .WithModuleAudit(Autheris.Domain.Audit.AuditLevel.Full, "TEST")
            .WithModuleIdempotencyKey();
        group.MapPost("/run-results", () => Results.Ok())
            .WithModuleAudit(Autheris.Domain.Audit.AuditLevel.Full, "TEST");

        var endpoints = app.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToList();

        endpoints.Single(e => e.RoutePattern.RawText!.EndsWith("/decision", System.StringComparison.Ordinal))
            .Metadata.GetMetadata<IdempotencyKeyMetadata>().ShouldNotBeNull();
        endpoints.Single(e => e.RoutePattern.RawText!.EndsWith("/run-results", System.StringComparison.Ordinal))
            .Metadata.GetMetadata<IdempotencyKeyMetadata>().ShouldBeNull();
    }

    private static DefaultEndpointFilterInvocationContext Invocation(Endpoint endpoint)
    {
        var context = new DefaultHttpContext();
        context.SetEndpoint(endpoint);
        context.Request.Method = "POST";
        context.Request.Headers["Idempotency-Key"] = "not a valid key!";
        return new DefaultEndpointFilterInvocationContext(context);
    }

    private sealed class ModuleIdempotencyKeyMetadataEndpoint(bool marked)
    {
        public Endpoint Endpoint { get; } = new(
            _ => Task.CompletedTask,
            marked ? new EndpointMetadataCollection(ModuleIdempotencyKeyMetadata.Instance) : EndpointMetadataCollection.Empty,
            "module-route");
    }
}
