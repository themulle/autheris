namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// Route-level write safety: every approval decision route takes the optional Idempotency-Key, every governance write that honours
/// <c>If-Match</c> carries the marker, and a failed precondition has exactly one code on every route.
/// </summary>
[Trait("Category", "Security")]
public sealed class WriteSafetyRouteMetadataTests
{
    private static List<RouteEndpoint> MapAll() =>
        MapRoutes(app =>
        {
            app.MapGovernanceEndpoints();
            app.MapGovernanceClassificationEndpoints();
            app.MapHitLEndpoints();
            app.MapGovernancePlanEndpoints();
            app.MapProductEndpoints();
            app.MapClassificationAdminEndpoints();
            app.MapConsentWorkflowAdminEndpoints();
            app.MapUsageEndpoints();
            return app.MapConsentApiEndpoints();
        });

    [Theory]
    [InlineData("/api/v1/governance/access-profiles/{id}/assignments/{assignmentId:guid}/decision")]
    [InlineData("/api/v1/governance/consent-manifests/proposals/{id:guid}/decision")]
    [InlineData("/api/v1/governance/classification/proposals/{proposalId:guid}/decision")]
    [InlineData("/api/v1/governance/hitl/tickets/{ticketId}/decision")]
    [InlineData("/api/v1/governance/plans/{planId}/confirm")]
    [InlineData("/api/v1/governance/plans/{planId}/apply")]
    public void Decision_routes_carry_idempotency_key_filter(string pattern)
    {
        var endpoint = Find("POST", pattern);

        endpoint.Metadata.GetMetadata<IdempotencyKeyMetadata>().ShouldNotBeNull();
        endpoint.Metadata.GetMetadata<Microsoft.AspNetCore.Authorization.IAuthorizeData>().ShouldNotBeNull("replay still runs after the route policy");
    }

    [Theory]
    [InlineData("PUT", "/api/v1/products/{productId}")]
    [InlineData("PUT", "/api/v1/products/{productId}/owner-group")]
    [InlineData("PUT", "/api/v1/products/{productId}/settings")]
    [InlineData("PUT", "/api/v1/governance/classifications/{code}")]
    [InlineData("PUT", "/api/v1/governance/classifications/{code}/mask-rule")]
    [InlineData("PUT", "/api/v1/admin/consent/routes/{scopeKind}/{scopeRef}")]
    [InlineData("PUT", "/api/v1/admin/consent/external-systems/{id:guid}")]
    [InlineData("PUT", "/api/v1/governance/deputies/sources/{source}/relations/{externalId}")]
    [InlineData("POST", "/api/v1/usage/tariffs/{dataSource}/versions")]
    public void If_match_targets_carry_the_marker(string method, string pattern)
    {
        var endpoint = Find(method, pattern);

        endpoint.Metadata.GetMetadata<IfMatchMetadata>().ShouldNotBeNull();
    }

    [Fact]
    public async Task Precondition_failed_uses_one_code_and_leaks_no_state()
    {
        typeof(ApiErrorCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral)
            .Select(f => (string?)f.GetRawConstantValue())
            .ShouldNotContain("VERSION_MISMATCH");

        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Response.Body = new MemoryStream();
        await IfMatchPrecondition.Failed(context).ExecuteAsync(context);
        context.Response.Body.Position = 0;
        var body = await new StreamReader(context.Response.Body).ReadToEndAsync();

        context.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        body.ShouldContain("\"" + ApiErrorCodes.PreconditionFailed + "\"");
        body.ShouldContain("The resource was changed in the meantime.");
    }

    [Fact]
    public void Malformed_deferred_precondition_never_matches_an_entity_tag()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.IfMatch = "not-quoted";

        var expected = IfMatchPrecondition.ReadDeferred(context);

        expected.ShouldNotBeNull();
        Autheris.Application.Common.EntityTagMatch.Matches(expected, "1").ShouldBeFalse();
        Autheris.Application.Common.EntityTagMatch.Matches(expected, null).ShouldBeFalse();
    }

    private static RouteEndpoint Find(string method, string pattern) =>
        MapAll().Single(e => string.Equals(e.RoutePattern.RawText, pattern, StringComparison.Ordinal)
            && (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(method) ?? false));

    private static List<RouteEndpoint> MapRoutes(Func<IEndpointRouteBuilder, IEndpointRouteBuilder> map)
    {
        var builder = new RouteRecorder(new AnyServiceProvider(new ServiceCollection().AddLogging().BuildServiceProvider()));
        map(builder);
        return builder.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToList();
    }

    private sealed class RouteRecorder(IServiceProvider sp) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider => sp;

        public ICollection<EndpointDataSource> DataSources { get; } = [];

        public Microsoft.AspNetCore.Builder.IApplicationBuilder CreateApplicationBuilder() => throw new NotSupportedException();
    }

    /// <summary>Treats every non-primitive handler parameter as a service, so endpoints can be built without a body inference failure.</summary>
    private sealed class AnyServiceProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) => true;

        public bool IsKeyedService(Type serviceType, object? serviceKey) => true;
    }
}
