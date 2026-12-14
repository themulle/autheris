namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The governance writes of #1771 require a precondition: <c>If-Match</c>, or <c>If-None-Match: *</c> to create. A request with neither is
/// refused 428 only where the route refuses it as a failed precondition (after authorization); a malformed or conflicting precondition is 412.
/// </summary>
[Trait("Category", "Security")]
public sealed class RequiredIfMatchRouteTests
{
    private static List<RouteEndpoint> MapAll() =>
        MapRoutes(app =>
        {
            app.MapProductEndpoints();
            app.MapClassificationAdminEndpoints();
            app.MapConsentWorkflowAdminEndpoints();
            app.MapUsageEndpoints();
            app.MapVirtualFilterEndpoints();
            app.MapCallerAttributeAdminEndpoints();
            app.MapGovernanceDomainEndpoints();
            app.MapCatalogEndpoints();
            return app.MapConsentApiEndpoints();
        });

    public static TheoryData<string, string> RequiredRoutes => new()
    {
        { "PUT", "/api/v1/governance/virtual-filters/{name}" },
        { "PUT", "/api/v1/governance/filter-profiles/{name}" },
        { "PUT", "/api/v1/governance/caller-attributes/{name}" },
        { "PUT", "/api/v1/governance/caller-attributes/service-sets" },
        { "PUT", "/api/v1/products/{productId}" },
        { "PUT", "/api/v1/products/{productId}/owner-group" },
        { "PUT", "/api/v1/products/{productId}/settings" },
        { "PUT", "/api/v1/governance/classifications/{code}" },
        { "PUT", "/api/v1/governance/classifications/{code}/mask-rule" },
        { "PUT", "/api/v1/admin/consent/routes/{scopeKind}/{scopeRef}" },
        { "PUT", "/api/v1/admin/consent/external-systems/{id:guid}" },
        { "PUT", "/api/v1/governance/deputies/sources/{source}/relations/{externalId}" },
        { "POST", "/api/v1/usage/tariffs/{dataSource}/versions" },
        { "PUT", "/api/v1/governance/domains/{id:guid}/owner-group" },
        { "PATCH", "/api/v1/catalog/datasets/{datasetId}/catalog-settings" },
    };

    [Theory]
    [MemberData(nameof(RequiredRoutes))]
    public async Task Missing_precondition_returns_428_on_every_required_route(string method, string pattern)
    {
        var endpoint = Find(method, pattern);
        endpoint.Metadata.GetMetadata<IfMatchMetadata>().ShouldNotBeNull();

        // A route refuses a missing precondition as a failed one (after its authorization); the answer then is 428, never 412.
        var context = Context();
        context.SetEndpoint(endpoint);
        var (status, body) = await ExecuteAsync(context, IfMatchPrecondition.Failed(context));

        status.ShouldBe(StatusCodes.Status428PreconditionRequired);
        body.ShouldContain("PRECONDITION_REQUIRED");
    }

    [Fact]
    public async Task Failed_precondition_with_a_header_stays_412_and_leaks_no_state()
    {
        var endpoint = Find("PUT", "/api/v1/products/{productId}");
        var context = Context();
        context.SetEndpoint(endpoint);
        context.Request.Headers.IfMatch = "\"7\"";

        var (status, body) = await ExecuteAsync(context, IfMatchPrecondition.Failed(context));

        status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        body.ShouldContain("PRECONDITION_FAILED");
        body.ShouldNotContain("\"7\"");
    }

    [Fact]
    public void Unauthorized_caller_without_precondition_gets_403_not_428()
    {
        // The required precondition is read after the role check: a refused role answers before TryRead is reached, and a deferred read never
        // answers anything itself (the service authorizes first, then refuses the never-matching list).
        var context = Context();
        var expected = IfMatchPrecondition.ReadDeferred(context);

        EntityTagMatch.Matches(expected, "1").ShouldBeFalse();
        EntityTagMatch.Matches(expected, null).ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK, "nothing is answered before the service's authorization");
    }

    [Fact]
    public void If_none_match_star_creates_only()
    {
        var context = Context();
        context.Request.Headers.IfNoneMatch = "*";

        IfMatchPrecondition.TryRead(context, required: true, out var expected, out var error).ShouldBeTrue();

        error.ShouldBeNull();
        EntityTagMatch.Matches(expected, null).ShouldBeTrue();
        EntityTagMatch.Matches(expected, "1").ShouldBeFalse();
    }

    [Fact]
    public void If_none_match_star_on_existing_resource_returns_412_without_write()
    {
        var context = Context();
        context.Request.Headers.IfNoneMatch = "*";

        var expected = IfMatchPrecondition.ReadDeferred(context);

        EntityTagMatch.Matches(expected, "3").ShouldBeFalse();
        IfMatchPrecondition.HasPrecondition(context).ShouldBeTrue("a refusal answers 412, not 428");
    }

    [Theory]
    [InlineData("\"1\"", "*")]
    [InlineData(null, "\"1\"")]
    [InlineData(null, "*, \"1\"")]
    public void Both_precondition_headers_or_other_if_none_match_return_412(string? ifMatch, string ifNoneMatch)
    {
        var context = Context();
        if (ifMatch is not null)
        {
            context.Request.Headers.IfMatch = ifMatch;
        }

        context.Request.Headers.IfNoneMatch = ifNoneMatch;

        IfMatchPrecondition.TryRead(context, required: true, out _, out var error).ShouldBeFalse();
        ((IStatusCodeHttpResult)error!).StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        EntityTagMatch.Matches(IfMatchPrecondition.ReadDeferred(context), null).ShouldBeFalse();
    }

    [Fact]
    public void Product_create_without_header_is_create_only()
    {
        var expected = IfMatchPrecondition.ReadDeferred(Context(), EntityTagMatch.CreateOnly);

        EntityTagMatch.Matches(expected, null).ShouldBeTrue("a product that does not exist yet may be created without a precondition");
        EntityTagMatch.Matches(expected, "4").ShouldBeFalse("an existing product is refused (answered 428 on the route)");
    }

    [Fact]
    public void Absent_sentinel_matches_only_a_missing_resource_and_cannot_be_sent()
    {
        EntityTagMatch.Matches(EntityTagMatch.CreateOnly, null).ShouldBeTrue();
        EntityTagMatch.Matches(EntityTagMatch.CreateOnly, "x").ShouldBeFalse();
        EntityTagMatch.Matches([EntityTagMatch.Any], null).ShouldBeFalse();

        var context = Context();
        context.Request.Headers.IfMatch = "\"" + EntityTagMatch.Absent + "\"";
        IfMatchPrecondition.TryRead(context, required: true, out _, out var error).ShouldBeFalse("the sentinel is outside the entity tag grammar");
        ((IStatusCodeHttpResult)error!).StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
    }

    private static DefaultHttpContext Context()
    {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static async Task<(int Status, string Body)> ExecuteAsync(HttpContext context, IResult result)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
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
