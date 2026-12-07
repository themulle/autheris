namespace Autheris.Tests.Unit.Audit;

using Autheris.Api.Endpoints;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>The explain service writes its own fail-closed records, so the endpoints delegate the audit record to it.</summary>
public sealed class AuthorizationExplainEndpointAuditTests
{
    private sealed class PermissiveProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) => serviceType.IsInterface || inner.GetService(serviceType) != null;

        public bool IsKeyedService(Type serviceType, object? serviceKey) => false;
    }

    private sealed class TestRouteBuilder(IServiceProvider serviceProvider) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = serviceProvider;

        public ICollection<EndpointDataSource> DataSources { get; } = [];

        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }

    [Theory]
    [InlineData("/api/v1/authz/explain", AuditEventTypes.AuthzExplain)]
    [InlineData("/api/v1/authz/objects/{datasetId}/grants", AuditEventTypes.AuthzGrantsList)]
    public void Explain_endpoints_delegate_their_audit_record_to_the_service(string route, string eventType)
    {
        var services = new ServiceCollection();
        services.AddRouting();
        services.AddAuthorization();
        var routes = new TestRouteBuilder(new PermissiveProvider(services.BuildServiceProvider()));
        routes.MapAuthorizationExplainEndpoints();

        var endpoint = routes.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == route);

        var policy = endpoint.Metadata.GetMetadata<AuditPolicy>().ShouldNotBeNull();
        policy.Level.ShouldBe(AuditLevel.Delegated);
        policy.EventType.ShouldBe(eventType);
    }
    private sealed class NotFoundExplanationService : IAccessExplanationService
    {
        public Task<ExplainResult> ExplainAsync(Autheris.Domain.Security.SecurityPrincipalContext caller, ExplainRequest request, CancellationToken ct = default) =>
            Task.FromResult(new ExplainResult(ExplainOutcome.NotFound));

        public Task<GrantsListResult> ListGrantsAsync(Autheris.Domain.Security.SecurityPrincipalContext caller, string? objectName, CancellationToken ct = default) =>
            Task.FromResult(new GrantsListResult(ExplainOutcome.NotFound));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenAndUnknownDataset_IdenticalResponse()
    {
        // SEC-1625-22: hidden-by-policy, unknown and other-tenant datasets all come back as the same NotFound outcome and body.
        var service = new NotFoundExplanationService();

        async Task<(int Status, string Body, string? ContentType)> CallAsync(string datasetId)
        {
            var http = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
            http.Response.Body = new MemoryStream();
            var result = await AuthorizationExplainEndpoints.ListGrantsAsync(datasetId, http, service, CancellationToken.None);
            await result.ExecuteAsync(http);
            http.Response.Body.Position = 0;
            return (http.Response.StatusCode, await new StreamReader(http.Response.Body).ReadToEndAsync(), http.Response.ContentType);
        }

        var hidden = await CallAsync("sales.dbo.hidden");
        var unknown = await CallAsync("sales.dbo.unknown");

        hidden.Status.ShouldBe(StatusCodes.Status404NotFound);
        unknown.Status.ShouldBe(hidden.Status);
        unknown.ContentType.ShouldBe(hidden.ContentType);
        static string Normalize(string body) => System.Text.RegularExpressions.Regex.Replace(body, "\"(correlationId|traceId)\":\"[^\"]*\"", "\"$1\":\"x\"");
        Normalize(unknown.Body).ShouldBe(Normalize(hidden.Body));
        hidden.Body.ShouldNotContain("sales");
    }
}
