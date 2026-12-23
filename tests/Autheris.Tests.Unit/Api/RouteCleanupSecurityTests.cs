namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1570: duplicate and legacy routes were removed. The kept twins must keep policy, audit, body limit and anonymous
/// behavior, and no removed route may come back or fall through to a broader route.
/// </summary>
[Trait("Category", "Security")]
public sealed class RouteCleanupSecurityTests
{
    private const long TwoMiB = 2L * 1024 * 1024;

    private static IReadOnlyList<RouteEndpoint> MapAll()
    {
        var services = new ServiceCollection();
        services.AddRouting();
        services.AddLogging();
        services.AddAuthorization();
        using var inner = services.BuildServiceProvider();
        var builder = new RouteInspectorBuilder(new ServiceRecognizingProvider(inner));
        builder.MapCatalogEndpoints();
        builder.MapGovernanceEndpoints();
        builder.MapVirtualFilterEndpoints();
        builder.MapODataEndpoints(new GatewayOptions());
        builder.MapOpenApiDocumentEndpoints();
        builder.MapConsentWorkflowAdminEndpoints();
        builder.MapProductEndpoints();
        return builder.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToList();
    }

    private static RouteEndpoint? Find(IReadOnlyList<RouteEndpoint> endpoints, string method, string pattern) =>
        endpoints.SingleOrDefault(e =>
            string.Equals(e.RoutePattern.RawText, pattern, StringComparison.Ordinal) &&
            (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(method, StringComparer.OrdinalIgnoreCase) ?? false));

    private static RouteEndpoint Require(IReadOnlyList<RouteEndpoint> endpoints, string method, string pattern) =>
        Find(endpoints, method, pattern).ShouldNotBeNull($"{method} {pattern} must be mapped.");

    private static string[] Policies(RouteEndpoint e) =>
        e.Metadata.GetOrderedMetadata<IAuthorizeData>().Select(a => a.Policy ?? string.Empty).Where(p => p.Length > 0).ToArray();

    [Fact]
    public void RemovedAliasRoutes_AreNotRegistered()
    {
        var endpoints = MapAll();
        (string Method, string Pattern)[] removed =
        [
            ("POST", "/api/governance/datasources"),
            ("PUT", "/api/catalog/datasets/{id}/keys"),
            ("PUT", "/api/catalog/datasets/{id}/required-filters"),
            ("PUT", "/api/catalog/datasets/{id}/tags"),
            ("POST", "/api/catalog/datasets/{id}/tags"),
            ("PUT", "/api/catalog/datasets/{id}/discovery"),
            ("GET", "/api/catalog/datasets/{id}/catalog-settings"),
            ("POST", "/api/governance/consents/apply"),
            ("GET", "/odata/v4/$swagger"),
            ("GET", "/docs"),
            ("GET", "/swagger"),
            ("GET", "/odata/v4/$openapi/index"),
            ("GET", "/api/v1/openapi/index"),
            ("GET", "/odata/v4/{domain}/openapi.json"),
            ("GET", "/odata/v4/{domain}/openapi.yaml"),
            ("GET", "/odata/v4/$openapi/schemas/{domain}/{schema}/{tableName}"),
            ("GET", "/ui/swagger/assets/{file}"),
            ("GET", "/.well-known/oauth-authorization-server"),
            ("GET", "/.well-known/openid-configuration"),
            ("GET", "/api/v1/governance/virtual-filters/sync/status"),
            ("POST", "/api/webhooks/config-sync"),
            ("GET", "/api/v1/catalog/domains"),
        ];

        foreach (var (method, pattern) in removed)
        {
            Find(endpoints, method, pattern).ShouldBeNull($"{method} {pattern} must stay removed.");
        }

        endpoints.ShouldNotContain(e => (e.RoutePattern.RawText ?? string.Empty).StartsWith("/api/catalog", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RemovedDatasetStateKeysFiltersPuts_NotMapped()
    {
        var endpoints = MapAll();

        foreach (var suffix in new[] { "state", "keys", "required-filters" })
        {
            Find(endpoints, "PUT", $"/api/v1/catalog/datasets/{{datasetId}}/{suffix}").ShouldBeNull($"PUT .../{suffix} must stay removed.");
            endpoints.ShouldNotContain(e => (e.RoutePattern.RawText ?? string.Empty).EndsWith($"/datasets/{{datasetId}}/{suffix}", StringComparison.Ordinal));
        }

        Require(endpoints, "PATCH", "/api/v1/catalog/datasets/{datasetId}/catalog-settings").ShouldNotBeNull();
        Require(endpoints, "PUT", "/api/v1/catalog/datasets/{datasetId}/definition").ShouldNotBeNull();
    }

    [Fact]
    public void KeptTwinRoutes_HaveSamePolicyAndAuditAsRemovedOnes()
    {
        var endpoints = MapAll();

        // Frozen table: the policy and audit of the removed alias, which the kept twin must match (or exceed).
        (string Method, string Pattern, string? Policy, AuditLevel Level, string EventType)[] kept =
        [
            ("POST", "/api/v1/catalog/datasources", GatewayPolicies.GovernanceAdmin, AuditLevel.Full, AuditEventTypes.AuditConfigChanged),
            ("POST", "/api/v1/governance/consent-manifests/apply", GatewayPolicies.AdminOnly, AuditLevel.Full, AuditEventTypes.ConsentApplied),
            ("GET", "/api/v1/governance/config-sync/status", GatewayPolicies.VirtualFilterRead, AuditLevel.Summarized, AuditEventTypes.CatalogRead),
            ("GET", "/api/v1/openapi/{document?}", null, AuditLevel.Summarized, AuditEventTypes.CatalogRead),
        ];

        foreach (var (method, pattern, policy, level, eventType) in kept)
        {
            var endpoint = Require(endpoints, method, pattern);
            if (policy is not null)
            {
                Policies(endpoint).ShouldContain(policy, $"{method} {pattern}");
            }

            var audit = endpoint.Metadata.GetMetadata<AuditPolicy>().ShouldNotBeNull($"{method} {pattern}");
            audit.Level.ShouldBe(level, $"{method} {pattern}");
            audit.EventType.ShouldBe(eventType, $"{method} {pattern}");
        }
    }

    [Fact]
    public void ConfigSyncWebhook_RemainsAnonymousWithSignatureCheck()
    {
        var endpoints = MapAll();
        var webhook = Require(endpoints, "POST", "/api/v1/governance/virtual-filters/sync/webhook");

        webhook.Metadata.GetMetadata<IAllowAnonymous>().ShouldNotBeNull();
        webhook.Metadata.GetOrderedMetadata<IRequestSizeLimitMetadata>().LastOrDefault()?.MaxRequestBodySize.ShouldBe(TwoMiB);
        var audit = webhook.Metadata.GetMetadata<AuditPolicy>().ShouldNotBeNull();
        audit.Level.ShouldBe(AuditLevel.Full);
        audit.EventType.ShouldBe(AuditEventTypes.AuditConfigChanged);
        Find(endpoints, "POST", "/api/webhooks/config-sync").ShouldBeNull();

        // The only anonymous POST in the virtual filter group is the webhook.
        endpoints
            .Where(e => e.Metadata.GetMetadata<IAllowAnonymous>() is not null &&
                        (e.RoutePattern.RawText ?? string.Empty).Contains("config-sync", StringComparison.OrdinalIgnoreCase))
            .ShouldBeEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("sha256=00")]
    [InlineData("sha256=not-hex")]
    public async Task ConfigSyncWebhook_RejectsMissingOrInvalidSignature(string? signature)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Post;
        context.Request.Body = new MemoryStream("""{"ref":"refs/heads/main"}"""u8.ToArray());
        context.Request.Headers["X-GitHub-Delivery"] = "delivery-1";
        if (signature is not null)
        {
            context.Request.Headers["X-Hub-Signature-256"] = signature;
        }

        var options = Options.Create(new GatewayOptions { VirtualFilters = new VirtualFilterOptions { WebhookSecret = "configured-secret" } });

        // The handler must answer before it touches the service.
        var result = await VirtualFilterEndpoints.HandleConfigSyncWebhookAsync(context, null!, options);

        result.ShouldBeAssignableTo<IStatusCodeHttpResult>()!.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public void RenamedAdminRoutes_KeepPolicies()
    {
        var endpoints = MapAll();

        foreach (var (method, pattern) in new[]
        {
            ("POST", "/api/v1/admin/consent/external-systems/{id:guid}/disable"),
            ("POST", "/api/v1/admin/consent/requests/reroute"),
        })
        {
            var endpoint = Require(endpoints, method, pattern);
            Policies(endpoint).ShouldContain(GatewayPolicies.GovernanceAdmin, pattern);
            endpoint.Metadata.GetMetadata<IAllowAnonymous>().ShouldBeNull(pattern);
            var audit = endpoint.Metadata.GetMetadata<AuditPolicy>().ShouldNotBeNull(pattern);
            audit.Level.ShouldBe(AuditLevel.Full, pattern);
            audit.EventType.ShouldBe(AuditEventTypes.ConsentWorkflowConfigChanged, pattern);
        }
    }

    [Fact]
    public void OldColonVerbRoutes_AreNotRegistered()
    {
        var endpoints = MapAll();

        endpoints.ShouldNotContain(e => (e.RoutePattern.RawText ?? string.Empty).Contains(":disable", StringComparison.Ordinal));
        endpoints.ShouldNotContain(e => (e.RoutePattern.RawText ?? string.Empty).Contains(":reroute", StringComparison.Ordinal));
        endpoints.ShouldNotContain(e => (e.RoutePattern.RawText ?? string.Empty).Contains(":verify", StringComparison.Ordinal));
        Find(endpoints, "POST", "/api/v1/admin/consent/external-systems/{id:guid}:disable").ShouldBeNull();
        Find(endpoints, "POST", "/api/v1/admin/consent/requests:reroute").ShouldBeNull();
        Find(endpoints, "POST", "/api/v1/admin/consent/grant-records:verify").ShouldBeNull();
    }

    [Fact]
    public void ProductSettings_PutKeepsPolicyAndBodyLimit()
    {
        var endpoints = MapAll();
        const string pattern = "/api/v1/products/{productId}/settings";

        var put = Require(endpoints, "PUT", pattern);
        Policies(put).ShouldContain(GatewayPolicies.ProductAccess);
        put.Metadata.GetMetadata<IAllowAnonymous>().ShouldBeNull();
        var audit = put.Metadata.GetMetadata<AuditPolicy>().ShouldNotBeNull();
        audit.Level.ShouldBe(AuditLevel.Full);
        audit.EventType.ShouldBe(AuditEventTypes.ProductSettingsChanged);

        var ownerGroup = Require(endpoints, "PUT", "/api/v1/products/{productId}/owner-group");
        var limit = put.Metadata.GetOrderedMetadata<IRequestSizeLimitMetadata>().LastOrDefault()?.MaxRequestBodySize.ShouldNotBeNull();
        limit.ShouldBe(ownerGroup.Metadata.GetOrderedMetadata<IRequestSizeLimitMetadata>().LastOrDefault()?.MaxRequestBodySize);

        // The removed verb is not registered, so POST never reaches a broader route.
        Find(endpoints, "POST", pattern).ShouldBeNull();
    }

    [Fact]
    public void OutputGuardPrefixes_ContainNoRemovedPrefix_AndCoverKeptCatalogRoutes()
    {
        var root = FindRepoRoot();
        var guard = File.ReadAllText(Path.Combine(root, "src", "Autheris.Api", "Middleware", "AgentOutputGuardMiddleware.cs"));
        var handler = File.ReadAllText(Path.Combine(root, "src", "Autheris.Api", "Middleware", "GatewayExceptionHandler.cs"));

        guard.ShouldNotContain("\"/api/catalog\"");
        handler.ShouldNotContain("\"/api/catalog\"");
        // The guard has no catalog pass-through: catalog routes are guarded like every non-allow-listed route.
        guard.ShouldNotContain("\"/api/v1/catalog\"");
        handler.ShouldContain("\"/api/v1/catalog\"");

        // Every kept catalog route lives under the covered prefix.
        MapAll().Where(e => (e.RoutePattern.RawText ?? string.Empty).Contains("/catalog", StringComparison.Ordinal))
            .ShouldAllBe(e => (e.RoutePattern.RawText ?? string.Empty).StartsWith("/api/v1/catalog", StringComparison.Ordinal) ||
                              !(e.RoutePattern.RawText ?? string.Empty).StartsWith("/api/catalog", StringComparison.Ordinal));
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        dir.ShouldNotBeNull("Autheris.sln not found above test output directory.");
        return dir.FullName;
    }

    // Endpoint handlers take concrete services; every type that is not an inferable body counts as a service here.
    private sealed class ServiceRecognizingProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) =>
            serviceType.IsInterface ||
            (serviceType.IsClass && serviceType.Name.EndsWith("Service", StringComparison.Ordinal)) ||
            serviceType == typeof(TimeProvider) ||
            inner.GetService(serviceType) != null;

        public bool IsKeyedService(Type serviceType, object? serviceKey) => false;
    }

    private sealed class RouteInspectorBuilder(IServiceProvider serviceProvider) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = serviceProvider;

        public ICollection<EndpointDataSource> DataSources { get; } = [];

        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }
}
