using System;
using System.Net.Http;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;

namespace Autheris.Tests.Integration;

public class AuditEndpointCoverageTests : IClassFixture<AuditEndpointCoverageTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    private static readonly HashSet<string> ApprovedExemptionPrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "/health",
        "/metrics",
        "/",
        "/getting-started",
        "/docs",
        "/ui/bcp",
        "/ui/swagger",
        "/odata/v4/$swagger",
        "/swagger"
    };

    /// <summary>
    /// FR-03: every route with AuditLevel.Delegated skips the central success audit and relies on its own domain audit.
    /// Each such route must be reviewed and listed here with a justification; a new Delegated route fails CI until then.
    /// Key format: "METHOD pattern" (HTTP methods sorted, joined by ',', or "ANY").
    /// </summary>
    private const string UsageReadJustification =
        "UsageReportService writes the USAGE_REPORT_READ record for every report read; " +
        "denials, failures and exceptions are finalized by AccessAuditMiddleware.";

    private const string DiscoveryArtifactJustification =
        "DiscoveryArtifactService writes the CATALOG_DISCOVERY_ARTIFACTS_CHANGED record with before/after hashes for every change; " +
        "denials, failures and exceptions are finalized by AccessAuditMiddleware.";

    private const string DocLinkJustification =
        "DocLinkService writes the DOC_LINKS_CHANGED / DOC_VISIBILITY_CHANGED record fail-closed with before/after targets and rolls the change back if the record cannot be written; " +
        "denials, failures and exceptions are finalized by AccessAuditMiddleware.";

    private static readonly Dictionary<string, string> ApprovedDelegatedRoutes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["PUT /api/v1/docs/apps/{appId}/documents/{category}/{docId}/links"] = DocLinkJustification,
        ["PUT /api/v1/docs/apps/{appId}/links"] = DocLinkJustification,
        ["PUT /api/v1/docs/apps/{appId}/documents/{category}/{docId}/discovery"] = DocLinkJustification,
        ["POST /api/v1/authz/explain"] =
            "AccessExplanationService writes the AUTHZ_EXPLAIN record fail-closed for every outcome; " +
            "HTTP denials, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["GET /api/v1/authz/objects/{datasetId}/grants"] =
            "AccessExplanationService writes the AUTHZ_GRANTS_LIST record fail-closed for every outcome; " +
            "HTTP denials, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["POST /api/v1/jobs/query"] =
            "AsyncQueryJobManager.SubmitJobAsync writes the ASYNC_JOB_SUBMITTED ALLOW record fail-closed before enqueueing; " +
            "denials, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["GET /api/v1/jobs/{jobId}/result"] =
            "AsyncQueryJobManager.GetJobResultStreamAsync writes ASYNC_JOB_DOWNLOADED fail-closed before returning a stream; " +
            "IDOR attempts record ASYNC_JOB_ACCESS_DENIED; other failures are finalized by AccessAuditMiddleware.",
        ["DELETE /api/v1/jobs/{jobId}"] =
            "AsyncQueryJobManager.CancelJobAsync writes ASYNC_JOB_CANCELLED; IDOR attempts record ASYNC_JOB_ACCESS_DENIED; " +
            "other failures are finalized by AccessAuditMiddleware.",
        ["POST /api/v1/catalog/datasources/{id}/test"] =
            "DatasourceTestingService writes DATASOURCE_TEST_REQUESTED and DATASOURCE_TESTED fail-closed around the probe; " +
            "denials, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["POST /api/v1/products/sync/webhook/{tenant}"] =
            "ProductSyncWebhookService writes the PRODUCT_SYNC_WEBHOOK_RECEIVED record fail-closed on accepted deliveries with the route-bound tenant; " +
            "rejections, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["POST /api/admin/tokens/revoke"] =
            "TokenRevocationEndpoints writes the TOKEN_REVOKED record itself after revocation; " +
            "403/401/errors are finalized by AccessAuditMiddleware.",
        ["POST /api/admin/tenant-registry/{tenantId}/resolve-collision"] =
            "TenantRegistryAdminEndpoints writes the TENANT_COLLISION_RESOLVED record itself after the resolution; " +
            "403/401/errors are finalized by AccessAuditMiddleware.",
        ["GET /api/v1/authz/subjects/{subject}/effective-access"] =
            "EffectiveAccessService writes the AUTHZ_EFFECTIVE_ACCESS_REPORT record (ALLOW or DENY per outcome) through the audit writer; " +
            "HTTP denials, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["GET /api/v1/usage/users"] = UsageReadJustification,
        ["GET /api/v1/usage/groups"] = UsageReadJustification,
        ["GET /api/v1/usage/tenant"] = UsageReadJustification,
        ["GET /api/v1/usage/tables/{datasetId}"] = UsageReadJustification,
        ["GET /api/v1/usage/sources"] = UsageReadJustification,
        ["GET /api/v1/usage/applications"] = UsageReadJustification,
        ["GET /api/v1/usage/grants/{grantId}"] = UsageReadJustification,
        ["DELETE /api/v1/usage/users/{userSid}"] =
            "UsageReportService writes the USAGE_DATA_ERASED record for the erasure; " +
            "denials, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["PUT /api/v1/catalog/datasets/{id}/discovery-artifacts"] = DiscoveryArtifactJustification,
        ["DELETE /api/v1/catalog/datasets/{id}/discovery-artifacts"] = DiscoveryArtifactJustification,
        ["GET /api/v1/catalog/datasets/{id}/samples"] =
            "DiscoveryArtifactService writes the METADATA_SAMPLE_READ record when samples are served; " +
            "denials, failures and exceptions are finalized by AccessAuditMiddleware.",
        ["ANY /graphql/{**slug}"] =
            "GraphQL data access is audited by GatewayExecutionService, which records a per-table ALLOW/DENY decision for every table a query touches; " +
            "HTTP-level denials (401/403/429/5xx) and exceptions are finalized by AccessAuditMiddleware. " +
            "Residual gap: parse, validation, depth and cost rejections and introspection return HTTP 200 with GraphQL errors, " +
            "are not audited, and read no data.",
    };

    public AuditEndpointCoverageTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development");
            base.ConfigureWebHost(builder);
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("AuditEndpointCoverageTests"),
                ["Gateway:GraphQL:EnableBananaCakePop"] = "true",
                ["Gateway:WebSql:Enabled"] = "true",
            });
        }
    }

    private List<RouteEndpoint> GetRouteEndpoints()
    {
        using var client = _factory.CreateClient();
        var dataSource = _factory.Services.GetRequiredService<EndpointDataSource>();
        return dataSource.Endpoints.OfType<RouteEndpoint>().ToList();
    }

    [Fact]
    public void All_RouteEndpoints_MustHave_AuditPolicy_Or_AuditExemption()
    {
        var endpoints = GetRouteEndpoints();
        var unclassified = new List<string>();

        foreach (var ep in endpoints)
        {
            var policy = ep.Metadata.GetMetadata<AuditPolicy>();
            var exemption = ep.Metadata.GetMetadata<AuditExemption>();
            var pattern = ep.RoutePattern.RawText ?? "(empty)";

            if (policy == null && exemption == null)
            {
                unclassified.Add(pattern);
            }
        }

        unclassified.ShouldBeEmpty(
            $"L-9 Violation: Found unclassified endpoints without AuditPolicy or AuditExemption:\n{string.Join("\n", unclassified.Distinct())}");
    }

    [Fact]
    public void AuditExemptions_MustOnlyBe_ApprovedOperationalRoutes()
    {
        var endpoints = GetRouteEndpoints();
        var disallowedExemptions = new List<string>();

        foreach (var ep in endpoints)
        {
            var exemption = ep.Metadata.GetMetadata<AuditExemption>();
            if (exemption != null)
            {
                var pattern = ep.RoutePattern.RawText ?? "/";
                bool isApproved = ApprovedExemptionPrefixes.Any(p =>
                    p == "/" ? pattern == "/" : pattern.StartsWith(p, StringComparison.OrdinalIgnoreCase));

                if (!isApproved)
                {
                    disallowedExemptions.Add($"{pattern} (Justification: {exemption.Justification})");
                }
            }
        }

        disallowedExemptions.ShouldBeEmpty(
            $"Found unapproved AuditExemptions outside the allowlist:\n{string.Join("\n", disallowedExemptions)}");
    }

    private static string RouteKey(RouteEndpoint ep)
    {
        var methods = ep.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods;
        var method = methods is { Count: > 0 } ? string.Join(',', methods.OrderBy(m => m, StringComparer.Ordinal)) : "ANY";
        return $"{method} {ep.RoutePattern.RawText ?? "/"}";
    }

    [Fact]
    public void DelegatedAuditRoutes_MustBeExplicitlyReviewedAndJustified()
    {
        var delegated = GetRouteEndpoints()
            .Where(ep => ep.Metadata.GetMetadata<AuditPolicy>()?.Level == AuditLevel.Delegated)
            .Select(RouteKey)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var unreviewed = delegated
            .Where(k => !ApprovedDelegatedRoutes.TryGetValue(k, out var why) || string.IsNullOrWhiteSpace(why))
            .ToList();

        unreviewed.ShouldBeEmpty(
            $"FR-03 Violation: Delegated audit routes without an approved justification (add to {nameof(ApprovedDelegatedRoutes)} after review):\n{string.Join("\n", unreviewed)}");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task No_cross_tenant_rows()
    {
        using (var scope = _factory.Services.CreateScope())
        {
            var audit = scope.ServiceProvider.GetRequiredService<Autheris.Application.Common.Interfaces.IAuditLogRepository>();
            foreach (var tenant in new[] { "tenant-default", "other-tenant" })
            {
                await audit.RecordAuditEventAsync(new Autheris.Domain.Model.AuditLogEntry
                {
                    TenantId = new Autheris.Domain.Common.TenantId(tenant),
                    TargetTable = "default.sales.orders",
                    EventType = AuditEventTypes.PermissionApproved,
                    ActorSid = new Autheris.Domain.Common.Sid("S-1-5-21-SEED"),
                    Decision = "ALLOW"
                });
            }
        }

        using var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-GOV");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", "tenant-default");

        var response = await client.GetAsync("/api/v1/governance/audit?pageSize=200");
        response.StatusCode.ShouldBe(System.Net.HttpStatusCode.OK);
        var items = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("items").EnumerateArray().ToList();
        items.ShouldNotBeEmpty();
        items.ShouldAllBe(i => i.GetProperty("tenantId").GetString() == "tenant-default");

        // a foreign tenant is not selectable by a non-ClusterAdmin caller: the header is refused, the legacy query is not a selector
        using var foreignHeader = new HttpRequestMessage(HttpMethod.Get, "/api/v1/governance/audit");
        foreignHeader.Headers.Add("X-Tenant-ID", "other-tenant");
        (await client.SendAsync(foreignHeader)).StatusCode.ShouldBe(System.Net.HttpStatusCode.Forbidden);
        (await client.GetAsync("/api/v1/governance/audit?scope=platform")).StatusCode.ShouldBe(System.Net.HttpStatusCode.Forbidden);
    }
}
