using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Api.Endpoints;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1781: every route that requires an administration policy acts on the request tenant, so a canonical ClusterAdmin must name it with the
/// X-Tenant-ID header (TenantSelectionMiddleware). A route may leave that rule only through a reviewed declaration (WithClusterWideScope or
/// WithTenantSelectionInHandler); the declarations are pinned here, so a new exemption is a visible change of this file.
/// </summary>
[Collection("HostStartupSequential")]
[Trait("Category", "Security")]
public sealed class TenantSelectionCoverageTests
{
    private static readonly HashSet<string> ReviewedDeclarations = new(StringComparer.Ordinal)
    {
        // Objects that belong to no tenant, or routes that name the tenant they act on.
        "DELETE /api/v1/admin/trusted-documents/{appId}/{version}|ClusterWide",
        "GET /api/v1/admin/trusted-documents/|ClusterWide",
        "GET /api/v1/admin/trusted-documents/{appId}|ClusterWide",
        "PUT /api/v1/admin/trusted-documents/{appId}/{version}|ClusterWide",
        "POST /api/v1/admin/tenant-registry/{tenantId}/resolve-collision|ClusterWide",
        "DELETE /api/v1/docs/tenants/{tenantId}|ClusterWide",
        "POST /api/v1/docs/sync|ClusterWide",
        "GET /api/v1/admin/authz/migration-report|ClusterWide",
        "GET /api/v1/governance/sunsetting/rules|ClusterWide",
        "POST /api/v1/governance/sunsetting/rules|ClusterWide",
        "POST /api/v1/governance/sunsetting/evaluate|ClusterWide",
        // A ClusterAdmin acts on every data source and revokes tokens globally; tenant administrators are confined by the handler.
        "GET /api/v1/catalog/datasources|ClusterWide",
        "POST /api/v1/catalog/datasources|ClusterWide",
        "POST /api/v1/catalog/datasources/{id}/test|ClusterWide",
        "POST /api/v1/admin/tokens/revoke|ClusterWide",
        // Tariffs also serve the global bucket (scope=global); the handler requires the header for the tenant form.
        "GET /api/v1/usage/tariffs|SelectedInHandler",
        "GET /api/v1/usage/tariffs/{dataSource}/versions|SelectedInHandler",
        "POST /api/v1/usage/tariffs/{dataSource}/versions|SelectedInHandler",
    };

    [Fact]
    public void Tenant_scope_declarations_are_reviewed()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var declared = inventory.Routes
            .Where(r => r.Metadata.GetMetadata<TenantScopeMetadata>() is not null)
            .Select(r => $"{Describe(r)}|{r.Metadata.GetMetadata<TenantScopeMetadata>()!.Scope}")
            .ToHashSet(StringComparer.Ordinal);

        declared.Except(ReviewedDeclarations).OrderBy(d => d, StringComparer.Ordinal).ToList()
            .ShouldBeEmpty("A route left the single-tenant rule without review: pin it in ReviewedDeclarations with the reason in a comment.");
        ReviewedDeclarations.Except(declared).OrderBy(d => d, StringComparer.Ordinal).ToList()
            .ShouldBeEmpty("A reviewed declaration no longer exists: remove it from ReviewedDeclarations.");
    }

    [Fact]
    public void Administration_routes_require_the_tenant_header_by_default()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var singleTenant = inventory.Routes.Count(r => TenantScopeEndpointExtensions.ResolveTenantScope(r) == TenantScope.SingleTenant);
        singleTenant.ShouldBeGreaterThan(60, "The runtime inventory resolved too few single-tenant administration routes.");

        foreach (var route in new[]
                 {
                     "POST /api/v1/lifecycle/deprovision",
                     "GET /api/v1/governance/rights/{realmId}/",
                     "POST /api/v1/governance/rights/{realmId}/",
                     "DELETE /api/v1/governance/rights/{realmId}/",
                     "GET /api/v1/governance/effective-filters",
                     "GET /api/v1/usage/users",
                     "DELETE /api/v1/usage/users/{userSid}",
                 })
        {
            var matches = inventory.Routes.Where(r => Describe(r) == route).ToList();
            matches.ShouldNotBeEmpty(route);
            matches.ShouldAllBe(r => TenantScopeEndpointExtensions.ResolveTenantScope(r) == TenantScope.SingleTenant, route);
        }
    }

    private static string Describe(RouteEndpoint endpoint)
    {
        var raw = endpoint.RoutePattern.RawText ?? "/";
        var pattern = raw.StartsWith('/') ? raw : "/" + raw;
        var methods = endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
        var verb = methods is null || methods.Count == 0 ? "ANY" : string.Join(',', methods.OrderBy(m => m, StringComparer.Ordinal));
        return $"{verb} {pattern}";
    }
}
