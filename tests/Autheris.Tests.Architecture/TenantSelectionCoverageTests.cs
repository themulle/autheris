using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Autheris.Api.Endpoints;
using Autheris.Api.Hosting;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1781: every route that requires an administration policy acts on the request tenant, so a canonical ClusterAdmin must name it with the
/// X-Tenant-ID header (TenantSelectionMiddleware). A route may leave that rule only through a reviewed declaration (WithClusterWideScope or
/// WithTenantSelectionInHandler); the declarations are pinned here, so a new exemption is a visible change of this file.
/// Issue #1816: a route that decides administrative authority in its handler (an administrator check in the endpoint code) declares its scope
/// too, or is pinned as a reviewed caller-tenant route; a module route that requires an administration policy or decides administrative
/// authority in its handler always carries a module declaration (WithModuleClusterWideScope or WithModuleSingleTenantScope).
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
        // Classifications and mask rules serve the global vocabulary (scope=global) and the request tenant; global refuses a tenant override.
        "GET /api/v1/governance/classifications|SelectedInHandler",
        "GET /api/v1/governance/classifications/{code}|SelectedInHandler",
        "PUT /api/v1/governance/classifications/{code}|SelectedInHandler",
        "PUT /api/v1/governance/classifications/{code}/mask-rule|SelectedInHandler",
        "PATCH /api/v1/catalog/columns/{columnId}/classification|SelectedInHandler",
        "PUT /api/v1/catalog/columns/{columnId}/mask-overrides/{code}|SelectedInHandler",
        "DELETE /api/v1/catalog/columns/{columnId}/mask-overrides/{code}|SelectedInHandler",
        // The audit log also serves the platform bucket (scope=platform), which refuses a tenant override.
        "GET /api/v1/governance/audit|SelectedInHandler",
        // A ClusterAdmin sees the filter sync status of every tenant, or of the tenant it selects; tenant administrators see their own.
        "GET /api/v1/governance/config-sync/status|ClusterWide",
        // Module routes: the governed CDC streams, the dbt exposures and proposals, and the dbt health of a global administrator are global;
        // a ClusterAdmin CDC event names its tenant.
        "GET /api/v1/cdc/streams|ClusterWide",
        "POST /api/v1/cdc/streams/{id}/resync|ClusterWide",
        "POST /api/v1/cdc/streams/{id}/rotate-image-key|ClusterWide",
        "POST /api/v1/cdc/streams/{id}/reset-watermark|ClusterWide",
        "GET /api/v1/integrations/dbt/exposures|ClusterWide",
        "GET /api/v1/integrations/dbt/proposals|ClusterWide",
        "POST /api/v1/integrations/dbt/proposals/{id:guid}/decision|ClusterWide",
        "GET /api/v1/integrations/dbt/health|ClusterWide",
        "POST /api/v1/integrations/dbt/health/reset|ClusterWide",
        "POST /api/v1/cdc/events|ClusterWide",
        // Routes that decide administrative authority in the handler or service and act on the request tenant: the header is required.
        "GET /api/v1/governance/gdpr/export-pdf|SingleTenant",
        "GET /api/v1/governance/classification/proposals/{proposalId:guid}|SingleTenant",
        "POST /api/v1/governance/classification/proposals/{proposalId:guid}/decision|SingleTenant",
        "POST /api/v1/governance/domains|SingleTenant",
        "PUT /api/v1/governance/domains/{id:guid}|SingleTenant",
        "DELETE /api/v1/governance/domains/{id:guid}|SingleTenant",
        "PUT /api/v1/governance/domains/{id:guid}/owner-group|SingleTenant",
        "PUT /api/v1/governance/domains/{id:guid}/tables|SingleTenant",
        "DELETE /api/v1/governance/objects/{datasetId}/import-samples|SingleTenant",
        "POST /api/v1/governance/hitl/tickets/{ticketId}/decision|SingleTenant",
        "GET /api/v1/usage/tables/{datasetId}|SingleTenant",
        "GET /api/v1/usage/grants/{grantId}|SingleTenant",
        "POST /api/v1/products/sync/apply|SingleTenant",
        "POST /api/v1/integrations/dbt/sync|SingleTenant",
        "POST /api/v1/integrations/dbt/governance|SingleTenant",
        "POST /api/v1/integrations/dbt/run-results|SingleTenant",
        "POST /api/v1/integrations/dbt/semantic-manifest|SingleTenant",
        "POST /api/v1/lineage/openlineage/sync|SingleTenant",
    };

    /// <summary>
    /// Routes whose endpoint code checks an administrator role without acting on the request tenant as an administrator: the check only widens
    /// or narrows what the caller sees, or the route resolves its tenant elsewhere. A canonical ClusterAdmin calls them without the header.
    /// </summary>
    private static readonly HashSet<string> ReviewedCallerTenantRoutes = new(StringComparer.Ordinal)
    {
        // Consent workflow: the caller resolves to its claim tenant, and a canonical ClusterAdmin acts across tenants by design.
        "GET /api/v1/consents/events",
        "GET /api/v1/consents/grant-records/keys",
        "GET /api/v1/consents/grant-records/proof",
        "GET /api/v1/consents/grant-records/{seq:long}",
        "GET /api/v1/consents/grants/{id:guid}",
        "GET /api/v1/consents/requests",
        "GET /api/v1/consents/requests/{id:guid}",
        "POST /api/v1/consents/catalog-grants/{id:guid}/revoke",
        "POST /api/v1/consents/grant-records/verify",
        "POST /api/v1/consents/grants/{id:guid}/revoke",
        "POST /api/v1/consents/profile-assignments/{id:guid}/revoke",
        "POST /api/v1/consents/requests",
        "POST /api/v1/consents/requests/{id:guid}/decision",
        "POST /api/v1/consents/requests/{id:guid}/withdraw",
        "GET /api/v1/governance/containers/{kind}/{id:guid}/grants",
        "GET /api/v1/governance/deputies",
        "GET /api/v1/me/inbox",
        // The grant listing has the same caller view over REST and GraphQL; the administrator check widens it within the request tenant.
        "GET /api/v1/grants",
        // Documentation: a ClusterAdmin writes the official (cluster-wide) documents; reads show the caller's tenant view.
        "GET /api/v1/docs/apps",
        "GET /api/v1/docs/apps/{appId}/manifest",
        "GET /api/v1/docs/errors/{errorCode}",
        "GET /api/v1/docs/procedures/{*identifier}",
        "GET /api/v1/docs/search",
        "GET /api/v1/docs/topics",
        "PUT /api/v1/docs/apps/{appId}/documents/{category}/{docId}/discovery",
        "PUT /api/v1/docs/apps/{appId}/documents/{category}/{docId}/links",
        "PUT /api/v1/docs/apps/{appId}/links",
        // API descriptions and the saved-query registry are global; the check only reveals internal details to administrators.
        "GET /api/v1/openapi/{document?}",
        "GET /odata/v4/$openapi",
        "GET /api/v1/queries/",
        "GET /api/v1/queries/openapi.json",
        // Cluster diagnostics, gated on configured roles.
        "GET /api/v1/governance/system/health",
        "GET /api/v1/governance/system/metrics",
        "GET /api/v1/governance/system/resource-groups",
        // Data plane: the check decides table visibility for the caller.
        "POST /api/v1/data/{domain}/{schema}/{table}/bulk",
        "POST /api/v1/data/{domain}/{schema}/{table}/stream",
    };

    /// <summary>Administrator checks; a call from endpoint code (not from the security plumbing that implements them) is an in-handler gate.</summary>
    private static readonly HashSet<string> AdministratorChecks = new(StringComparer.Ordinal)
    {
        "IsCanonicalClusterAdmin",
        "IsClusterAdmin",
        "IsGlobalGovernanceAdmin",
        "IsTenantBoundGovernanceAdmin",
        "IsRequestTenantBoundGovernanceAdmin",
        "SatisfiesGovernanceAdminPolicy",
        "HasRequestRole",
        "HasAnyRequestRole",
    };

    /// <summary>Types that implement the checks (or resolve the security context with them); calls inside them are not endpoint gates.</summary>
    private static readonly HashSet<string> SecurityPlumbingTypes = new(StringComparer.Ordinal)
    {
        "Autheris.Api.Security.SecurityContextFactory",
        "Autheris.Api.Security.GatewayPolicies",
        "Autheris.Api.Endpoints.EndpointSecurity",
        "Autheris.Api.Hosting.ModuleRequestContext",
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

    [Fact]
    public void Handler_gated_routes_declare_their_tenant_scope()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var gated = inventory.Routes
            .Where(r => r.Metadata.GetMetadata<IAllowAnonymous>() is null && HasHandlerAdministratorGate(r))
            .ToList();

        // Positive control: the in-handler gates of the GDPR export and the classification proposal decision are detected.
        gated.Select(Describe).ShouldContain("GET /api/v1/governance/gdpr/export-pdf");
        gated.Select(Describe).ShouldContain("POST /api/v1/governance/classification/proposals/{proposalId:guid}/decision");

        var undeclared = gated
            .Where(r => r.Metadata.GetMetadata<TenantScopeMetadata>() is null &&
                        TenantScopeEndpointExtensions.ResolveTenantScope(r) is null)
            .Select(Describe)
            .ToHashSet(StringComparer.Ordinal);

        undeclared.Except(ReviewedCallerTenantRoutes).OrderBy(d => d, StringComparer.Ordinal).ToList()
            .ShouldBeEmpty("A route decides administrative authority in its handler but declares no tenant scope: declare WithSingleTenantScope " +
                           "(or another scope), or pin it in ReviewedCallerTenantRoutes with the reason.");
        ReviewedCallerTenantRoutes.Except(undeclared).OrderBy(d => d, StringComparer.Ordinal).ToList()
            .ShouldBeEmpty("A reviewed caller-tenant route no longer exists or no longer gates in its handler: remove it from ReviewedCallerTenantRoutes.");
    }

    [Fact]
    public void Module_routes_that_administer_declare_their_tenant_scope()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var moduleRoutes = inventory.Routes.Where(r => r.Metadata.GetMetadata<ModuleEndpointMetadata>() is not null).ToList();
        moduleRoutes.Select(r => r.Metadata.GetMetadata<ModuleEndpointMetadata>()!.ModuleId).Distinct()
            .ShouldBe(["dbt", "events", "lakehouse", "lineage"], ignoreOrder: true);

        var missing = moduleRoutes
            .Where(r => r.Metadata.GetMetadata<ModuleTenantScopeMetadata>() is null &&
                        (TenantScopeEndpointExtensions.ResolveTenantScope(r) == TenantScope.SingleTenant || HasHandlerAdministratorGate(r)))
            .Select(Describe)
            .OrderBy(d => d, StringComparer.Ordinal)
            .ToList();
        missing.ShouldBeEmpty("A module route requires an administration policy or decides administrative authority in its handler without a " +
                              "module declaration: add WithModuleClusterWideScope or WithModuleSingleTenantScope.");

        // The registrar carries every module declaration into the host rule.
        foreach (var route in moduleRoutes.Where(r => r.Metadata.GetMetadata<ModuleTenantScopeMetadata>() is not null))
        {
            var declared = route.Metadata.GetMetadata<ModuleTenantScopeMetadata>()!;
            route.Metadata.GetMetadata<TenantScopeMetadata>().ShouldNotBeNull(Describe(route));
            TenantScopeEndpointExtensions.ResolveTenantScope(route).ShouldBe(
                declared.Scope == ModuleTenantScope.ClusterWide ? TenantScope.ClusterWide : TenantScope.SingleTenant, Describe(route));
        }
    }

    /// <summary>True when the route handler, or endpoint code it calls, checks an administrator role (bounded walk over host and module code).</summary>
    private static bool HasHandlerAdministratorGate(RouteEndpoint endpoint)
    {
        var handler = endpoint.Metadata.OfType<MethodInfo>().FirstOrDefault();
        if (handler is null || CecilModuleCache.For(handler.Module.Assembly).LookupToken(handler.MetadataToken) is not MethodDefinition definition)
        {
            return false;
        }

        return HasGate(definition, 0, new HashSet<MethodDefinition>());
    }

    private static bool HasGate(MethodDefinition method, int depth, HashSet<MethodDefinition> seen)
    {
        if (depth > 5 || !seen.Add(method))
        {
            return false;
        }

        foreach (var attribute in method.CustomAttributes)
        {
            if (attribute.AttributeType.Name is "AsyncStateMachineAttribute" or "IteratorStateMachineAttribute" &&
                attribute.ConstructorArguments[0].Value is TypeReference stateMachine &&
                stateMachine.Resolve()?.Methods.FirstOrDefault(m => m.Name == "MoveNext") is { } moveNext &&
                HasGate(moveNext, depth, seen))
            {
                return true;
            }
        }

        if (!method.HasBody)
        {
            return false;
        }

        var plumbing = IsSecurityPlumbing(method.DeclaringType);
        foreach (var instruction in method.Body.Instructions)
        {
            if (instruction.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Ldftn or Code.Newobj) || instruction.Operand is not MethodReference callee)
            {
                continue;
            }

            if (!plumbing && AdministratorChecks.Contains(callee.Name))
            {
                return true;
            }

            var scope = callee.DeclaringType.Scope.Name;
            if (!scope.StartsWith("Autheris.Api", StringComparison.Ordinal) && !scope.StartsWith("Autheris.Modules", StringComparison.Ordinal))
            {
                continue;
            }

            MethodDefinition? resolved;
            try
            {
                resolved = callee.Resolve();
            }
            catch (AssemblyResolutionException)
            {
                continue;
            }

            if (resolved is not null && !resolved.DeclaringType.IsInterface && HasGate(resolved, depth + 1, seen))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSecurityPlumbing(TypeDefinition type)
    {
        for (var current = type; current is not null; current = current.DeclaringType)
        {
            if (SecurityPlumbingTypes.Contains(current.FullName))
            {
                return true;
            }
        }

        return false;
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
