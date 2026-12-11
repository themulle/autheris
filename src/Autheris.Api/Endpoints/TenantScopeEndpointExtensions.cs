namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using Autheris.Api.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

/// <summary>How a route relates to the request tenant.</summary>
public enum TenantScope
{
    /// <summary>The route reads or writes the state of exactly one tenant: the request tenant.</summary>
    SingleTenant,

    /// <summary>The route acts on the whole cluster or on an object it names itself, never on the request tenant.</summary>
    ClusterWide,

    /// <summary>The route serves a single-tenant and a cluster form (for example <c>?scope=global</c>); the handler requires the tenant header for the single-tenant form.</summary>
    SelectedInHandler,
}

/// <summary>An explicit, reviewed tenant scope of a route that differs from the default of its authorization policy.</summary>
public sealed record TenantScopeMetadata(TenantScope Scope, string Reason);

/// <summary>
/// Marks a route whose query keys are caller-defined names (procedure and saved-query arguments, the request line of an Envoy check), so a key
/// named <c>tenant</c> or <c>tenantId</c> is an argument, not a tenant selector.
/// </summary>
public sealed record CallerNamedQueryParametersMetadata(string Reason);

/// <summary>
/// The tenant scope rule of the API. Every route that requires an administration policy acts on the request tenant unless it declares otherwise
/// with <see cref="WithClusterWideScope{TBuilder}"/> or <see cref="WithTenantSelectionInHandler{TBuilder}"/>: a canonical ClusterAdmin must name the
/// tenant with the <c>X-Tenant-ID</c> header there, so a forgotten header never writes into the ClusterAdmin's home tenant. A route that decides
/// administrative authority in its handler opts into the same rule with <see cref="WithSingleTenantScope{TBuilder}"/>; module routes declare
/// their scope with the module conventions, which the module registrar translates into <see cref="TenantScopeMetadata"/>.
/// </summary>
public static class TenantScopeEndpointExtensions
{
    /// <summary>
    /// Policies held by tenant administrators (a ClusterAdmin reaches them through the ClusterAdmin role or by also holding the role). Data-plane,
    /// self-service and machine policies (authenticated caller, catalog and consent reads, MCP, products, SCIM, metrics) act on the caller's own
    /// tenant and are not administration policies.
    /// </summary>
    public static readonly IReadOnlySet<string> AdministrationPolicies = new HashSet<string>(StringComparer.Ordinal)
    {
        GatewayPolicies.GovernanceAdmin,
        GatewayPolicies.ItAdmin,
        GatewayPolicies.AuditRead,
        GatewayPolicies.ClusterAdmin,
        GatewayPolicies.SchemaPublisher,
        GatewayPolicies.AdminOnly,
        GatewayPolicies.UsageAdmin,
        GatewayPolicies.CatalogReadAdmin,
        GatewayPolicies.CallerAttributeRead,
        GatewayPolicies.CallerAttributeApprove,
        GatewayPolicies.CallerAttributeSimulate,
        GatewayPolicies.VirtualFilterRead,
        GatewayPolicies.VirtualFilterWrite,
        GatewayPolicies.VirtualFilterApprove,
        GatewayPolicies.FilterAdmin,
        GatewayPolicies.VirtualFilterSyncPlan,
        GatewayPolicies.EffectiveFilterInspect,
        GatewayPolicies.DeputySync,
        GatewayPolicies.OpenApiPublish,
        GatewayPolicies.ProfileAdmin,
        GatewayPolicies.ProfileRead,
        GatewayPolicies.SqlEndpointRegister,
        GatewayPolicies.SunsettingRead,
        GatewayPolicies.SunsettingEvaluate,
        GatewayPolicies.ComplianceCertificateRead,
    };

    /// <summary>The route does not act on the request tenant; <paramref name="reason"/> says why.</summary>
    public static TBuilder WithClusterWideScope<TBuilder>(this TBuilder builder, string reason)
        where TBuilder : IEndpointConventionBuilder =>
        builder.WithTenantScope(TenantScope.ClusterWide, reason);

    /// <summary>
    /// The route acts on the request tenant although it requires no administration policy: its handler (or service) decides administrative
    /// authority, so a canonical ClusterAdmin must name the tenant with the header. <paramref name="reason"/> says why.
    /// </summary>
    public static TBuilder WithSingleTenantScope<TBuilder>(this TBuilder builder, string reason)
        where TBuilder : IEndpointConventionBuilder =>
        builder.WithTenantScope(TenantScope.SingleTenant, reason);

    /// <summary>The handler requires the tenant header for the single-tenant form of the route; <paramref name="reason"/> says why.</summary>
    public static TBuilder WithTenantSelectionInHandler<TBuilder>(this TBuilder builder, string reason)
        where TBuilder : IEndpointConventionBuilder =>
        builder.WithTenantScope(TenantScope.SelectedInHandler, reason);

    /// <summary>The query keys of the route are caller-defined names; <paramref name="reason"/> says why.</summary>
    public static TBuilder WithCallerNamedQueryParameters<TBuilder>(this TBuilder builder, string reason)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        var metadata = new CallerNamedQueryParametersMetadata(reason);
        builder.Add(endpointBuilder => endpointBuilder.Metadata.Add(metadata));
        return builder;
    }

    /// <summary>
    /// The tenant scope of <paramref name="endpoint"/>: the declared one, else <see cref="TenantScope.SingleTenant"/> for a route that requires
    /// an administration policy, else null (data-plane and self-service routes act on the caller's own tenant).
    /// </summary>
    public static TenantScope? ResolveTenantScope(Endpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (endpoint.Metadata.GetMetadata<TenantScopeMetadata>() is { } declared)
        {
            return declared.Scope;
        }

        if (endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null)
        {
            return null;
        }

        foreach (var authorize in endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>())
        {
            if (authorize.Policy is { } policy && AdministrationPolicies.Contains(policy))
            {
                return TenantScope.SingleTenant;
            }
        }

        return null;
    }

    private static TBuilder WithTenantScope<TBuilder>(this TBuilder builder, TenantScope scope, string reason)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        var metadata = new TenantScopeMetadata(scope, reason);
        builder.Add(endpointBuilder => endpointBuilder.Metadata.Add(metadata));
        return builder;
    }
}
