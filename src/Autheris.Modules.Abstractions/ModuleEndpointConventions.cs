using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;

namespace Autheris.Modules.Abstractions;

/// <summary>
/// Endpoint conventions for module routes. The host rejects a module endpoint that uses delegated audit or a body limit
/// above its ceiling when the module is loaded.
/// </summary>
public static class ModuleEndpointConventions
{
    public static TBuilder WithModuleAudit<TBuilder>(this TBuilder builder, AuditLevel level, string eventType)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.WithMetadata(new AuditPolicy(level, eventType));
    }

    /// <summary>
    /// Opts a creating or deciding module route into the host's optional <c>Idempotency-Key</c> handling: a retried request with the same key
    /// replays the stored 2xx response instead of running again. The host applies its filter to marked routes only; a module cannot change how
    /// keys are scoped (method, route, tenant, caller) or stored.
    /// </summary>
    public static TBuilder WithModuleIdempotencyKey<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.WithMetadata(ModuleIdempotencyKeyMetadata.Instance);
    }

    /// <summary>
    /// Declares a module route that acts on the whole cluster or on an object it names itself, never on the request tenant, so a canonical
    /// ClusterAdmin calls it without the <c>X-Tenant-ID</c> header. <paramref name="reason"/> says why; the host pins every declaration.
    /// </summary>
    public static TBuilder WithModuleClusterWideScope<TBuilder>(this TBuilder builder, string reason)
        where TBuilder : IEndpointConventionBuilder =>
        builder.WithModuleTenantScope(ModuleTenantScope.ClusterWide, reason);

    /// <summary>
    /// Declares a module route that reads or writes the state of exactly one tenant, the request tenant, so a canonical ClusterAdmin must name
    /// it with the <c>X-Tenant-ID</c> header. Required on a route that decides administrative authority in its handler; a route that requires a
    /// host administration policy is single-tenant without it. <paramref name="reason"/> says why.
    /// </summary>
    public static TBuilder WithModuleSingleTenantScope<TBuilder>(this TBuilder builder, string reason)
        where TBuilder : IEndpointConventionBuilder =>
        builder.WithModuleTenantScope(ModuleTenantScope.SingleTenant, reason);

    public static TBuilder WithModuleRequestBodyLimit<TBuilder>(this TBuilder builder, long maxBytes)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        return builder.WithMetadata(new RequestSizeLimitAttribute(maxBytes));
    }

    private static TBuilder WithModuleTenantScope<TBuilder>(this TBuilder builder, ModuleTenantScope scope, string reason)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        return builder.WithMetadata(new ModuleTenantScopeMetadata(scope, reason));
    }
}

/// <summary>How a module route relates to the request tenant (see <see cref="ModuleEndpointConventions.WithModuleClusterWideScope{TBuilder}"/>).</summary>
public enum ModuleTenantScope
{
    /// <summary>The route acts on exactly one tenant: the request tenant.</summary>
    SingleTenant,

    /// <summary>The route acts on the whole cluster or on an object it names itself, never on the request tenant.</summary>
    ClusterWide,
}

/// <summary>The declared tenant scope of a module route; the host translates it into its own tenant scope rule.</summary>
public sealed record ModuleTenantScopeMetadata(ModuleTenantScope Scope, string Reason);

/// <summary>Marks a module route that takes the optional <c>Idempotency-Key</c> header (see <see cref="ModuleEndpointConventions.WithModuleIdempotencyKey{TBuilder}"/>).</summary>
public sealed class ModuleIdempotencyKeyMetadata
{
    private ModuleIdempotencyKeyMetadata()
    {
    }

    public static ModuleIdempotencyKeyMetadata Instance { get; } = new();
}
