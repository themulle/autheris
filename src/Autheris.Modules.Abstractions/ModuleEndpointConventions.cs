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

    public static TBuilder WithModuleRequestBodyLimit<TBuilder>(this TBuilder builder, long maxBytes)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        return builder.WithMetadata(new RequestSizeLimitAttribute(maxBytes));
    }
}

/// <summary>Marks a module route that takes the optional <c>Idempotency-Key</c> header (see <see cref="ModuleEndpointConventions.WithModuleIdempotencyKey{TBuilder}"/>).</summary>
public sealed class ModuleIdempotencyKeyMetadata
{
    private ModuleIdempotencyKeyMetadata()
    {
    }

    public static ModuleIdempotencyKeyMetadata Instance { get; } = new();
}
