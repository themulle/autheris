namespace Autheris.Api.Endpoints;

using System;
using Microsoft.AspNetCore.Builder;

/// <summary>
/// Marks a route whose query keys are caller-defined names (procedure and saved-query arguments, the request line of an Envoy check), so a key
/// named <c>tenant</c> or <c>tenantId</c> is an argument, not a retired selector.
/// </summary>
public sealed record CallerNamedQueryParametersMetadata(string Reason);

public static class CallerNamedQueryParametersExtensions
{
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
}
