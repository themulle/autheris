namespace Autheris.Application.Policy.Pdp;

using System;
using Autheris.Domain.Options;

/// <summary>
/// Centralizes the enforcement bypass check for unmapped federated subgraph result masking inside the PDP boundary (#1859).
/// </summary>
public static class FederatedMaskingPolicy
{
    public static bool IsUnmappedResultMaskingEnabled(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.Federation.EnableResultMasking && !options.IsColumnMaskingDisabled;
    }
}
