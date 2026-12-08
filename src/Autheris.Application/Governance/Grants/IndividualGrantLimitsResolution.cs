namespace Autheris.Application.Governance.Grants;

using System;
using Autheris.Domain.Model;
using Microsoft.Extensions.DependencyInjection;

/// <summary>Resolves the host-owned <see cref="IIndividualGrantLimits"/> for code that only holds a service provider (endpoints, scoped workers).</summary>
public static class IndividualGrantLimitsResolution
{
    /// <summary>The host's registered limits; <see cref="IndividualGrantLimits.Unbounded"/> only for a provider without the grant policy (no limits configured).</summary>
    public static IIndividualGrantLimits GetIndividualGrantLimits(this IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        return services.GetService<IIndividualGrantLimits>() ?? IndividualGrantLimits.Unbounded;
    }
}
