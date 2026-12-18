using System;

namespace Autheris.Domain.Options;

/// <summary>
/// Explicit runtime deployment profile governing fail-closed security defaults and startup validations.
/// </summary>
public enum DeploymentProfile
{
    Production = 0,
    Staging = 1,
    Test = 2,
    Development = 3
}

/// <summary>
/// Resolves the effective <see cref="DeploymentProfile"/> from explicit configuration and host environment name.
/// </summary>
public static class DeploymentProfileResolver
{
    /// <summary>
    /// Resolves the effective profile. An explicit <paramref name="configured"/> value always overrides
    /// <paramref name="hostEnvironmentName"/>; otherwise only <c>Development</c> resolves to
    /// <see cref="DeploymentProfile.Development"/> and all other values fail closed to
    /// <see cref="DeploymentProfile.Production"/>.
    /// </summary>
    public static DeploymentProfile Resolve(DeploymentProfile? configured, string? hostEnvironmentName)
    {
        if (configured.HasValue)
        {
            return configured.Value;
        }

        if (string.Equals(hostEnvironmentName, "Development", StringComparison.OrdinalIgnoreCase))
        {
            return DeploymentProfile.Development;
        }

        return DeploymentProfile.Production;
    }
}
