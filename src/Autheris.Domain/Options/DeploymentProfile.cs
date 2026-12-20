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
    /// Resolves the effective profile. Without a configured value only a <c>Development</c> host resolves to
    /// <see cref="DeploymentProfile.Development"/>; every other host fails closed to <see cref="DeploymentProfile.Production"/>.
    /// A configured value may only tighten the host environment (see <see cref="IsPermitted"/>); a value that would relax it
    /// resolves to <see cref="DeploymentProfile.Production"/>, and start-up refuses it.
    /// </summary>
    public static DeploymentProfile Resolve(DeploymentProfile? configured, string? hostEnvironmentName)
    {
        if (configured is { } profile)
        {
            return IsPermitted(profile, hostEnvironmentName) ? profile : DeploymentProfile.Production;
        }

        return IsHost(hostEnvironmentName, "Development") ? DeploymentProfile.Development : DeploymentProfile.Production;
    }

    /// <summary>
    /// True when <paramref name="configured"/> does not relax <paramref name="hostEnvironmentName"/>: <c>Production</c> and
    /// <c>Staging</c> are permitted on every host, <c>Development</c> only on a <c>Development</c> host and <c>Test</c> only on a
    /// <c>Development</c> or <c>Test</c> host. Undefined values are never permitted.
    /// </summary>
    public static bool IsPermitted(DeploymentProfile configured, string? hostEnvironmentName) => configured switch
    {
        DeploymentProfile.Production or DeploymentProfile.Staging => true,
        DeploymentProfile.Development => IsHost(hostEnvironmentName, "Development"),
        DeploymentProfile.Test => IsHost(hostEnvironmentName, "Development") || IsHost(hostEnvironmentName, "Test"),
        _ => false,
    };

    private static bool IsHost(string? hostEnvironmentName, string expected) =>
        string.Equals(hostEnvironmentName, expected, StringComparison.OrdinalIgnoreCase);
}
