namespace Autheris.Application.Common.Interfaces;

using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Authoritative capability boundary separating governance authority, IT administration,
/// and container ownership scope.
/// </summary>
public interface IGovernanceCapabilities
{
    /// <summary>True when the principal holds governance admin privileges.</summary>
    bool IsGovernance(ClaimsPrincipal? principal);

    /// <summary>True when the principal holds GatewayAdmin or IT administration.</summary>
    bool IsItAdmin(ClaimsPrincipal? principal);

    /// <summary>True when the principal belongs to the owner group of <paramref name="container"/>.</summary>
    ValueTask<bool> IsOwnerMemberAsync(
        SecurityPrincipalContext principal,
        ContainerRef container,
        CancellationToken ct);

    /// <summary>True when the principal may classify assets in <paramref name="container"/>.</summary>
    ValueTask<bool> CanClassifyAsync(
        SecurityPrincipalContext principal,
        ContainerRef container,
        CancellationToken ct);

    /// <summary>True when the principal may edit governance policies.</summary>
    bool CanEditPolicy(ClaimsPrincipal? principal);
}
