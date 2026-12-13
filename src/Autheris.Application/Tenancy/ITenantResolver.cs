namespace Autheris.Application.Tenancy;

using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Tenancy;

/// <summary>
/// DT-A-2: the only code that decides the tenant of a principal and the only producer of
/// <see cref="TenantResolutionOutcome.DefaultAssigned"/> (DT-SC-01).
/// </summary>
public interface ITenantResolver
{

    TenantResolution Resolve(ClaimsPrincipal? principal);

    bool IsDefaultTenant();
}
