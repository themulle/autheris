namespace Autheris.Application.ConsentRequests;

using System.Security.Claims;
using Autheris.Domain.Tenancy;

/// <summary>
/// Resolves the tenant of a consent request or mutation: the request context tenant (which honours a ClusterAdmin's
/// X-Tenant-ID) wins; the token claim only serves as a cross-check. A different claim tenant is forbidden, except for
/// canonical ClusterAdmins. Without a context tenant the claim tenant applies; without either the tenant is unresolved.
/// </summary>
public static class ConsentTenantResolver
{
}
