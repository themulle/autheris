namespace Autheris.Application.Governance.Services;

using System.Security.Claims;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;

/// <summary>
/// The tenant rule of a structural dataset change (state, keys, required filters). A change reaches only a table of the request tenant. A table
/// without an owner tenant (shared catalog) is changed by a canonical ClusterAdmin or by the catalog owner tenant. This is broader than discovery
/// artifact mutations, which allow only the catalog owner tenant: a ClusterAdmin is global, and an owned table of another tenant still needs
/// that tenant selected. Foreign and unknown tables answer alike.
/// </summary>
public static class DatasetMutationScope
{
    public static bool MayMutate(ClaimsPrincipal? principal, TableMetadata table, TenantId requestTenant, TenantId? defaultTenant)
    {
        ArgumentNullException.ThrowIfNull(table);
        if (requestTenant.Value is null)
        {
            return false;
        }

        if (SemanticVirtualTables.IsInSemanticDomain(table.Identifier))
        {
            return SemanticVirtualTables.BelongsToTenant(table, requestTenant);
        }

        if (!string.IsNullOrWhiteSpace(table.OwnerTenantId))
        {
            return string.Equals(table.OwnerTenantId, requestTenant.Value, StringComparison.OrdinalIgnoreCase);
        }

        if (ClusterAdminPolicy.IsCanonicalClusterAdmin(principal))
        {
            return true;
        }

        return CallerScopeResolver.IsOwner(requestTenant, defaultTenant);
    }
}
