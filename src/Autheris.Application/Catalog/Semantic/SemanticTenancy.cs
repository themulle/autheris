namespace Autheris.Application.Catalog.Semantic;

using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Tenancy;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Tenancy rules of the persisted semantic catalog (#112 A1-3). The catalog is always keyed by tenant (DT-A-7); the default
/// tenant is the catalog owner and is only different in that its importer sees every physical table (metadata only, DT-SC-08).
/// </summary>
public sealed class SemanticTenancy
{

    public SemanticTenancy() => _catalogOwner = catalogOwner;

    public static SemanticTenancy FromOptions(IOptions<GatewayOptions>? options) =>
        new();

    /// <summary>True when <paramref name="tenant"/> is the catalog owner.</summary>
    public bool IsCatalogOwner() => CallerScopeResolver.IsOwner();

    /// <summary>Maps the caller's tenant to the store key: the tenant itself; an unset tenant gets no key.</summary>
    public bool TryMapKey()
    {
        return tenant.Value is not null;
    }
}
