namespace Autheris.Application.Catalog;

using Autheris.Domain.Model;

/// <summary>Target-eligibility check for catalog tables and virtual objects.</summary>
public static class CatalogTargetEligibility
{
    /// <summary>True when <paramref name="meta"/> is non-null, active and visible unless <paramref name="allowDiscoveryHidden"/>.</summary>
    public static bool IsEligibleTarget(TableMetadata? meta, bool allowDiscoveryHidden = false) =>
        meta is not null &&
        meta.Table.IsActive &&
        (allowDiscoveryHidden || !meta.Table.DiscoveryHidden);
}
