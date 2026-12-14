namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>Pure scope and hidden-object visibility rules for authorized discovery in the single governance domain.</summary>
public static class DiscoveryScope
{
    public static DiscoveryArtifacts? SelectPrimaryArtifact(IReadOnlyList<DiscoveryArtifacts>? artifacts)
    {
        if (artifacts is null || artifacts.Count == 0)
        {
            return null;
        }

        return artifacts.FirstOrDefault(static a => a.Provenance == ArtifactProvenance.Upload)
            ?? artifacts.FirstOrDefault(static a => a.Provenance == ArtifactProvenance.Unknown)
            ?? artifacts[0];
    }

    /// <summary>A table is in scope unless it is a malformed virtual table of the semantic domain (fail closed).</summary>
    public static bool IsInScope(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return !SemanticVirtualTables.IsInSemanticDomain(table.Identifier) || SemanticVirtualTables.BelongsToDomain(table);
    }

    /// <summary>Drops malformed virtual tables of the semantic domain.</summary>
    public static IReadOnlyList<TableMetadata> DropForeignVirtualTables(IEnumerable<TableMetadata> tables)
    {
        ArgumentNullException.ThrowIfNull(tables);
        return tables.Where(t => t != null && IsInScope(t)).ToList();
    }

    /// <summary>
    /// Hidden tables are visible (with <c>IsHidden = true</c>) only to a GovernanceAdmin (catalog owner), a GatewayAdmin, or an active
    /// data owner / delegate of the table. Token scopes such as <c>Catalog.ReadAdmin</c> never widen this check.
    /// </summary>
    public static bool CanSeeHiddenObject(TableMetadata table, CallerScope scope, IReadOnlySet<TableIdentifier> ownedTables)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(ownedTables);
        return !table.Table.DiscoveryHidden || scope is CallerScope.Global or CallerScope.CatalogOwner || ownedTables.Contains(table.Identifier);
    }
}
