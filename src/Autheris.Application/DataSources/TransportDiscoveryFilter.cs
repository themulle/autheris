namespace Autheris.Application.DataSources;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;

/// <summary>
/// Issue #447 (decision 10): discovery hides, it never errors. A table whose source does not allow the ingress transport is
/// dropped from catalog listings, schemas and metadata documents, so a caller cannot learn that a source exists or which transports it
/// allows. Hiding is not the enforcement point (the gate at the data choke points is); a dropped row therefore never
/// widens access, and every doubt (resolver failure, invalid transport) hides.
/// </summary>
public static class TransportDiscoveryFilter
{
    /// <summary>
    /// True when the table may be listed over <paramref name="transport"/>. No resolver, or no ingress at all (an admin or internal
    /// context: the endpoint is exempt and reaches no data), leaves discovery unfiltered. Catalog-named sources without a profile are
    /// judged by <c>Defaults</c> (owner decision 1).
    /// </summary>
    public static bool IsVisible(IDataSourceOptionsResolver? resolver, DataSourceTransportFlags transport, TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return IsSourceVisible(resolver, transport, DataSourceAllowlistGuard.LogicalDataSource(table));
    }

    /// <summary>Source-level form of <see cref="IsVisible"/> for a logical catalog source name.</summary>
    public static bool IsSourceVisible(IDataSourceOptionsResolver? resolver, DataSourceTransportFlags transport, string logicalSource)
    {
        if (resolver is null || transport == DataSourceTransportFlags.None)
        {
            return true;
        }

        try
        {
            return DataSourceTransportGate.Decide(resolver, logicalSource, transport, catalogKnown: true).IsAllowed;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Enablement-only form for listings that run without an ingress transport (service layer): a table whose logical source is not enabled
    /// (default data source or <c>DataSources:Allowlist</c>) is hidden. The reserved product source and the tenant semantic domain are exempt.
    /// No resolver leaves the list unfiltered; every doubt (blank source, resolver failure) hides.
    /// </summary>
    public static IReadOnlyList<TableMetadata> ApplyEnablement(IDataSourceOptionsResolver? resolver, IReadOnlyList<TableMetadata> tables)
    {
        ArgumentNullException.ThrowIfNull(tables);
        return resolver is null ? tables : tables.Where(t => IsSourceEnabledForListing(resolver, t)).ToList();
    }

    private static bool IsSourceEnabledForListing(IDataSourceOptionsResolver resolver, TableMetadata table)
    {
        try
        {
            var source = DataSourceAllowlistGuard.LogicalDataSource(table);
            return Autheris.Application.Products.ProductSource.IsProductSource(source) ||
                   Autheris.Application.Catalog.Semantic.SemanticVirtualTables.IsInSemanticDomain(table.Identifier) ||
                   (!string.IsNullOrWhiteSpace(source) && resolver.IsEnabled(source));
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>The tables visible over <paramref name="transport"/>, in their original order.</summary>
    public static IReadOnlyList<TableMetadata> Apply(IDataSourceOptionsResolver? resolver, DataSourceTransportFlags transport, IReadOnlyList<TableMetadata> tables)
    {
        ArgumentNullException.ThrowIfNull(tables);
        return resolver is null || transport == DataSourceTransportFlags.None
            ? tables
            : tables.Where(t => IsVisible(resolver, transport, t)).ToList();
    }
}
