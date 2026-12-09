namespace Autheris.GraphQL.Catalog;

using Autheris.Domain.Model;

/// <summary>
/// Issue #421 / #1703: the table metadata behind a catalog GraphQL query field, for the cost analysis. Host-owned (the host's
/// <see cref="CatalogGraphQlTypeModule"/>), never process-global, so two hosts in one process never price with each other's catalog.
/// </summary>
public interface ICatalogTableMetadataLookup
{
    /// <summary>The metadata of the table behind <paramref name="fieldName"/> (or its <c>Connection</c> field); <c>null</c> before the first build or when unknown.</summary>
    TableMetadata? GetTableMetadataForField(string fieldName);
}
