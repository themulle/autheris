namespace Autheris.Application.Products;

using System;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>The reserved data source of data products: no catalog ingestion and no data source registration may use the name.</summary>
public static class ProductSource
{
    public const string Name = "products";

    public static bool IsProductSource(string? domain) => string.Equals(domain?.Trim(), Name, StringComparison.OrdinalIgnoreCase);

    /// <summary>Separator of schema and name inside the table name of the catalog identity; a product schema never contains it.</summary>
    public const string Separator = "__";

    /// <summary>
    /// The catalog object a product is exposed as: <c>products.&lt;domain schema&gt;.&lt;schema&gt;__&lt;name&gt;</c>. The domain schema is the one
    /// the semantic virtual tables use.
    /// </summary>
    public static TableIdentifier ObjectOf(string schema, string name) =>
        new(Name, SemanticVirtualTables.DomainSchema(), schema + Separator + name);

    /// <summary>
    /// The product a catalog identifier names: the domain is the reserved product source, the schema is the domain schema and the table
    /// name splits at the first separator. Anything else names no product (fail closed).
    /// </summary>
    public static bool TryParse(TableIdentifier id, out string schema, out string name)
    {
        schema = name = string.Empty;
        if (!IsProductSource(id.Domain) ||
            !string.Equals(id.Schema, SemanticVirtualTables.DomainSchema(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var table = id.TableName;
        var at = table?.IndexOf(Separator, StringComparison.Ordinal) ?? -1;
        if (at <= 0 || at + Separator.Length >= table!.Length)
        {
            return false;
        }

        schema = table[..at].ToLowerInvariant();
        name = table[(at + Separator.Length)..].ToLowerInvariant();
        return true;
    }

    /// <summary>Key of the stage-1 result in the table cache: the catalog identity itself, so the result is served for exactly that object.</summary>
    public static TableIdentifier CacheKey(string schema, string name) => ObjectOf(schema, name);

    /// <summary>
    /// Guards the product-only catalog write: the object must be a product identity (reserved product source, the domain schema, a
    /// well-formed name), the table row must repeat that identity, and the product schema and name
    /// must not be reserved system names. Anything else is refused before any write (fail closed).
    /// </summary>
    /// <exception cref="ArgumentException">The metadata is no product object.</exception>
    public static void EnsureProductObject(TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (!TryParse(metadata.Identifier, out var schema, out var name) ||
            !string.Equals(metadata.Identifier.Domain, Name, StringComparison.Ordinal) ||
            !string.Equals(metadata.Table.SourceName, metadata.Identifier.Domain, StringComparison.Ordinal) ||
            !string.Equals(metadata.Table.SchemaName, metadata.Identifier.Schema, StringComparison.Ordinal) ||
            !string.Equals(metadata.Table.TableName, metadata.Identifier.TableName, StringComparison.Ordinal) ||
            CatalogSourceNameValidator.IsReserved(null, schema, name) ||
            CatalogSourceNameValidator.IsReserved(null, schema, metadata.Identifier.TableName))
        {
            throw new ArgumentException("The table is not a product object.", nameof(metadata));
        }
    }
}
