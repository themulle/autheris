namespace Autheris.Application.Catalog;

using System;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Domain.Common;

/// <summary>
/// The one translation between the client-facing short names of tenant-scoped catalog objects and their catalog identity. A data product
/// is stored as <c>products.t_&lt;hash&gt;.&lt;schema&gt;__&lt;name&gt;</c> and a semantic model as <c>semantic.t_&lt;hash&gt;.&lt;model&gt;</c>; clients
/// address and see them as <c>products.&lt;schema&gt;.&lt;name&gt;</c> and <c>semantic.&lt;model&gt;</c>. The tenant hash is added from the
/// server-resolved request tenant only and is never emitted. Every other identifier passes through unchanged, so a real table can neither be
/// reached nor shadowed through this mapping (the <c>products</c> and <c>semantic</c> sources stay reserved).
/// </summary>
public static class CatalogObjectNames
{
    /// <summary>
    /// The catalog identity a three-part identifier names for <paramref name="tenant"/>: a short product name
    /// <c>products.&lt;schema&gt;.&lt;name&gt;</c> becomes the tenant's product object. A full form (any tenant schema), every other domain and a
    /// short name that cannot name a product (a schema with the separator, no tenant) are returned unchanged, so a foreign hash stays an unknown object.
    /// </summary>
    public static TableIdentifier Expand(TableIdentifier id, TenantId tenant)
    {
        if (!ProductSource.IsProductSource(id.Domain) ||
            SemanticVirtualTables.IsTenantSchemaName(id.Schema) ||
            string.IsNullOrWhiteSpace(tenant.Value) ||
            id.Schema.Contains(ProductSource.Separator, StringComparison.Ordinal))
        {
            return id;
        }

        return ProductSource.ObjectOf(tenant, id.Schema.ToLowerInvariant(), id.TableName.ToLowerInvariant());
    }

    /// <summary>
    /// The semantic model a two-part reference <c>semantic.&lt;model&gt;</c> of a semantic WebSQL statement names for <paramref name="tenant"/>.
    /// The SQL target resolver qualifies the reference with the default data source (<paramref name="defaultDataSource"/>, or <c>default</c>), so
    /// exactly <c>&lt;defaultDataSource&gt;.semantic.&lt;model&gt;</c> is mapped; the unified <c>semantic.metrics</c> table, a full form with a tenant
    /// schema (also a foreign one) and every other identifier pass through unchanged.
    /// </summary>
    public static TableIdentifier ExpandSemanticSqlReference(TableIdentifier id, string? defaultDataSource, TenantId tenant)
    {
        var qualifier = string.IsNullOrWhiteSpace(defaultDataSource) ? "default" : defaultDataSource;
        if (string.IsNullOrWhiteSpace(tenant.Value) ||
            !string.Equals(id.Schema, SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(id.Domain, qualifier, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(id.TableName, Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.UnifiedMetricsTable, StringComparison.OrdinalIgnoreCase))
        {
            return id;
        }

        return SemanticVirtualTables.IdentifierFor(tenant, id.TableName);
    }

    /// <summary>
    /// Parses a client dataset name for <paramref name="tenant"/>: <c>domain.schema.table</c> (expanded with <see cref="Expand"/>),
    /// <c>semantic.&lt;model&gt;</c> and, with <paramref name="allowBareModelName"/>, a bare <c>&lt;model&gt;</c> (only a semantic model is ever
    /// addressed by one name). Anything else, and a short semantic name without a tenant, is no dataset name.
    /// </summary>
    public static bool TryParse(string? text, TenantId tenant, bool allowBareModelName, out TableIdentifier id)
    {
        id = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var span = text.AsSpan().Trim();
        var first = span.IndexOf('.');
        if (first < 0)
        {
            return allowBareModelName && TrySemantic(span, tenant, out id);
        }

        var rest = span[(first + 1)..];
        var second = rest.IndexOf('.');
        if (second < 0)
        {
            return span[..first].Equals(SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase) && TrySemantic(rest, tenant, out id);
        }

        var tail = rest[(second + 1)..];
        if (tail.IndexOf('.') >= 0 ||
            !TableIdentifier.TryCreate(span[..first].Trim().ToString(), rest[..second].Trim().ToString(), tail.Trim().ToString(), out var parsed))
        {
            return false;
        }

        id = Expand(parsed, tenant);
        return true;
    }

    /// <summary>
    /// The strict form of <see cref="TryParse"/> for every channel that takes a dataset address: a <c>domain.schema.table</c> id must pass
    /// <see cref="DatasetId.TryParse"/> (no trimming, no slash form, no percent decoding) and is then expanded with <see cref="Expand"/>. The only
    /// shorter forms are <c>semantic.&lt;model&gt;</c> and, with <paramref name="allowBareModelName"/>, a bare <c>&lt;model&gt;</c>, both unpadded and
    /// only for a resolved tenant. A full form with a foreign tenant hash passes unchanged, so it stays an unknown object.
    /// </summary>
    public static bool TryParseStrict(string? text, TenantId tenant, bool allowBareModelName, out TableIdentifier id)
    {
        if (DatasetId.TryParse(text, out var parsed))
        {
            id = Expand(parsed, tenant);
            return true;
        }

        id = default;
        if (string.IsNullOrEmpty(text) || text.Length > DatasetId.MaxLength)
        {
            return false;
        }

        var span = text.AsSpan();
        var dot = span.IndexOf('.');
        if (dot < 0)
        {
            return allowBareModelName && IsModelName(span) && TrySemantic(span, tenant, out id);
        }

        var model = span[(dot + 1)..];
        return span[..dot].Equals(SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase) &&
               IsModelName(model) &&
               TrySemantic(model, tenant, out id);
    }

    /// <summary>
    /// The client-visible name of a catalog identity: <c>products.&lt;schema&gt;.&lt;name&gt;</c> for a product object and <c>semantic.&lt;model&gt;</c>
    /// for a semantic model, otherwise <c>domain.schema.table</c>. A tenant hash is never part of the result.
    /// </summary>
    public static string ShortName(TableIdentifier id)
    {
        if (TryShortParts(id, out var schema, out var name))
        {
            return schema is null ? string.Concat(SemanticVirtualTables.Domain, ".", name) : string.Concat(ProductSource.Name, ".", schema, ".", name);
        }

        return id.ToString();
    }

    /// <summary>The client-visible name of the object <c>domain.schema.name</c> (a discovery object): <see cref="ShortName(TableIdentifier)"/> when the parts form an identifier.</summary>
    public static string ShortName(string domain, string schema, string name) =>
        TableIdentifier.TryCreate(domain, schema, name, out var id) ? ShortName(id) : string.Concat(domain, ".", schema, ".", name);

    /// <summary>
    /// The parts of the short name of a tenant-scoped object: a product yields its schema and name, a semantic model a null schema and its
    /// model name. False for every other identifier.
    /// </summary>
    public static bool TryShortParts(TableIdentifier id, out string? schema, out string name)
    {
        schema = null;
        name = string.Empty;
        if (id.Domain is null || !SemanticVirtualTables.IsTenantSchemaName(id.Schema))
        {
            return false;
        }

        if (string.Equals(id.Domain, SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase))
        {
            name = id.TableName;
            return true;
        }

        if (!ProductSource.IsProductSource(id.Domain))
        {
            return false;
        }

        var table = id.TableName;
        var at = table.IndexOf(ProductSource.Separator, StringComparison.Ordinal);
        if (at <= 0 || at + ProductSource.Separator.Length >= table.Length)
        {
            return false;
        }

        schema = table[..at];
        name = table[(at + ProductSource.Separator.Length)..];
        return true;
    }

    private static bool TrySemantic(ReadOnlySpan<char> model, TenantId tenant, out TableIdentifier id)
    {
        id = default;
        model = model.Trim();
        return !string.IsNullOrWhiteSpace(tenant.Value) &&
               IsModelName(model) &&
               TableIdentifier.TryCreate(SemanticVirtualTables.Domain, SemanticVirtualTables.TenantSchema(tenant), model.ToString(), out id);
    }

    /// <summary>A semantic model name is a plain identifier (letters, digits, underscore); anything else, a procedure id included, is no model name.</summary>
    private static bool IsModelName(ReadOnlySpan<char> name)
    {
        if (name.IsEmpty || name.Length > 256)
        {
            return false;
        }

        foreach (var c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '_')
            {
                return false;
            }
        }

        return true;
    }
}
