namespace Autheris.GraphQL.Catalog;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;

/// <summary>
/// The client-facing GraphQL names of data products. The shared schema registers a product under its catalog identity
/// (<c>products_t_&lt;tenanthash&gt;_&lt;schema&gt;__&lt;name&gt;</c> and the names derived from it); a client addresses it by the tenant-neutral
/// name <c>products_&lt;schema&gt;_&lt;name&gt;</c>, which is resolved per request for the server-resolved tenant only. One instance belongs to
/// one <see cref="CatalogSchemaModel"/> and is cached with it.
/// <para>
/// A neutral name that equals any name of the model (a real table, another product) is never mapped, and all names of the product it
/// belongs to are dropped (fail closed): a real table can neither be shadowed nor reached through the mapping, and no name maps twice.
/// </para>
/// </summary>
public sealed class ProductGraphQlNames
{
    private static readonly ConditionalWeakTable<CatalogSchemaModel, ProductGraphQlNames> Cache = new();

    private readonly HashSet<string> _allNames = new(StringComparer.Ordinal);
    private readonly HashSet<string> _productNames = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<CatalogTableType>> _productsByTenantSchema = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ProductGraphQlTenantNames> _tenants = new(StringComparer.Ordinal);

    private ProductGraphQlNames(CatalogSchemaModel model)
    {
        foreach (var table in model.Tables)
        {
            var isProduct = IsProductTable(table.Identifier);
            foreach (var name in DerivedNames(table))
            {
                _allNames.Add(name);
                if (isProduct)
                {
                    _productNames.Add(name);
                }
            }

            if (isProduct)
            {
                if (!_productsByTenantSchema.TryGetValue(table.Identifier.Schema, out var list))
                {
                    list = [];
                    _productsByTenantSchema[table.Identifier.Schema] = list;
                }

                list.Add(table);
            }
        }
    }

    /// <summary>The names of <paramref name="model"/>; built once per model instance.</summary>
    public static ProductGraphQlNames For(CatalogSchemaModel model)
    {
        ArgumentNullException.ThrowIfNull(model);
        return Cache.GetValue(model, static m => new ProductGraphQlNames(m));
    }

    /// <summary>True when the model holds at least one data product.</summary>
    public bool HasProducts => _productNames.Count > 0;

    /// <summary>True for a schema name that belongs to a data product of any tenant (its catalog-identity name). Clients never use such a name.</summary>
    public bool IsProductName(string name) => _productNames.Contains(name);

    /// <summary>True for a catalog identity of a data product (reserved product source and a tenant schema).</summary>
    public static bool IsProductTable(TableIdentifier id) =>
        ProductSource.IsProductSource(id.Domain) && SemanticVirtualTables.IsTenantSchemaName(id.Schema);

    /// <summary>The names of <paramref name="tenant"/>'s products; empty for no tenant or a tenant without products.</summary>
    public ProductGraphQlTenantNames ForTenant(TenantId tenant) =>
        string.IsNullOrWhiteSpace(tenant.Value) ? ProductGraphQlTenantNames.Empty : ForTenantSchema(SemanticVirtualTables.TenantSchema(tenant));

    /// <summary>The names of the products in tenant schema <paramref name="tenantSchema"/> (<c>t_&lt;hash&gt;</c>).</summary>
    public ProductGraphQlTenantNames ForTenantSchema(string tenantSchema)
    {
        // Only tenants that own a product get an entry, so the cache is bounded by the model.
        if (!_productsByTenantSchema.TryGetValue(tenantSchema, out var products))
        {
            return ProductGraphQlTenantNames.Empty;
        }

        return _tenants.GetOrAdd(tenantSchema, static (key, state) => state.Self.BuildTenant(key, state.Products), (Self: this, Products: products));
    }

    /// <summary>Every schema name a catalog table type declares: the entity, filter, order-by, root, connection and aggregate names.</summary>
    internal static IEnumerable<string> DerivedNames(CatalogTableType table)
    {
        yield return table.TypeName;
        yield return table.FilterTypeName;
        yield return table.OrderByTypeName;
        yield return table.QueryFieldName;
        yield return table.QueryFieldName + "Connection";
        yield return table.TypeName + "Connection";
        yield return table.TypeName + "Edge";
        foreach (var aggregate in AggregateTypeNames.For(table.TypeName).All())
        {
            yield return aggregate;
        }
    }

    private ProductGraphQlTenantNames BuildTenant(string tenantSchema, List<CatalogTableType> products)
    {
        var candidates = new List<(CatalogTableType Table, List<(string Internal, string Client)> Pairs)>(products.Count);
        var clientCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var table in products)
        {
            if (ClientPairs(table) is not { } pairs)
            {
                continue;
            }

            candidates.Add((table, pairs));
            foreach (var (_, client) in pairs)
            {
                clientCounts[client] = clientCounts.GetValueOrDefault(client) + 1;
            }
        }

        var toInternal = new Dictionary<string, string>(StringComparer.Ordinal);
        var toClient = new Dictionary<string, string>(StringComparer.Ordinal);
        var exposed = new HashSet<TableIdentifier>();
        foreach (var (table, pairs) in candidates)
        {
            var conflict = false;
            foreach (var (_, client) in pairs)
            {
                if (_allNames.Contains(client) || clientCounts[client] > 1)
                {
                    conflict = true;
                    break;
                }
            }

            if (conflict)
            {
                continue;
            }

            exposed.Add(table.Identifier);
            foreach (var (internalName, client) in pairs)
            {
                toInternal[client] = internalName;
                toClient[internalName] = client;
            }
        }

        return new ProductGraphQlTenantNames(toInternal, toClient, exposed, tenantSchema);
    }

    /// <summary>The (internal, client) pairs of one product; null when its identity does not split into schema and name.</summary>
    private static List<(string Internal, string Client)>? ClientPairs(CatalogTableType table)
    {
        var tableName = table.Identifier.TableName;
        var at = tableName.IndexOf(ProductSource.Separator, StringComparison.Ordinal);
        if (at <= 0 || at + ProductSource.Separator.Length >= tableName.Length ||
            !string.Equals(table.QueryFieldName, table.TypeName, StringComparison.Ordinal))
        {
            return null;
        }

        var clientBase = CatalogSchemaModel.SanitizeGraphQlName(
            $"{ProductSource.Name}_{tableName[..at]}_{tableName[(at + ProductSource.Separator.Length)..]}");
        var internalBase = table.TypeName;
        var pairs = new List<(string, string)>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in DerivedNames(table))
        {
            if (!seen.Add(name))
            {
                continue;
            }

            if (!name.StartsWith(internalBase, StringComparison.Ordinal))
            {
                return null;
            }

            pairs.Add((name, string.Concat(clientBase, name.AsSpan(internalBase.Length))));
        }

        return pairs;
    }
}

/// <summary>
/// The neutral and internal names of the data products of one tenant. Built from the server-resolved tenant only; a name of another tenant
/// is never part of it.
/// </summary>
public sealed class ProductGraphQlTenantNames
{
    public static ProductGraphQlTenantNames Empty { get; } = new(
        new Dictionary<string, string>(StringComparer.Ordinal),
        new Dictionary<string, string>(StringComparer.Ordinal),
        [],
        string.Empty);

    private readonly Dictionary<string, string> _toInternal;
    private readonly Dictionary<string, string> _toClient;
    private readonly HashSet<TableIdentifier> _exposed;

    internal ProductGraphQlTenantNames(Dictionary<string, string> toInternal, Dictionary<string, string> toClient, HashSet<TableIdentifier> exposed, string scopeKey)
    {
        ScopeKey = scopeKey;
        _toInternal = toInternal;
        _toClient = toClient;
        _exposed = exposed;
    }

    public bool IsEmpty => _toInternal.Count == 0;

    /// <summary>A server-side key of the tenant (its tenant schema) for cache scoping; never part of a client-visible name.</summary>
    internal string ScopeKey { get; }

    /// <summary>The schema name behind the neutral name <paramref name="clientName"/>; false for any other name.</summary>
    public bool TryToInternal(string clientName, out string internalName) =>
        _toInternal.TryGetValue(clientName, out internalName!);

    /// <summary>The neutral name of the tenant's schema name <paramref name="internalName"/>; false for any other name.</summary>
    public bool TryToClient(string internalName, out string clientName) =>
        _toClient.TryGetValue(internalName, out clientName!);

    /// <summary>True when the product <paramref name="table"/> of this tenant is reachable under its neutral names.</summary>
    public bool IsExposed(TableIdentifier table) => _exposed.Contains(table);
}
