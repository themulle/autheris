namespace Autheris.Application.Mcp.Interfaces;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The catalog part of the GraphQL schema as seen by MCP: GraphQL names of a table and the tables a GraphQL document reads.
/// </summary>
public interface IGraphQlCatalogMap
{
    /// <summary>GraphQL names of a table (a data product by its short names); null when the table is not part of the GraphQL schema.</summary>
    Task<GraphQlTableMapping?> GetTableAsync(TableIdentifier table, CancellationToken ct = default);

    /// <summary>The GraphQL root query field of a table (a data product by its short name); null when the table is not part of the GraphQL schema.</summary>
    Task<string?> GetRootFieldAsync(TableIdentifier table, CancellationToken ct = default);

    /// <summary>
    /// The table behind a GraphQL root query field (exact, case-sensitive); a data product
    /// is named by its short field. Null when no catalog table of the caller has this root field.
    /// </summary>
    Task<TableIdentifier?> ResolveRootFieldAsync(string field, CancellationToken ct = default);

    /// <summary>
    /// Every catalog table a query document reads (root fields and nested relations; fragments expanded). Empty for a
    /// pure introspection query. Null (fail-closed) when the document cannot be parsed, is not a single query operation
    /// or selects a root field that is not a catalog table. Data product names resolve to the products of the domain schema.
    /// </summary>
    Task<IReadOnlyList<TableIdentifier>?> ResolveDocumentTablesAsync(string document, CancellationToken ct = default);
}

/// <summary>
/// The declared (stored) relations of a table, independent of which tables the GraphQL schema contains: with
/// <c>SchemaPartitioning</c> (or the catalog schema switched off) a table outside the schema still has its relations, with the
/// same targets, join columns and direction as an unpartitioned schema. A relation the live schema has no field for has no
/// <see cref="GraphQlRelationMapping.Field"/>. The caller still applies its own visibility to the owning table, the target and
/// both join columns.
/// </summary>
public interface IDeclaredRelationMap
{
    /// <summary>The declared relations of a table; null when the table has no catalog entry.</summary>
    Task<IReadOnlyList<GraphQlRelationMapping>?> GetDeclaredRelationsAsync(TableIdentifier table, CancellationToken ct = default);
}

/// <summary>Reads the declared relations of a table through a catalog map.</summary>
public static class GraphQlCatalogMapRelations
{
    /// <summary>
    /// The declared relations of a table (see <see cref="IDeclaredRelationMap"/>); a map without a declared-relations view
    /// answers with the relations of its GraphQL schema.
    /// </summary>
    public static async Task<IReadOnlyList<GraphQlRelationMapping>?> GetDeclaredRelationsAsync(
        this IGraphQlCatalogMap map, TableIdentifier table, CancellationToken ct = default)
    {
        System.ArgumentNullException.ThrowIfNull(map);
        return map is IDeclaredRelationMap declared
            ? await declared.GetDeclaredRelationsAsync(table, ct).ConfigureAwait(false)
            : (await map.GetTableAsync(table, ct).ConfigureAwait(false))?.Relations;
    }
}
