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
    /// <summary>GraphQL names of a table (a data product by its tenant-neutral names); null when the table is not part of the GraphQL schema.</summary>
    Task<GraphQlTableMapping?> GetTableAsync(TableIdentifier table, CancellationToken ct = default);

    /// <summary>The GraphQL root query field of a table (a data product by its tenant-neutral name); null when the table is not part of the GraphQL schema.</summary>
    Task<string?> GetRootFieldAsync(TableIdentifier table, CancellationToken ct = default);

    /// <summary>
    /// The table behind a GraphQL root query field (exact, case-sensitive) for the server-resolved <paramref name="tenant"/>; a data product
    /// is named by its tenant-neutral field. Null when no catalog table of the caller has this root field.
    /// </summary>
    Task<TableIdentifier?> ResolveRootFieldAsync(string field, TenantId tenant, CancellationToken ct = default);

    /// <summary>
    /// Every catalog table a query document reads (root fields and nested relations; fragments expanded). Empty for a
    /// pure introspection query. Null (fail-closed) when the document cannot be parsed, is not a single query operation
    /// or selects a root field that is not a catalog table. Data product names resolve for the server-resolved <paramref name="tenant"/> only.
    /// </summary>
    Task<IReadOnlyList<TableIdentifier>?> ResolveDocumentTablesAsync(string document, TenantId tenant, CancellationToken ct = default);
}
