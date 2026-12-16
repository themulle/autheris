namespace Autheris.GraphQL.Mcp;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

// Issue #1902: the declared relations of a table, independent of which tables the GraphQL schema contains.
public sealed partial class CatalogGraphQlMap
{
    public Task<IReadOnlyList<GraphQlRelationMapping>?> GetDeclaredRelationsAsync(TableIdentifier table, CancellationToken ct = default) =>
        _relationMap is null ? RelationsOfAsync(GetTableAsync(table, ct)) : GetUnpartitionedRelationsAsync(table, ct);

    private static async Task<IReadOnlyList<GraphQlRelationMapping>?> RelationsOfAsync(Task<GraphQlTableMapping?> mapping) =>
        (await mapping.ConfigureAwait(false))?.Relations;

    /// <summary>
    /// Issue #1902: the relations of the unpartitioned view. A relation keeps its GraphQL field only when the live schema has the
    /// same relation (target, direction and join columns) on this table; every other relation has no field (it is not navigable).
    /// </summary>
    private async Task<IReadOnlyList<GraphQlRelationMapping>?> GetUnpartitionedRelationsAsync(TableIdentifier table, CancellationToken ct)
    {
        var declared = await _relationMap!.GetDeclaredRelationsAsync(table, ct).ConfigureAwait(false);
        if (declared is not { Count: > 0 })
        {
            return declared;
        }

        var schema = (await GetTableAsync(table, ct).ConfigureAwait(false))?.Relations ?? [];
        var fields = new Dictionary<string, Queue<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in schema)
        {
            if (r.Field is not { } field)
            {
                continue;
            }

            var key = RelationKey(r);
            if (!fields.TryGetValue(key, out var queue))
            {
                queue = new Queue<string>();
                fields[key] = queue;
            }

            queue.Enqueue(field);
        }

        var result = new GraphQlRelationMapping[declared.Count];
        for (var i = 0; i < declared.Count; i++)
        {
            var r = declared[i];
            var field = fields.TryGetValue(RelationKey(r), out var queue) && queue.TryDequeue(out var f) ? f : null;
            result[i] = string.Equals(field, r.Field, StringComparison.Ordinal) ? r : r with { Field = field };
        }

        return result;

        static string RelationKey(GraphQlRelationMapping r) =>
            string.Join(
                '\u001f',
                r.Target.ToString(),
                r.IsList ? "1" : "0",
                string.Join('\u001e', r.Columns ?? []),
                string.Join('\u001e', r.TargetColumns ?? []));
    }

    private Func<TableMetadata, bool>? TableFilter(ConcurrentDictionary<string, bool>? seen) =>
        _unpartitioned ? _typeModule?.CreateUnpartitionedTableFilter(seen) : _typeModule?.CreateCatalogTableFilter(seen);
}
