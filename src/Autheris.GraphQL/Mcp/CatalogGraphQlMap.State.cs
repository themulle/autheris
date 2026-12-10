namespace Autheris.GraphQL.Mcp;

using System.Collections.Concurrent;
using System.Linq;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.GraphQL.Catalog;

public sealed partial class CatalogGraphQlMap
{
    private sealed class CachedMapState(
        CatalogSchemaModel model,
        CatalogVersion? version,
        long fullBuildTimestamp,
        ConcurrentDictionary<string, bool>? transportSeen)
    {
        private readonly ConcurrentDictionary<TableIdentifier, GraphQlTableMapping> _mappings = new();

        public CatalogSchemaModel Model { get; } = model;
        public CatalogVersion? Version { get; } = version;
        public long FullBuildTimestamp { get; } = fullBuildTimestamp;
        public ConcurrentDictionary<string, bool>? TransportSeen { get; } = transportSeen;

        public GraphQlTableMapping? GetTableMapping(TableIdentifier table)
        {
            if (!Model.TablesByIdentifier.TryGetValue(table, out var entry))
            {
                return null;
            }

            if (ClientView(entry) is not { } view)
            {
                return null;
            }

            return _mappings.GetOrAdd(entry.Identifier, _ => BuildTableMapping(view));
        }

        public string? GetRootField(TableIdentifier table) =>
            Model.TablesByIdentifier.TryGetValue(table, out var entry) ? ClientView(entry)?.QueryFieldName : null;

        /// <summary>
        /// A data product's names as its tenant's clients see them (the neutral names); null when the product has no neutral names (a
        /// collision). Every other table is returned as is.
        /// </summary>
        private CatalogTableType? ClientView(CatalogTableType entry)
        {
            if (!ProductGraphQlNames.IsProductTable(entry.Identifier))
            {
                return entry;
            }

            var tenant = ProductGraphQlNames.For(Model).ForTenantSchema(entry.Identifier.Schema);
            return tenant.IsExposed(entry.Identifier) &&
                   tenant.TryToClient(entry.TypeName, out var typeName) &&
                   tenant.TryToClient(entry.QueryFieldName, out var fieldName) &&
                   tenant.TryToClient(entry.FilterTypeName, out var filterName) &&
                   tenant.TryToClient(entry.OrderByTypeName, out var orderByName)
                ? entry with { TypeName = typeName, QueryFieldName = fieldName, FilterTypeName = filterName, OrderByTypeName = orderByName }
                : null;
        }

        /// <summary>A catalog root field for <paramref name="tenant"/>: a data product by its neutral name only (its schema name is no client name).</summary>
        public TableIdentifier? ResolveRootField(string field, TenantId tenant)
        {
            var names = ProductGraphQlNames.For(Model);
            if (names.IsProductName(field))
            {
                return null;
            }

            if (Model.TablesByQueryFieldName.TryGetValue(field, out var entry))
            {
                return entry.Identifier;
            }

            return names.ForTenant(tenant).TryToInternal(field, out var internalName) &&
                   Model.TablesByQueryFieldName.TryGetValue(internalName, out var product)
                ? product.Identifier
                : null;
        }

        private static GraphQlTableMapping BuildTableMapping(CatalogTableType entry) => new(
            entry.Identifier,
            entry.QueryFieldName,
            entry.TypeName,
            entry.FilterTypeName,
            entry.OrderByTypeName,
            entry.Columns
                .Select(static c => new GraphQlColumnMapping(c.ColumnName, c.FieldName, CatalogGraphQlTypeModule.GetScalarName(c.FieldType)))
                .ToArray(),
            entry.Relations
                .Select(static r => new GraphQlRelationMapping(r.FieldName, r.TargetTableIdentifier, r.IsList, r.ParentColumns, r.ChildColumns))
                .ToArray(),
            CatalogRootFieldSignatures.ListArguments(entry),
            // The schema builder adds the aggregate field whenever aggregation is enabled, which production always does (SQL tables only).
            entry.Metadata.DataSourceType == DataSourceType.Sql ? CatalogRootFieldSignatures.Aggregate(entry) : null,
            entry.Metadata.DataSourceType == DataSourceType.Sql ? CatalogRootFieldSignatures.Connection(entry) : null,
            Autheris.Application.DataSources.Services.BulkStreamKey.TryResolve(entry.Metadata)?.Columns ?? []);
    }
}
