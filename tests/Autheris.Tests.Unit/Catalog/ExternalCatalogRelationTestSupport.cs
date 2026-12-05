namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Catalog.Discovery;

internal static class ExternalCatalogRelationTestSupport
{
    public static TableMetadata Table(string name, string? displayName = null, bool active = true, params string[] columns)
    {
        var meta = DiscoveryTestBuilder.MakeTable(
            "pg",
            name,
            columns: columns.Length == 0
                ? [("id", false, false), ("customer_id", false, false), ("tenant_id", false, false)]
                : columns.Select(static c => (c, false, false)).ToArray());
        return meta with { Table = meta.Table with { DisplayName = displayName ?? name, IsActive = active } };
    }

    public static TableRelation Relation(
        TableMetadata parent,
        TableMetadata child,
        string[] parentKeys,
        string[] childKeys,
        RelationCardinality cardinality = RelationCardinality.OneToMany) => new()
    {
        Id = Guid.NewGuid(),
        ParentTableId = parent.Table.Id,
        ParentTableIdentifier = parent.Identifier,
        ChildTableId = child.Table.Id,
        ChildTableIdentifier = child.Identifier,
        JoinKeysParent = parentKeys,
        JoinKeysChild = childKeys,
        Cardinality = cardinality
    };

    public static CatalogSnapshot Snapshot(IReadOnlyList<TableMetadata> tables, params TableRelation[] relations) =>
        CatalogSnapshot.Create(new CatalogVersion(1, 1), tables, relations);

    public static IReadOnlySet<string> Columns(TableMetadata table) =>
        table.Columns.Select(static c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>> AllColumns(IEnumerable<TableMetadata> tables) =>
        tables.ToDictionary(static t => t.Identifier, static t => Columns(t));
}
