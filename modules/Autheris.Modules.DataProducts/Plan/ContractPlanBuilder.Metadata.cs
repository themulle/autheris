namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Odcs;

/// <summary>
/// The metadata half of the plan: names, descriptions, search terms, granularity, glossary bindings and relationships. Every text is untrusted, so it is sanitized and
/// bounded like the other catalog text. A text the document does not name leaves the stored one alone.
/// </summary>
public sealed partial class ContractPlanBuilder
{
    private static void PlanTableTexts(OdcsSchemaObject obj, ResolvedTable table, string key, List<PlanItem> items)
    {
        AddText(items, key, null, PlanFields.TableDisplayName, table.Texts.DisplayName, Clean(obj.BusinessName, DiscoveryTextSanitizer.MaxDisplayNameRunes));
        AddText(items, key, null, PlanFields.TableDescription, table.Texts.Description, CleanDescription(obj.Description));
        AddText(items, key, null, PlanFields.TableSearchTerms, table.Texts.SearchTerms, Terms(obj.Synonyms));
        AddText(items, key, null, PlanFields.TableGranularity, table.Texts.Granularity, CleanDescription(obj.DataGranularityDescription));
        AddText(items, key, null, PlanFields.TableTerms, table.Texts.Terms, GlossaryRules.SerializeTerms(obj.Controls.Terms));
        AddText(items, key, null, PlanFields.TableLogicalTable, table.Texts.LogicalTable, Clean(obj.Controls.LogicalTable, GlossaryRules.MaxTableNameLength));
        AddText(items, key, null, PlanFields.TableRole, table.Texts.TableRole, obj.Controls.TableRole is { } role ? GlossaryRules.ToWire(role) : null);
        AddText(items, key, null, PlanFields.TableMainTable, table.Texts.MainTable, Clean(obj.Controls.MainTable, GlossaryRules.MaxTableNameLength));
    }

    private static void PlanColumnTexts(OdcsProperty property, ResolvedColumn column, string key, List<PlanItem> items)
    {
        AddText(items, key, column.Name, PlanFields.ColumnDisplayName, column.Texts.DisplayName, Clean(property.BusinessName, DiscoveryTextSanitizer.MaxDisplayNameRunes));
        AddText(items, key, column.Name, PlanFields.ColumnDescription, column.Texts.Description, CleanDescription(property.Description));
        AddText(items, key, column.Name, PlanFields.ColumnSearchTerms, column.Texts.SearchTerms, Terms(property.Synonyms));
        AddText(items, key, column.Name, PlanFields.ColumnTerms, column.Texts.Terms, GlossaryRules.SerializeTerms(property.Controls.Terms));
    }

    private static void AddText(List<PlanItem> items, string key, string? column, string field, string? current, string? wanted)
    {
        if (string.IsNullOrEmpty(wanted))
        {
            return;
        }

        var stored = string.IsNullOrEmpty(current) ? null : current;
        items.Add(string.Equals(stored, wanted, StringComparison.Ordinal)
            ? new PlanItem(key, column, PlanAction.Unchanged, field, stored, wanted, PlanReasons.Same)
            : new PlanItem(key, column, PlanAction.Propose, field, stored, wanted, stored is null ? PlanReasons.Added : PlanReasons.Changed));
    }

    private static string? Clean(string? text, int maxRunes) => DiscoveryTextSanitizer.SanitizeText(text, maxRunes);

    private static string? CleanDescription(string? text) => DiscoveryTextSanitizer.SanitizeText(text, DiscoveryTextSanitizer.MaxDescriptionRunes, allowNewlinesAndTabs: true);

    private static string? Terms(IReadOnlyList<DocumentSynonym> synonyms) => CatalogSearchTerms.Serialize(CatalogSearchTerms.Normalize(synonyms.Select(s => s.Text)));

    /// <summary>One end of a relationship: the physical table name and column as the document means them.</summary>
    private readonly record struct Reference(string Table, string Column);

    private sealed record PendingRelation(PlannedTable Child, string Path, string ParentTable, IReadOnlyList<string> ParentColumns, IReadOnlyList<string> ChildColumns);

    private sealed record ResolvedRelation(PendingRelation Source, TableIdentifier Parent);

    /// <summary>
    /// Plans the relationships after all documents, so a contract can point to a table another document of the request describes. A target outside the
    /// request counts only when the caller may discover the table and see the key columns; otherwise the item is the same as for a missing table.
    /// </summary>
    private async Task PlanRelationsAsync(List<PlannedTable> tables, VisibleColumnsReader? visibleColumns, List<PlanItem> items, CancellationToken ct)
    {
        var pending = new List<PendingRelation>();
        foreach (var document in tables.GroupBy(t => t.Document))
        {
            var references = new ReferenceIndex(document.First().Target.Document);
            foreach (var table in document)
            {
                CollectRelations(table, references, pending, items);
            }
        }

        if (pending.Count == 0)
        {
            return;
        }

        var available = await ResolveParentsAsync(tables, pending, visibleColumns, ct).ConfigureAwait(false);
        var resolved = new List<ResolvedRelation>();
        foreach (var relation in pending)
        {
            var childColumns = relation.Child.Target.Table.Columns.Select(c => c.Name);
            if (!relation.ChildColumns.All(c => childColumns.Contains(c, StringComparer.OrdinalIgnoreCase)))
            {
                items.Add(RelationItem(relation, PlanAction.Ignored, null, PlanReasons.ColumnNotInTable));
            }
            else if (available.TryGetValue(NameKey(relation.Child.Scope, relation.ParentTable), out var parent) && relation.ParentColumns.All(c => parent.Columns.Contains(c, StringComparer.OrdinalIgnoreCase)))
            {
                resolved.Add(new ResolvedRelation(relation, parent.Table));
            }
            else
            {
                items.Add(RelationItem(relation, PlanAction.Ignored, null, PlanReasons.RelationTargetNotAvailable));
            }
        }

        if (resolved.Count == 0)
        {
            return;
        }

        var stored = (await _state.ListRelationsAsync(ct).ConfigureAwait(false))
            .SelectMany(r => new[] { r, r.Inverted() })
            .Select(r => Signature(r.ParentTableIdentifier, r.ChildTableIdentifier, r.JoinKeysParent, r.JoinKeysChild))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var planned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in resolved.GroupBy(r => (r.Parent, Child: r.Source.Child.Target.Table.Table)))
        {
            // Several keys to the same parent (role-playing) need distinct names, like in the dbt import.
            var many = pair.Select(r => string.Join(',', r.Source.ChildColumns)).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1;
            foreach (var (relation, parent) in pair)
            {
                var signature = Signature(parent, pair.Key.Child, relation.ParentColumns, relation.ChildColumns);
                if (!planned.Add(signature))
                {
                    continue;
                }

                var value = JsonSerializer.Serialize(
                    new
                    {
                        name = many ? RelationNameDefaults.ForParentAndChildColumns(parent.TableName, relation.ChildColumns) : RelationNameDefaults.ForParent(parent.TableName),
                        parent = parent.ToString(),
                        child = pair.Key.Child.ToString(),
                        parentColumns = relation.ParentColumns,
                        childColumns = relation.ChildColumns,
                    },
                    Json);
                items.Add(stored.Contains(signature)
                    ? RelationItem(relation, PlanAction.Unchanged, value, PlanReasons.Same)
                    : RelationItem(relation, PlanAction.Propose, value, PlanReasons.Added));
            }
        }
    }

    private static void CollectRelations(PlannedTable table, ReferenceIndex references, List<PendingRelation> pending, List<PlanItem> items)
    {
        var obj = table.Target.SchemaObject;
        var own = PhysicalName(obj);
        void Add(string path, IReadOnlyList<Reference?> from, IReadOnlyList<string> to)
        {
            var targets = to.Select(references.Resolve).ToList();
            var relation = new PendingRelation(table, path, targets[0]?.Table ?? string.Empty, [.. targets.Select(t => t?.Column ?? string.Empty)], [.. from.Select(f => f?.Column ?? string.Empty)]);
            var supported = targets.All(t => string.Equals(t?.Table, relation.ParentTable, StringComparison.OrdinalIgnoreCase))
                && from.All(f => string.Equals(f?.Table, own, StringComparison.OrdinalIgnoreCase))
                && RelationKeyRules.Validate(relation.ParentColumns, relation.ChildColumns) is null;
            if (supported)
            {
                pending.Add(relation);
            }
            else
            {
                items.Add(RelationItem(relation, PlanAction.Ignored, null, PlanReasons.RelationNotSupported));
            }
        }

        for (var i = 0; i < obj.Relationships.Count; i++)
        {
            Add($"{table.Path}.relationships[{Number(i)}]", [.. obj.Relationships[i].From.Select(references.Resolve)], obj.Relationships[i].To);
        }

        for (var p = 0; p < obj.Properties.Count; p++)
        {
            var property = obj.Properties[p];
            for (var i = 0; i < property.Relationships.Count; i++)
            {
                Add($"{table.Path}.properties[{Number(p)}].relationships[{Number(i)}]", [new Reference(own, property.PhysicalName ?? property.Name)], property.Relationships[i].To);
            }
        }
    }

    private static PlanItem RelationItem(PendingRelation relation, PlanAction action, string? value, string reason) =>
        new(relation.Child.Target.Key, null, action, PlanFields.TableRelation, null, value, reason) { Document = relation.Child.Document, Path = relation.Path };

    private async Task<Dictionary<string, (TableIdentifier Table, IReadOnlyCollection<string> Columns)>> ResolveParentsAsync(
        List<PlannedTable> tables, List<PendingRelation> pending, VisibleColumnsReader? visibleColumns, CancellationToken ct)
    {
        var available = new Dictionary<string, (TableIdentifier Table, IReadOnlyCollection<string> Columns)>(StringComparer.OrdinalIgnoreCase);
        foreach (var table in tables)
        {
            available[NameKey(table.Scope, table.Target.Table.Table.TableName)] = (table.Target.Table.Table, [.. table.Target.Table.Columns.Select(c => c.Name)]);
        }

        if (visibleColumns is null)
        {
            return available;
        }

        foreach (var scope in pending.Where(r => !available.ContainsKey(NameKey(r.Child.Scope, r.ParentTable))).ToLookup(r => r.Child.Scope, r => r.ParentTable))
        {
            var lookups = await _state.ResolveTablesAsync(scope.Key.DataSource, scope.Key.Schema, scope.ToHashSet(StringComparer.OrdinalIgnoreCase), ct).ConfigureAwait(false);
            var candidates = lookups.Values.Where(l => l.Table is not null).Select(l => l.Table!.Table).ToList();
            foreach (var (table, columns) in await visibleColumns(candidates, ct).ConfigureAwait(false))
            {
                available[NameKey(scope.Key, table.TableName)] = (table, columns);
            }
        }

        return available;
    }

    private static string NameKey(Scope scope, string table) => $"{scope.DataSource}\n{scope.Schema}\n{table}";

    /// <summary>The identity of a relation: the two tables and the key pairs, whatever their order.</summary>
    private static string Signature(TableIdentifier parent, TableIdentifier child, IReadOnlyList<string> parentColumns, IReadOnlyList<string> childColumns) =>
        $"{parent}\n{child}\n{string.Join('\n', parentColumns.Zip(childColumns, (p, c) => p + "=" + c).Order(StringComparer.OrdinalIgnoreCase))}";

    /// <summary>
    /// Resolves the references of one contract. A reference is <c>object.property</c> (by name) or <c>/schema/object/properties/property</c> (by id or
    /// name). An object the contract does not describe is taken as a table of the same schema. A reference to another file is not resolved.
    /// </summary>
    private sealed class ReferenceIndex(OdcsContract contract)
    {
        private readonly Dictionary<string, OdcsSchemaObject> _byName = Index(contract, o => o.Name);
        private readonly Dictionary<string, OdcsSchemaObject> _byId = Index(contract, o => o.Id);

        public Reference? Resolve(string reference)
        {
            if (reference.Contains('/', StringComparison.Ordinal))
            {
                return reference.TrimStart('/').Split('/') is ["schema", var id, "properties", var property] && (_byId.GetValueOrDefault(id) ?? _byName.GetValueOrDefault(id)) is { } target
                    ? new Reference(PhysicalName(target), Column(target, property))
                    : null;
            }

            for (var dot = reference.LastIndexOf('.'); dot > 0; dot = reference.LastIndexOf('.', dot - 1))
            {
                if (dot < reference.Length - 1 && _byName.TryGetValue(reference[..dot], out var target))
                {
                    return new Reference(PhysicalName(target), Column(target, reference[(dot + 1)..]));
                }
            }

            return reference.Split('.') is [{ Length: > 0 } table, { Length: > 0 } column] ? new Reference(table, column) : null;
        }

        private static string Column(OdcsSchemaObject obj, string name)
        {
            var property = obj.Properties.FirstOrDefault(p => string.Equals(p.Name, name, StringComparison.Ordinal)) ?? obj.Properties.FirstOrDefault(p => string.Equals(p.Id, name, StringComparison.Ordinal));
            return property?.PhysicalName ?? property?.Name ?? name;
        }

        private static Dictionary<string, OdcsSchemaObject> Index(OdcsContract contract, Func<OdcsSchemaObject, string?> key) =>
            contract.Schema.Where(o => key(o) is not null).DistinctBy(key, StringComparer.Ordinal).ToDictionary(o => key(o)!, StringComparer.Ordinal);
    }
}
