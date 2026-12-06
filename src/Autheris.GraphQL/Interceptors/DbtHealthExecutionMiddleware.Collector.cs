namespace Autheris.GraphQL.Interceptors;

using System;
using System.Collections.Generic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Language;

public sealed partial class DbtHealthExecutionMiddleware
{
    // The circuit breaker stores the health of a model it cannot map under (recording domain, "default" schema, model name).
    private const string UnmappedModelSchema = "default";

    // dbt runs recorded under the shared "default" domain quarantine the unmapped model of that name for every caller (fail closed).
    private const string SharedHealthDomain = "default";

    /// <summary>
    /// One health check: <see cref="Label"/> is the GraphQL field or argument text the caller wrote, <see cref="HealthKeys"/> the ids the
    /// circuit breaker may store the health under (in lookup order), and <see cref="Table"/> the real table id when it is known.
    /// </summary>
    private sealed record HealthCandidate(string Label, IReadOnlyList<TableIdentifier> HealthKeys, TableIdentifier? Table);

    /// <summary>What an operation reads: catalog tables with their real ids, and names that may only name a dbt model.</summary>
    private sealed class ReferencedTables
    {
        public List<(string Label, TableIdentifier Table)> Tables { get; } = [];

        public HashSet<TableIdentifier> SeenTables { get; } = [];

        public List<string> ModelNames { get; } = [];

        public HashSet<string> SeenModelNames { get; } = new(StringComparer.OrdinalIgnoreCase);

        public void AddTable(string label, TableIdentifier table)
        {
            if (SeenTables.Add(table))
            {
                Tables.Add((label, table));
            }
        }

        public void AddModelName(string name)
        {
            if (SeenModelNames.Add(name))
            {
                ModelNames.Add(name);
            }
        }
    }

    private static List<HealthCandidate> BuildHealthCandidates(ReferencedTables referenced, TenantId tenant, IDbtTestTargetMap? targetMap)
    {
        var candidates = new List<HealthCandidate>(referenced.Tables.Count + referenced.ModelNames.Count);

        foreach (var (label, table) in referenced.Tables)
        {
            // A mapped dbt model stores its health under the real table id. A model the target map does not know falls back to the
            // guessed key of its name in the circuit breaker, so the table name's guessed keys are checked too (fail closed).
            var keys = new List<TableIdentifier>(3) { table };
            if (targetMap is null || !targetMap.TryResolveModel(tenant, table.TableName, out _))
            {
                AddGuessedKeys(keys, tenant, table.TableName);
            }

            candidates.Add(new HealthCandidate(label, keys, table));
        }

        foreach (var name in referenced.ModelNames)
        {
            if (targetMap is not null && targetMap.TryResolveModel(tenant, name, out var mapped))
            {
                if (!referenced.SeenTables.Contains(mapped))
                {
                    candidates.Add(new HealthCandidate(name, [mapped], mapped));
                }

                continue;
            }

            var keys = new List<TableIdentifier>(2);
            AddGuessedKeys(keys, tenant, name);
            if (keys.Count > 0)
            {
                candidates.Add(new HealthCandidate(name, keys, null));
            }
        }

        return candidates;
    }

    /// <summary>
    /// The keys the circuit breaker uses for a model it cannot map: (caller domain, default, name), then (shared default domain, default, name).
    /// #341: a name that cannot form an identifier (empty, dotted, line breaks) names no dbt model and adds no key.
    /// </summary>
    private static void AddGuessedKeys(List<TableIdentifier> keys, TenantId tenant, string name)
    {
        if (!TableIdentifier.TryCreate(tenant.Value, UnmappedModelSchema, name, out var tenantKey))
        {
            return;
        }

        if (!keys.Contains(tenantKey))
        {
            keys.Add(tenantKey);
        }

        if (!string.Equals(tenant.Value, SharedHealthDomain, StringComparison.OrdinalIgnoreCase))
        {
            var sharedKey = new TableIdentifier(SharedHealthDomain, UnmappedModelSchema, name);
            if (!keys.Contains(sharedKey))
            {
                keys.Add(sharedKey);
            }
        }
    }

    /// <summary>
    /// GQL-14: type-agnostic walk of every operation in the document. Type conditions are never evaluated, so over-collection fails
    /// closed. A fragment is expanded once per context (root, non-catalog subtree, or one catalog table), which bounds cycles and
    /// repeated spreads.
    /// </summary>
    private sealed class ReferencedTableCollector
    {
        private enum WalkContext
        {
            Root,
            NonCatalog,
            Table
        }

        private readonly Dictionary<string, FragmentDefinitionNode> _fragments = new(StringComparer.Ordinal);
        private readonly HashSet<(string Fragment, WalkContext Context, TableIdentifier Table)> _expanded = [];
        private readonly ISchemaDefinition? _schema;
        private readonly IReadOnlyList<IVariableValueCollection>? _variableCollections;
        private readonly System.Text.Json.JsonElement? _rawVariables;
        private readonly ReferencedTables _result = new();
        private bool _catalogRoots;

        private ReferencedTableCollector(
            ISchemaDefinition? schema,
            IReadOnlyList<IVariableValueCollection>? variableCollections,
            System.Text.Json.JsonElement? rawVariables)
        {
            _schema = schema;
            _variableCollections = variableCollections;
            _rawVariables = rawVariables;
        }

        public static ReferencedTables Collect(
            DocumentNode document,
            ISchemaDefinition? schema,
            IReadOnlyList<IVariableValueCollection>? variableCollections,
            System.Text.Json.JsonElement? rawVariables)
        {
            var collector = new ReferencedTableCollector(schema, variableCollections, rawVariables);
            foreach (var definition in document.Definitions)
            {
                if (definition is FragmentDefinitionNode fragment)
                {
                    collector._fragments[fragment.Name.Value] = fragment;
                }
            }

            foreach (var definition in document.Definitions)
            {
                if (definition is OperationDefinitionNode operation)
                {
                    // Catalog table roots exist only on Query; a mutation or subscription field that shares a name with one is not a
                    // table read, and its name/table arguments must still be collected.
                    collector._catalogRoots = operation.Operation == OperationType.Query;
                    collector.WalkRoot(operation.SelectionSet.Selections);
                }
            }

            return collector._result;
        }

        private bool TryExpand(
            FragmentSpreadNode spread,
            WalkContext context,
            TableIdentifier table,
            [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out FragmentDefinitionNode? fragment) =>
            _fragments.TryGetValue(spread.Name.Value, out fragment) && _expanded.Add((spread.Name.Value, context, table));

        private void WalkRoot(IReadOnlyList<ISelectionNode> selections)
        {
            foreach (var selection in selections)
            {
                switch (selection)
                {
                    case InlineFragmentNode inline:
                        WalkRoot(inline.SelectionSet.Selections);
                        break;
                    case FragmentSpreadNode spread when TryExpand(spread, WalkContext.Root, default, out var fragment):
                        WalkRoot(fragment.SelectionSet.Selections);
                        break;
                    case FieldNode field when !field.Name.Value.StartsWith("__", StringComparison.Ordinal):
                        WalkRootField(field);
                        break;
                }
            }
        }

        private void WalkRootField(FieldNode field)
        {
            var name = field.Name.Value;
            if (_catalogRoots &&
                _schema?.QueryType is { } queryType &&
                queryType.Fields.TryGetField(name, out var definition) &&
                definition.Features.Get<CatalogRootFieldFeature>() is { Table: { } table } feature)
            {
                _result.AddTable(name, table.Identifier);
                if (field.SelectionSet is not null)
                {
                    WalkTable(field.SelectionSet.Selections, table, feature.SchemaModel);
                }

                return;
            }

            // Not a catalog table root (procedure, generic table lookup, unknown field): its name and its name/table arguments may name
            // a dbt model; nested field names are result fields, only their name/table arguments are collected.
            _result.AddModelName(name);
            CollectNameArguments(field);
            if (field.SelectionSet is not null)
            {
                WalkNonCatalog(field.SelectionSet.Selections);
            }
        }

        private void WalkNonCatalog(IReadOnlyList<ISelectionNode> selections)
        {
            foreach (var selection in selections)
            {
                switch (selection)
                {
                    case InlineFragmentNode inline:
                        WalkNonCatalog(inline.SelectionSet.Selections);
                        break;
                    case FragmentSpreadNode spread when TryExpand(spread, WalkContext.NonCatalog, default, out var fragment):
                        WalkNonCatalog(fragment.SelectionSet.Selections);
                        break;
                    case FieldNode field:
                        CollectNameArguments(field);
                        if (field.SelectionSet is not null)
                        {
                            WalkNonCatalog(field.SelectionSet.Selections);
                        }

                        break;
                }
            }
        }

        /// <summary>
        /// Inside a catalog table only registered relation fields read another table. Other fields with a selection set (connection
        /// edges and nodes, aggregate groups) stay on the same table; columns add nothing.
        /// </summary>
        private void WalkTable(IReadOnlyList<ISelectionNode> selections, CatalogTableType table, CatalogSchemaModel? model)
        {
            foreach (var selection in selections)
            {
                switch (selection)
                {
                    case InlineFragmentNode inline:
                        WalkTable(inline.SelectionSet.Selections, table, model);
                        break;
                    case FragmentSpreadNode spread when TryExpand(spread, WalkContext.Table, table.Identifier, out var fragment):
                        WalkTable(fragment.SelectionSet.Selections, table, model);
                        break;
                    case FieldNode field:
                        WalkTableField(field, table, model);
                        break;
                }
            }
        }

        private void WalkTableField(FieldNode field, CatalogTableType table, CatalogSchemaModel? model)
        {
            if (FindRelation(table, field.Name.Value) is not { } relation)
            {
                if (field.SelectionSet is not null)
                {
                    WalkTable(field.SelectionSet.Selections, table, model);
                }

                return;
            }

            _result.AddTable(field.Name.Value, relation.TargetTableIdentifier);
            if (field.SelectionSet is not null &&
                model?.TablesByIdentifier.TryGetValue(relation.TargetTableIdentifier, out var target) == true)
            {
                WalkTable(field.SelectionSet.Selections, target, model);
            }
        }

        private static CatalogRelationField? FindRelation(CatalogTableType table, string fieldName)
        {
            foreach (var relation in table.Relations)
            {
                if (string.Equals(relation.FieldName, fieldName, StringComparison.Ordinal))
                {
                    return relation;
                }
            }

            return null;
        }

        private void CollectNameArguments(FieldNode field)
        {
            foreach (var arg in field.Arguments)
            {
                if (!string.Equals(arg.Name.Value, "name", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(arg.Name.Value, "table", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (arg.Value is StringValueNode literal)
                {
                    _result.AddModelName(literal.Value);
                }
                else if (arg.Value is VariableNode variable)
                {
                    CollectVariable(variable.Name.Value);
                }
            }
        }

        private void CollectVariable(string variableName)
        {
            if (_variableCollections is not null)
            {
                foreach (var variables in _variableCollections)
                {
                    if (variables.TryGetValue<StringValueNode>(variableName, out var value) && value is not null)
                    {
                        _result.AddModelName(value.Value);
                    }
                }
            }

            if (_rawVariables is { ValueKind: System.Text.Json.JsonValueKind.Object } raw &&
                raw.TryGetProperty(variableName, out var rawValue) &&
                rawValue.ValueKind == System.Text.Json.JsonValueKind.String &&
                rawValue.GetString() is { } text &&
                !string.IsNullOrWhiteSpace(text))
            {
                _result.AddModelName(text);
            }
        }
    }
}
