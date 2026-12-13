namespace Autheris.GraphQL.Catalog;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using HotChocolate;
using HotChocolate.Language;

/// <summary>
/// Rewrites a client document from the neutral data product names to the schema names of the governance domain's products
/// (<see cref="ProductGraphQlDomainNames"/>). Root fields, fragment type conditions and variable types are rewritten; a rewritten root
/// field keeps the neutral name as its response name. Fields below the root (columns, relations) are never touched.
/// <para>
/// A schema name of a data product (exposed or not) in the client document is replaced with a per-request placeholder
/// that exists nowhere in the schema, so it fails exactly like a name that never existed; <see cref="Result.Placeholders"/> maps each
/// placeholder back to what the client sent. A neutral name that is also a schema name is never rewritten (the schema name wins).
/// </para>
/// </summary>
public static class ProductGraphQlDocumentTranslator
{
    private const string PlaceholderPrefix = "autheris_unknown_";

    /// <summary>The rewritten document; <see cref="Changed"/> is false (and <see cref="Document"/> the input) when nothing was rewritten.</summary>
    public sealed record Result(DocumentNode Document, bool Changed, IReadOnlyDictionary<string, string> Placeholders);

    private static readonly IReadOnlyDictionary<string, string> NoPlaceholders = new Dictionary<string, string>(StringComparer.Ordinal);

    public static Result Translate(DocumentNode document, ProductGraphQlNames names, ProductGraphQlDomainNames domainNames, ISchemaDefinition? schema)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(names);
        ArgumentNullException.ThrowIfNull(domainNames);

        var state = new State(names, domainNames, schema);
        List<IDefinitionNode>? definitions = null;
        for (var i = 0; i < document.Definitions.Count; i++)
        {
            var original = document.Definitions[i];
            var rewritten = original switch
            {
                OperationDefinitionNode operation => RewriteOperation(operation, state),
                FragmentDefinitionNode fragment => RewriteFragment(fragment, state),
                _ => original
            };

            if (!ReferenceEquals(rewritten, original))
            {
                definitions ??= [.. document.Definitions];
                definitions[i] = rewritten;
            }
        }

        return definitions is null
            ? new Result(document, false, NoPlaceholders)
            : new Result(document.WithDefinitions(definitions), true, state.Placeholders ?? NoPlaceholders);
    }

    private sealed class State(ProductGraphQlNames names, ProductGraphQlDomainNames domainNames, ISchemaDefinition? schema)
    {
        private string? _prefix;

        public Dictionary<string, string>? Placeholders { get; private set; }

        public string QueryTypeName { get; } = schema?.QueryType.Name ?? "Query";

        /// <summary>The name to send to the schema, or null when <paramref name="name"/> stays as it is.</summary>
        public string? MapRootField(string name)
        {
            if (names.IsProductName(name))
            {
                return Placeholder(name);
            }

            return domainNames.TryToInternal(name, out var internalName) && !IsRootFieldOfSchema(name) ? internalName : null;
        }

        public string? MapType(string name)
        {
            if (names.IsProductName(name))
            {
                return Placeholder(name);
            }

            return domainNames.TryToInternal(name, out var internalName) && !IsTypeOfSchema(name) ? internalName : null;
        }

        private bool IsRootFieldOfSchema(string name) => schema is not null && schema.QueryType.Fields.TryGetField(name, out _);

        private bool IsTypeOfSchema(string name) => schema is not null && schema.Types.ContainsName(name);

        private string Placeholder(string original)
        {
            _prefix ??= PlaceholderPrefix + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)) + "_";
            Placeholders ??= new Dictionary<string, string>(StringComparer.Ordinal);
            var placeholder = _prefix + Placeholders.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Placeholders[placeholder] = original;
            return placeholder;
        }
    }

    private static OperationDefinitionNode RewriteOperation(OperationDefinitionNode operation, State state)
    {
        var variables = RewriteVariables(operation.VariableDefinitions, state);
        var selectionSet = operation.Operation == OperationType.Query
            ? RewriteSelectionSet(operation.SelectionSet, root: true, state)
            : RewriteSelectionSet(operation.SelectionSet, root: false, state);

        if (variables is null && ReferenceEquals(selectionSet, operation.SelectionSet))
        {
            return operation;
        }

        return new OperationDefinitionNode(
            operation.Location,
            operation.Name,
            operation.Description,
            operation.Operation,
            variables ?? operation.VariableDefinitions,
            operation.Directives,
            selectionSet);
    }

    private static FragmentDefinitionNode RewriteFragment(FragmentDefinitionNode fragment, State state)
    {
        var typeCondition = RewriteNamedType(fragment.TypeCondition, state);
        var root = string.Equals(fragment.TypeCondition.Name.Value, state.QueryTypeName, StringComparison.Ordinal);
        var selectionSet = RewriteSelectionSet(fragment.SelectionSet, root, state);
        var result = fragment;
        if (!ReferenceEquals(typeCondition, fragment.TypeCondition))
        {
            result = result.WithTypeCondition(typeCondition);
        }

        if (!ReferenceEquals(selectionSet, fragment.SelectionSet))
        {
            result = result.WithSelectionSet(selectionSet);
        }

        return result;
    }

    private static List<VariableDefinitionNode>? RewriteVariables(IReadOnlyList<VariableDefinitionNode> variables, State state)
    {
        List<VariableDefinitionNode>? result = null;
        for (var i = 0; i < variables.Count; i++)
        {
            var type = RewriteType(variables[i].Type, state);
            if (!ReferenceEquals(type, variables[i].Type))
            {
                result ??= [.. variables];
                result[i] = variables[i].WithType(type);
            }
        }

        return result;
    }

    private static ITypeNode RewriteType(ITypeNode type, State state) => type switch
    {
        NamedTypeNode named => RewriteNamedType(named, state),
        ListTypeNode list when RewriteType(list.Type, state) is var inner && !ReferenceEquals(inner, list.Type) => list.WithType(inner),
        NonNullTypeNode nonNull when RewriteType(nonNull.Type, state) is INullableTypeNode inner && !ReferenceEquals(inner, nonNull.Type) =>
            new NonNullTypeNode(nonNull.Location, inner),
        _ => type
    };

    private static NamedTypeNode RewriteNamedType(NamedTypeNode named, State state) =>
        state.MapType(named.Name.Value) is { } mapped ? named.WithName(named.Name.WithValue(mapped)) : named;

    private static SelectionSetNode RewriteSelectionSet(SelectionSetNode set, bool root, State state)
    {
        List<ISelectionNode>? selections = null;
        for (var i = 0; i < set.Selections.Count; i++)
        {
            var original = set.Selections[i];
            var rewritten = original switch
            {
                FieldNode field => RewriteField(field, root, state),
                InlineFragmentNode inline => RewriteInline(inline, root, state),
                _ => original
            };

            if (!ReferenceEquals(rewritten, original))
            {
                selections ??= [.. set.Selections];
                selections[i] = rewritten;
            }
        }

        return selections is null ? set : new SelectionSetNode(set.Location, selections);
    }

    private static FieldNode RewriteField(FieldNode field, bool root, State state)
    {
        var result = field;
        if (root && state.MapRootField(field.Name.Value) is { } mapped)
        {
            // The response keeps the name the client wrote; a placeholder stays unaliased so that its error names the client's text.
            var isPlaceholder = state.Placeholders?.ContainsKey(mapped) == true;
            result = result.WithName(field.Name.WithValue(mapped));
            if (field.Alias is null && !isPlaceholder)
            {
                result = result.WithAlias(new NameNode(field.Name.Value));
            }
        }

        if (root && field.Name.Value == "__type")
        {
            result = RewriteTypeLookup(result, state);
        }

        if (field.SelectionSet is { } selectionSet)
        {
            var nested = RewriteSelectionSet(selectionSet, root: false, state);
            if (!ReferenceEquals(nested, selectionSet))
            {
                result = result.WithSelectionSet(nested);
            }
        }

        return result;
    }

    /// <summary>Introspection <c>__type(name: "...")</c> with a literal name looks a data product type up like the document does.</summary>
    private static FieldNode RewriteTypeLookup(FieldNode field, State state)
    {
        for (var i = 0; i < field.Arguments.Count; i++)
        {
            var argument = field.Arguments[i];
            if (argument.Name.Value == "name" && argument.Value is StringValueNode literal && state.MapType(literal.Value) is { } mapped)
            {
                var arguments = new List<ArgumentNode>(field.Arguments);
                arguments[i] = argument.WithValue(new StringValueNode(mapped));
                return field.WithArguments(arguments);
            }
        }

        return field;
    }

    private static InlineFragmentNode RewriteInline(InlineFragmentNode inline, bool root, State state)
    {
        var result = inline;
        var stillRoot = root;
        if (inline.TypeCondition is { } condition)
        {
            stillRoot = root && string.Equals(condition.Name.Value, state.QueryTypeName, StringComparison.Ordinal);
            var rewritten = RewriteNamedType(condition, state);
            if (!ReferenceEquals(rewritten, condition))
            {
                result = result.WithTypeCondition(rewritten);
            }
        }

        var selectionSet = RewriteSelectionSet(inline.SelectionSet, stillRoot, state);
        return ReferenceEquals(selectionSet, inline.SelectionSet) ? result : result.WithSelectionSet(selectionSet);
    }
}
