namespace Autheris.GraphQL.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;
using HotChocolate.Language;
using HotChocolate.Types;

public sealed partial class CatalogGraphQlTypeModule
{
    private static readonly HashSet<string> ReservedFieldArgumentNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "where",
        "orderBy",
        "first",
        "offset",
        "after"
    };

    private static void AddOperationParameterArguments(
        IObjectFieldDescriptor field,
        IReadOnlyList<CatalogHttpParameter> parameters)
    {
        foreach (var p in parameters)
        {
            if (string.IsNullOrWhiteSpace(p.ArgumentName) || ReservedFieldArgumentNames.Contains(p.ArgumentName))
            {
                continue;
            }

            field.Argument(p.ArgumentName, a =>
            {
                a.Type(new NamedTypeNode(p.ScalarName));
                var requirementLabel = p.Required
                    ? $"Required {p.Location.ToString().ToLowerInvariant()} argument for upstream HTTP parameter '{p.ParameterName}'."
                    : $"Optional {p.Location.ToString().ToLowerInvariant()} argument for upstream HTTP parameter '{p.ParameterName}'.";
                var description = string.IsNullOrWhiteSpace(p.Description)
                    ? requirementLabel
                    : $"{requirementLabel} {p.Description}";
                a.Description(description);
            });
        }
    }

    private static void AddRelationFields(
        IObjectTypeDescriptor d,
        CatalogTableType table,
        CatalogSchemaModel schemaModel,
        ICatalogRelationRegistry relationRegistry)
    {
        foreach (var rel in table.Relations)
        {
            relationRegistry.Register(table.TypeName, rel.FieldName, rel.Cardinality);
            if (rel.IsList)
            {
                var relField = d.Field(rel.FieldName)
                    .Type(new ListTypeNode(new NonNullTypeNode(new NamedTypeNode(rel.TargetTypeName))))
                    .Argument("where", a => a.Type(new NamedTypeNode($"{rel.TargetTypeName}_filter")))
                    .Argument("orderBy", a => a.Type(new ListTypeNode(new NonNullTypeNode(new NamedTypeNode($"{rel.TargetTypeName}_order_by")))))
                    .Argument("first", a => a.Type(new NamedTypeNode("Int")).DefaultValue(100))
                    .Argument("offset", a => a.Type(new NamedTypeNode("Int")).DefaultValue(0));
                AddRelationOperationParameterArguments(relField, rel, schemaModel);
                relField.Resolve(ctx => ResolveRelationValue(ctx, rel));
            }
            else
            {
                var relField = d.Field(rel.FieldName)
                    .Type(new NamedTypeNode(rel.TargetTypeName))
                    .Argument("where", a => a.Type(new NamedTypeNode($"{rel.TargetTypeName}_filter")));
                AddRelationOperationParameterArguments(relField, rel, schemaModel);
                relField.Resolve(ctx => ResolveRelationValue(ctx, rel));
            }
        }
    }

    private static void AddRelationOperationParameterArguments(
        IObjectFieldDescriptor field,
        CatalogRelationField rel,
        CatalogSchemaModel schemaModel)
    {
        var target = schemaModel.Tables.FirstOrDefault(t => t.Identifier == rel.TargetTableIdentifier);
        if (target is { OperationParameters.Count: > 0 })
        {
            AddOperationParameterArguments(field, target.OperationParameters);
        }
    }
}
