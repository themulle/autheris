namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.External;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Resolves declared parameter and output signatures for procedure data products from <see cref="IProcedureRegistry"/>
/// and projects them onto discovery and external catalog DTOs.
/// </summary>
internal static class ProcedureProductMetadataResolver
{
    public const string DefaultOutputType = "unknown";

    public static ProcedureDefinition? TryResolve(IProcedureRegistry? registry, TableMetadata table, TenantId tenant)
    {
        if (registry is null || table.Table.ObjectKind != DiscoveryObjectKind.Procedure)
        {
            return null;
        }

        if (!ProductSource.TryParse(table.Identifier, tenant, out var productSchema, out var productName))
        {
            return null;
        }

        if (!registry.TryGet(tenant, productName, out var registered) || registered is null)
        {
            return null;
        }

        return string.Equals(registered.Definition.ProductSchema, productSchema, StringComparison.OrdinalIgnoreCase)
            ? registered.Definition
            : null;
    }

    public static IReadOnlyList<DiscoveryProcedureParameter> BuildParameters(ProcedureDefinition? definition)
    {
        if (definition is null || definition.Parameters.Count == 0)
        {
            return [];
        }

        var result = new List<DiscoveryProcedureParameter>(definition.Parameters.Count);
        foreach (var p in definition.Parameters)
        {
            result.Add(new DiscoveryProcedureParameter(
                Name: p.Name,
                Type: p.SqlType,
                Required: p.IsRequired,
                Description: DiscoveryTextSanitizer.SanitizeText(p.Description, DiscoveryTextSanitizer.MaxDescriptionRunes)));
        }

        return result;
    }

    public static IReadOnlyList<DiscoveryProcedureOutput> BuildOutputs(ProcedureDefinition? definition, TableMetadata? table = null)
    {
        if (definition is { DeclaredOutputs.Count: > 0 })
        {
            var result = new List<DiscoveryProcedureOutput>(definition.DeclaredOutputs.Count);
            foreach (var name in definition.DeclaredOutputs)
            {
                var type = definition.DeclaredOutputTypes.TryGetValue(name, out var declared) && !string.IsNullOrWhiteSpace(declared)
                    ? declared
                    : DefaultOutputType;
                result.Add(new DiscoveryProcedureOutput(name, type));
            }

            return result;
        }

        if (table is { Columns.Count: > 0 })
        {
            return table.Columns
                .Where(static c => !c.DiscoveryHidden)
                .Select(static c => new DiscoveryProcedureOutput(c.ColumnName, string.IsNullOrWhiteSpace(c.DataType) ? DefaultOutputType : c.DataType))
                .ToList();
        }

        return [];
    }

    public static DiscoveryObject ApplyTo(DiscoveryObject obj, TableMetadata table, TenantId tenant, IProcedureRegistry? registry)
    {
        if (obj.Kind != DiscoveryObjectKind.Procedure)
        {
            return obj;
        }

        var def = TryResolve(registry, table, tenant);
        var description = obj.Description ?? DiscoveryTextSanitizer.SanitizeText(def?.Description ?? def?.Summary, DiscoveryTextSanitizer.MaxDescriptionRunes);
        return obj with
        {
            Description = description,
            SamplesAvailable = false,
            Parameters = BuildParameters(def),
            Outputs = BuildOutputs(def, table)
        };
    }

    public static IReadOnlyList<ExternalCatalogProcedureParameterDto>? ToExternalParameters(IReadOnlyList<DiscoveryProcedureParameter>? parameters) =>
        parameters?.Select(static p => new ExternalCatalogProcedureParameterDto(p.Name, p.Type, p.Required, p.Description)).ToArray();

    public static IReadOnlyList<ExternalCatalogProcedureOutputDto>? ToExternalOutputs(IReadOnlyList<DiscoveryProcedureOutput>? outputs) =>
        outputs?.Select(static o => new ExternalCatalogProcedureOutputDto(o.Name, o.Type)).ToArray();
}
