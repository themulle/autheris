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
/// Resolves declared parameter, output, and origin metadata for procedure and view data products
/// and projects them onto discovery and external catalog DTOs.
/// </summary>
internal static class ProcedureProductMetadataResolver
{
    public const string DefaultOutputType = "unknown";

    public static ProcedureDefinition? TryResolve(IProcedureRegistry? registry, TableMetadata table)
    {
        if (registry is null || table.Table.ObjectKind != DiscoveryObjectKind.Procedure)
        {
            return null;
        }

        if (!ProductSource.TryParse(table.Identifier, out var productSchema, out var productName))
        {
            return null;
        }

        if (!registry.TryGet(productName, out var registered) || registered is null)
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

    public static IReadOnlyList<DiscoveryProcedureOutput> BuildOutputs(ProcedureDefinition? definition, TableMetadata? table = null) =>
        BuildOutputs(definition, table, includeHiddenColumns: false, currentObj: null, visibleSources: null);

    /// <summary>The base tables of the declared output sources (the tables an output's origin names).</summary>
    internal static IEnumerable<TableIdentifier> EnumerateOutputSourceTables(ProcedureDefinition definition)
    {
        foreach (var source in definition.DeclaredOutputSources.Values)
        {
            if (source.ToTableIdentifier(definition.TableDomain) is { } id)
            {
                yield return id;
            }
        }
    }

    private static string? VisibleOutputSource(ProcedureDefinition? definition, string name, IReadOnlySet<TableIdentifier>? visibleSources) =>
        definition?.DeclaredOutputSources is { } sources && sources.TryGetValue(name, out var declared) &&
        visibleSources is not null && declared.ToTableIdentifier(definition.TableDomain) is { } id && visibleSources.Contains(id)
            ? FormatOutputSource(declared)
            : null;

    public static IReadOnlyList<DiscoveryProcedureOutput> BuildOutputs(
        ProcedureDefinition? definition,
        TableMetadata? table,
        bool includeHiddenColumns,
        DiscoveryObject? currentObj,
        IReadOnlySet<TableIdentifier>? visibleSources)
    {
        HashSet<string>? hiddenCols = null;
        Dictionary<string, string?>? tableDescriptions = null;
        if (table is { Columns.Count: > 0 })
        {
            foreach (var col in table.Columns)
            {
                if (col.DiscoveryHidden && !includeHiddenColumns)
                {
                    (hiddenCols ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase)).Add(col.ColumnName);
                }
                else if (!string.IsNullOrWhiteSpace(col.Description))
                {
                    (tableDescriptions ??= new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase))[col.ColumnName] = col.Description;
                }
            }
        }

        HashSet<string>? deniedCols = null;
        if (currentObj is { Access: DiscoveryAccessState.Granted, Columns.Count: > 0 })
        {
            foreach (var col in currentObj.Columns)
            {
                if (!DiscoveryColumnVisibility.IsVisible(col.State))
                {
                    (deniedCols ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase)).Add(col.Name);
                }
            }
        }

        var hiddenTextCols = currentObj?.HiddenTextColumns;

        if (definition is { DeclaredOutputs.Count: > 0 })
        {
            var result = new List<DiscoveryProcedureOutput>(definition.DeclaredOutputs.Count);
            foreach (var name in definition.DeclaredOutputs)
            {
                if (hiddenCols?.Contains(name) == true || deniedCols?.Contains(name) == true)
                {
                    continue;
                }

                var type = definition.DeclaredOutputTypes.TryGetValue(name, out var declared) && !string.IsNullOrWhiteSpace(declared)
                    ? declared
                    : DefaultOutputType;

                string? rawDescription = null;
                if (definition.DeclaredOutputDescriptions is not null
                    && definition.DeclaredOutputDescriptions.TryGetValue(name, out var declaredDescription)
                    && !string.IsNullOrWhiteSpace(declaredDescription))
                {
                    rawDescription = declaredDescription;
                }
                else if (tableDescriptions is not null && tableDescriptions.TryGetValue(name, out var tableDescription))
                {
                    rawDescription = tableDescription;
                }

                var description = hiddenTextCols?.Contains(name) == true
                    ? null
                    : DiscoveryTextSanitizer.SanitizeText(rawDescription, DiscoveryTextSanitizer.MaxDescriptionRunes);

                var source = VisibleOutputSource(definition, name, visibleSources);

                result.Add(new DiscoveryProcedureOutput(name, type, description, source));
            }

            return result;
        }

        if (table is { Columns.Count: > 0 })
        {
            var result = new List<DiscoveryProcedureOutput>(table.Columns.Count);
            foreach (var c in table.Columns)
            {
                if ((c.DiscoveryHidden && !includeHiddenColumns) || deniedCols?.Contains(c.ColumnName) == true)
                {
                    continue;
                }

                var type = string.IsNullOrWhiteSpace(c.DataType) ? DefaultOutputType : c.DataType;
                var description = hiddenTextCols?.Contains(c.ColumnName) == true
                    ? null
                    : DiscoveryTextSanitizer.SanitizeText(c.Description, DiscoveryTextSanitizer.MaxDescriptionRunes);
                var source = VisibleOutputSource(definition, c.ColumnName, visibleSources);

                result.Add(new DiscoveryProcedureOutput(c.ColumnName, type, description, source));
            }

            return result;
        }

        return [];
    }

    public static DiscoveryObjectOrigin? BuildProcedureOrigin(ProcedureDefinition? definition, DataProduct? product = null)
    {
        if (definition is not null && TrySplitProcedureName(definition.ProcedureName, out var procSchema, out var procName))
        {
            var domain = !string.IsNullOrWhiteSpace(definition.DataSource)
                ? definition.DataSource.Trim()
                : product?.BaseObjects.FirstOrDefault() is { } first && !string.IsNullOrWhiteSpace(first.Domain)
                    ? first.Domain
                    : definition.CatalogDomain;
            if (!string.IsNullOrWhiteSpace(domain))
            {
                return new DiscoveryObjectOrigin(domain, procSchema, procName);
            }
        }

        if (product is { Kind: DataProductKind.Procedure, BaseObjects.Count: > 0 })
        {
            var b = product.BaseObjects[0];
            return new DiscoveryObjectOrigin(b.Domain, b.Schema, b.TableName);
        }

        return null;
    }

    public static bool TrySplitProcedureName(string? procedureName, out string schema, out string name)
    {
        schema = string.Empty;
        name = string.Empty;
        if (string.IsNullOrWhiteSpace(procedureName))
        {
            return false;
        }

        var parts = procedureName.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length < 2)
        {
            return false;
        }

        schema = parts[^2];
        name = parts[^1];
        return !string.IsNullOrWhiteSpace(schema) && !string.IsNullOrWhiteSpace(name);
    }

    public static string? FormatOutputSource(ResultColumnSource? source)
    {
        if (source is null || string.IsNullOrWhiteSpace(source.Table) || string.IsNullOrWhiteSpace(source.Column))
        {
            return null;
        }

        var table = source.Table.Trim();
        var column = source.Column.Trim();
        return string.IsNullOrWhiteSpace(source.Schema)
            ? $"{table}.{column}"
            : $"{source.Schema.Trim()}.{table}.{column}";
    }

    internal static IEnumerable<string> EnumerateReferencedTableKeys(ProcedureDefinition definition)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (definition.ReferencedTables is { Count: > 0 })
        {
            foreach (var rt in definition.ReferencedTables)
            {
                var trimmed = rt?.Trim();
                if (!string.IsNullOrWhiteSpace(trimmed) && seen.Add(trimmed))
                {
                    yield return trimmed;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(definition.ResultTable))
        {
            var trimmedResult = definition.ResultTable.Trim();
            if (seen.Add(trimmedResult))
            {
                yield return trimmedResult;
            }
        }
    }

    /// <summary>Referenced tables of a procedure restricted to the ones the caller can see; unresolvable keys are dropped.</summary>
    public static IReadOnlyList<string>? BuildReferencedTables(ProcedureDefinition? definition, IReadOnlySet<TableIdentifier> visible)
    {
        if (definition is null || visible.Count == 0)
        {
            return null;
        }

        List<string>? result = null;
        foreach (var key in EnumerateReferencedTableKeys(definition))
        {
            if (definition.TryResolveTable(key, out var id) && visible.Contains(id))
            {
                (result ??= []).Add(key);
            }
        }

        return result;
    }

    public static DiscoveryObject ApplyTo(DiscoveryObject obj, TableMetadata table, IProcedureRegistry? registry) =>
        ApplyTo(obj, table, registry, resolved: null, includeHiddenColumns: false);

    public static DiscoveryObject ApplyTo(
        DiscoveryObject obj,
        TableMetadata table,
        IProcedureRegistry? registry,
        ResolvedProductOrigin? resolved,
        bool includeHiddenColumns = false)
    {
        if (obj.Kind == DiscoveryObjectKind.Procedure)
        {
            var def = TryResolve(registry, table);
            var description = obj.Description ?? DiscoveryTextSanitizer.SanitizeText(def?.Description ?? def?.Summary, DiscoveryTextSanitizer.MaxDescriptionRunes);
            return obj with
            {
                Description = description,
                SamplesAvailable = false,
                Parameters = BuildParameters(def),
                Outputs = BuildOutputs(def, table, includeHiddenColumns, obj, resolved?.VisibleSourceTables),
                Origin = resolved?.Origin,
                ReferencedTables = resolved?.ReferencedTables,
                CallName = def?.Name
            };
        }

        if (resolved?.Origins is { Count: > 0 } origins)
        {
            return obj with
            {
                Origin = origins.Count == 1 ? origins[0] : null,
                Origins = origins
            };
        }

        return obj;
    }

    public static IReadOnlyList<ExternalCatalogProcedureParameterDto>? ToExternalParameters(IReadOnlyList<DiscoveryProcedureParameter>? parameters) =>
        parameters?.Select(static p => new ExternalCatalogProcedureParameterDto(p.Name, p.Type, p.Required, p.Description)).ToArray();

    public static IReadOnlyList<ExternalCatalogProcedureOutputDto>? ToExternalOutputs(IReadOnlyList<DiscoveryProcedureOutput>? outputs) =>
        outputs?.Select(static o => new ExternalCatalogProcedureOutputDto(o.Name, o.Type, o.Description, o.Source)).ToArray();

    public static ExternalCatalogOriginDto? ToExternalOrigin(DiscoveryObjectOrigin? origin) =>
        origin is null ? null : new ExternalCatalogOriginDto(origin.Domain, origin.Schema, origin.Name);

    public static IReadOnlyList<ExternalCatalogOriginDto>? ToExternalOrigins(IReadOnlyList<DiscoveryObjectOrigin>? origins) =>
        origins?.Select(static o => new ExternalCatalogOriginDto(o.Domain, o.Schema, o.Name)).ToArray();
}
