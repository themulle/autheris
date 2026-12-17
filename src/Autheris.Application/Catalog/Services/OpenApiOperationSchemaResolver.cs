namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Security;
using Autheris.Domain.Model;

internal sealed record ResolvedOpenApiSchema(
    string SchemaName,
    JsonElement SchemaElement,
    string PathTemplate,
    string? Description,
    string? LongDescription,
    IReadOnlyList<TableColumn> Columns,
    IReadOnlyList<TableColumn> FlaggedColumns,
    string? JsonRootPath = null,
    HttpPaginationConfig? Pagination = null,
    bool HasExplicitPagination = false,
    string? SuggestedPaginationHint = null,
    IReadOnlyList<HttpEndpointParameter>? Parameters = null,
    bool CompleteResponse = false,
    int? ExpectedRows = null,
    IReadOnlyList<string>? UnsendableRequiredParameters = null);

internal sealed record SkippedOpenApiSchema(
    string SchemaName,
    string TableName,
    string Reason);

internal sealed record SkippedOpenApiOperation(
    string Method,
    string PathTemplate);

internal sealed record OpenApiDocumentResolution(
    bool SchemasFound,
    bool IsOperationDriven,
    IReadOnlyList<ResolvedOpenApiSchema> ResolvedSchemas,
    IReadOnlyList<SkippedOpenApiSchema> SkippedSchemas,
    IReadOnlyList<SkippedOpenApiOperation> SkippedOperations,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Resolves virtual table candidates and their GET endpoint path templates from an OpenAPI 2.0/3.x document.
/// Shared by HTTP API ingestion endpoints and Git-based HTTP API sync so all entry points behave identically.
/// </summary>
internal static partial class OpenApiOperationSchemaResolver
{
    private const string PathExtensionKey = "x-autheris-path";
    private static readonly Uri ValidationBaseUri = new("https://example.invalid");

    public static OpenApiDocumentResolution Resolve(
        JsonElement root,
        string documentationSource,
        string? sourceLabel = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(documentationSource);

        var warnings = new List<string>();
        var skippedOperations = new List<SkippedOpenApiOperation>();

        var schemasFound = TryLocateSchemas(root, out var schemasObj);
        var schemaEntries = new List<(string Name, JsonElement Element)>();
        var schemasByName = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        var schemasByNameIgnoreCase = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (schemasFound)
        {
            foreach (var prop in schemasObj.EnumerateObject())
            {
                schemaEntries.Add((prop.Name, prop.Value));
                schemasByName[prop.Name] = prop.Value;
                schemasByNameIgnoreCase.TryAdd(prop.Name, prop.Name);
            }
        }

        var schemaToGetPaths = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var legacySegmentToGetPaths = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var getMetadataByPath = new Dictionary<string, OpenApiGetOperationMetadata>(StringComparer.Ordinal);
        var usableGetMappingsCount = 0;

        if (root.TryGetProperty("paths", out var paths) && paths.ValueKind == JsonValueKind.Object)
        {
            foreach (var pathProp in paths.EnumerateObject())
            {
                var pathStr = pathProp.Name;
                if (!TryValidateEndpointPath(pathStr, out var pathError))
                {
                    warnings.Add(FormatWithSource(sourceLabel, $"Skipped invalid path '{pathStr}': {pathError}"));
                    continue;
                }

                if (pathProp.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var hasGet = false;
                foreach (var op in pathProp.Value.EnumerateObject())
                {
                    var method = op.Name.ToUpperInvariant();
                    if (method is "POST" or "PUT" or "DELETE" or "PATCH")
                    {
                        skippedOperations.Add(new SkippedOpenApiOperation(method, pathStr));
                        continue;
                    }

                    if (method != "GET" || op.Value.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    hasGet = true;
                    getMetadataByPath[pathStr] = ReadGetOperationMetadata(
                        root,
                        pathProp.Value,
                        op.Value,
                        pathStr,
                        sourceLabel,
                        warnings);

                    if (!schemasFound)
                    {
                        continue;
                    }

                    var targetSchema = TryExtractGet200SchemaName(
                        root,
                        op.Value,
                        schemasByName,
                        schemasByNameIgnoreCase);
                    if (targetSchema is null)
                    {
                        continue;
                    }

                    usableGetMappingsCount++;
                    AddDistinctPath(schemaToGetPaths, targetSchema, pathStr);
                }

                if (hasGet)
                {
                    var segments = pathStr.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
                    if (segments.Length > 0)
                    {
                        AddDistinctPath(legacySegmentToGetPaths, segments[^1], pathStr);
                    }
                }
            }
        }

        if (!schemasFound)
        {
            var missingSchemasMessage = string.IsNullOrWhiteSpace(sourceLabel)
                ? "OpenAPI specification has no 'components.schemas' or 'definitions'."
                : $"OpenAPI specification for '{sourceLabel}' has no 'components.schemas' or 'definitions'.";
            warnings.Add(missingSchemasMessage);

            return new OpenApiDocumentResolution(
                SchemasFound: false,
                IsOperationDriven: false,
                ResolvedSchemas: [],
                SkippedSchemas: [],
                SkippedOperations: skippedOperations,
                Warnings: warnings);
        }

        var isOperationDriven = usableGetMappingsCount > 0;
        var resolvedLegacyMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var ambiguousLegacySegments = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        if (!isOperationDriven)
        {
            BuildLegacyPathMap(
                legacySegmentToGetPaths,
                sourceLabel,
                resolvedLegacyMap,
                ambiguousLegacySegments,
                warnings);
        }

        var resolvedSchemas = new List<ResolvedOpenApiSchema>();
        var skippedSchemas = new List<SkippedOpenApiSchema>();

        foreach (var (schemaName, schemaObj) in schemaEntries)
        {
            if (schemaObj.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var tableName = schemaName.ToLowerInvariant();

            var (hasOverride, validOverridePath, overrideWarning) = TryReadPathOverride(schemaObj, schemaName, sourceLabel);
            if (overrideWarning is not null)
            {
                warnings.Add(overrideWarning);
            }

            if (hasOverride && validOverridePath is null)
            {
                skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, "Invalid x-autheris-path override."));
                continue;
            }

            var (columns, flaggedColumns) = ExtractColumns(schemaObj, documentationSource);

            string? resolvedPath;
            if (validOverridePath is not null)
            {
                if (columns.Count == 0)
                {
                    warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, "has no object properties. Skipped."));
                    skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, "No object properties."));
                    continue;
                }

                resolvedPath = validOverridePath;
            }
            else if (isOperationDriven)
            {
                resolvedPath = ResolveOperationDrivenPath(
                    schemaName,
                    tableName,
                    columns.Count,
                    schemaToGetPaths,
                    sourceLabel,
                    warnings,
                    skippedSchemas);

                if (resolvedPath is null)
                {
                    continue;
                }
            }
            else
            {
                if (columns.Count == 0)
                {
                    warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, "has no object properties. Skipped."));
                    skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, "No object properties."));
                    continue;
                }

                resolvedPath = ResolveLegacyPath(
                    schemaName,
                    tableName,
                    resolvedLegacyMap,
                    ambiguousLegacySegments,
                    sourceLabel,
                    warnings,
                    skippedSchemas);

                if (resolvedPath is null)
                {
                    continue;
                }
            }

            var schemaDesc = schemaObj.TryGetProperty("description", out var descProp) && descProp.ValueKind == JsonValueKind.String
                ? descProp.GetString()
                : null;
            var schemaLongDesc = schemaObj.TryGetProperty("x-long-description", out var longDescProp) && longDescProp.ValueKind == JsonValueKind.String
                ? longDescProp.GetString()
                : null;

            getMetadataByPath.TryGetValue(resolvedPath, out var getMeta);
            var normalizedPagination = HttpEndpointConfigRules.NormalizeEffectivePagination(getMeta?.Pagination);
            var filteredParameters = HttpEndpointConfigRules.FilterOperationParameters(
                getMeta?.Parameters,
                resolvedPath,
                normalizedPagination);
            resolvedSchemas.Add(new ResolvedOpenApiSchema(
                SchemaName: schemaName,
                SchemaElement: schemaObj,
                PathTemplate: resolvedPath,
                Description: schemaDesc,
                LongDescription: schemaLongDesc,
                Columns: columns,
                FlaggedColumns: flaggedColumns,
                JsonRootPath: getMeta?.JsonRootPath,
                Pagination: normalizedPagination,
                HasExplicitPagination: getMeta?.HasPaginationExtension ?? false,
                SuggestedPaginationHint: FormatPaginationSuggestion(getMeta, schemaName, sourceLabel),
                Parameters: filteredParameters,
                CompleteResponse: getMeta?.CompleteResponse ?? false,
                ExpectedRows: getMeta?.ExpectedRows,
                UnsendableRequiredParameters: getMeta?.UnsendableRequiredParameters));
        }

        return new OpenApiDocumentResolution(
            SchemasFound: true,
            IsOperationDriven: isOperationDriven,
            ResolvedSchemas: resolvedSchemas,
            SkippedSchemas: skippedSchemas,
            SkippedOperations: skippedOperations,
            Warnings: warnings);
    }

    internal static bool TryValidateEndpointPath(string? path, out string? error)
    {
        error = null;
        if (string.IsNullOrEmpty(path))
        {
            error = "Path must not be empty.";
            return false;
        }

        if (path[0] != '/')
        {
            error = "Path must start with '/'.";
            return false;
        }

        if (path.StartsWith("//", StringComparison.Ordinal))
        {
            error = "Protocol-relative paths ('//') are not allowed.";
            return false;
        }

        if (path.Contains("://", StringComparison.Ordinal))
        {
            error = "Scheme-qualified paths ('://') are not allowed.";
            return false;
        }

        foreach (var ch in path)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch))
            {
                error = "Path must not contain whitespace or control characters.";
                return false;
            }

            if (ch is '\\' or '#' or '@')
            {
                error = $"Path must not contain '{ch}'.";
                return false;
            }
        }

        if (HasDotSegmentOrTraversal(path))
        {
            error = "Path traversal sequences ('..' or '.') are not allowed.";
            return false;
        }

        var unescaped = Uri.UnescapeDataString(path);
        if (!string.Equals(unescaped, path, StringComparison.Ordinal))
        {
            foreach (var ch in unescaped)
            {
                if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch is '\\' or '#' or '@')
                {
                    error = "Percent-encoded path contains forbidden characters.";
                    return false;
                }
            }

            if (HasDotSegmentOrTraversal(unescaped) ||
                unescaped.StartsWith("//", StringComparison.Ordinal) ||
                unescaped.Contains("://", StringComparison.Ordinal))
            {
                error = "Percent-encoded path contains forbidden traversal or scheme sequences.";
                return false;
            }
        }

        if (!OutboundPathPolicy.TryBuild(ValidationBaseUri, path, preserveBasePath: false, allowDotSegments: false, out _, out var policyError))
        {
            error = policyError ?? "Path violates outbound path policy.";
            return false;
        }

        return true;
    }

    private static bool HasDotSegmentOrTraversal(string path)
    {
        if (path.Contains("..", StringComparison.Ordinal))
        {
            return true;
        }

        var span = path.AsSpan();
        while (!span.IsEmpty)
        {
            var slash = span.IndexOf('/');
            var segment = slash < 0 ? span : span[..slash];
            if (segment.SequenceEqual("."))
            {
                return true;
            }

            if (slash < 0)
            {
                break;
            }

            span = span[(slash + 1)..];
        }

        return false;
    }

    private static bool TryLocateSchemas(JsonElement root, out JsonElement schemasObj)
    {
        if (root.TryGetProperty("components", out var components) &&
            components.ValueKind == JsonValueKind.Object &&
            components.TryGetProperty("schemas", out var schemas) &&
            schemas.ValueKind == JsonValueKind.Object)
        {
            schemasObj = schemas;
            return true;
        }

        if (root.TryGetProperty("definitions", out var defs) && defs.ValueKind == JsonValueKind.Object)
        {
            schemasObj = defs;
            return true;
        }

        schemasObj = default;
        return false;
    }

    private static (bool HasOverride, string? ValidPath, string? Warning) TryReadPathOverride(
        JsonElement schemaObj,
        string schemaName,
        string? sourceLabel)
    {
        if (!schemaObj.TryGetProperty(PathExtensionKey, out var overrideProp))
        {
            return (false, null, null);
        }

        if (overrideProp.ValueKind != JsonValueKind.String)
        {
            return (
                true,
                null,
                FormatSchemaWarning(sourceLabel, schemaName, $"declares a non-string '{PathExtensionKey}' override; schema skipped."));
        }

        var raw = overrideProp.GetString();
        if (!TryValidateEndpointPath(raw, out var pathError))
        {
            return (
                true,
                null,
                FormatSchemaWarning(sourceLabel, schemaName, $"declares an invalid '{PathExtensionKey}' override ({pathError}); schema skipped."));
        }

        return (true, raw, null);
    }

    private static string? ResolveOperationDrivenPath(
        string schemaName,
        string tableName,
        int columnCount,
        IReadOnlyDictionary<string, List<string>> schemaToGetPaths,
        string? sourceLabel,
        List<string> warnings,
        List<SkippedOpenApiSchema> skippedSchemas)
    {
        if (!schemaToGetPaths.TryGetValue(schemaName, out var candidates) || candidates.Count == 0)
        {
            var reason = columnCount == 0
                ? "has no matching GET 200 operation and no object properties (nested, enum, or unreferenced schema). Skipped."
                : "has no matching GET 200 operation and was skipped (nested or unreferenced schema).";
            warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, reason));
            skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, reason));
            return null;
        }

        if (candidates.Count == 1)
        {
            if (columnCount == 0)
            {
                warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, "has no object properties. Skipped."));
                skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, "No object properties."));
                return null;
            }

            return candidates[0];
        }

        var orderedCandidates = candidates.OrderBy(static p => p, StringComparer.Ordinal).ToList();
        var parameterless = orderedCandidates
            .Where(static p => !p.Contains('{', StringComparison.Ordinal))
            .ToList();

        if (parameterless.Count == 1)
        {
            warnings.Add(FormatSchemaWarning(
                sourceLabel,
                schemaName,
                $"is returned by multiple GET 200 operations ({string.Join(", ", orderedCandidates)}); selected the unique parameterless path '{parameterless[0]}'."));

            if (columnCount == 0)
            {
                warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, "has no object properties. Skipped."));
                skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, "No object properties."));
                return null;
            }

            return parameterless[0];
        }

        var ambiguityReason = parameterless.Count == 0
            ? $"is returned by multiple GET 200 operations without a unique parameterless path ({string.Join(", ", orderedCandidates)}). Set '{PathExtensionKey}' on the schema to disambiguate. Skipped."
            : $"is returned by multiple parameterless GET 200 operations ({string.Join(", ", parameterless)}). Set '{PathExtensionKey}' on the schema to disambiguate. Skipped.";

        warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, ambiguityReason));
        skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, ambiguityReason));
        return null;
    }

    private static void BuildLegacyPathMap(
        IReadOnlyDictionary<string, List<string>> segmentToPaths,
        string? sourceLabel,
        Dictionary<string, string> resolvedMap,
        Dictionary<string, List<string>> ambiguousSegments,
        List<string> warnings)
    {
        foreach (var (segment, rawPaths) in segmentToPaths.OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            var ordered = rawPaths.OrderBy(static p => p, StringComparer.Ordinal).ToList();
            if (ordered.Count == 1)
            {
                resolvedMap[segment] = ordered[0];
                continue;
            }

            var parameterless = ordered
                .Where(static p => !p.Contains('{', StringComparison.Ordinal))
                .ToList();

            if (parameterless.Count == 1)
            {
                resolvedMap[segment] = parameterless[0];
                warnings.Add(FormatWithSource(
                    sourceLabel,
                    $"Multiple GET paths share last segment '{segment}' ({string.Join(", ", ordered)}); selected the unique parameterless path '{parameterless[0]}'."));
            }
            else
            {
                ambiguousSegments[segment] = ordered;
                warnings.Add(FormatWithSource(
                    sourceLabel,
                    $"Multiple GET paths share last segment '{segment}' without a unique parameterless path ({string.Join(", ", ordered)}). Set '{PathExtensionKey}' on the schema to disambiguate."));
            }
        }
    }

    private static string? ResolveLegacyPath(
        string schemaName,
        string tableName,
        IReadOnlyDictionary<string, string> resolvedLegacyMap,
        IReadOnlyDictionary<string, List<string>> ambiguousLegacySegments,
        string? sourceLabel,
        List<string> warnings,
        List<SkippedOpenApiSchema> skippedSchemas)
    {
        if (ambiguousLegacySegments.TryGetValue(schemaName, out var exactConflicts))
        {
            var reason = $"matches ambiguous GET paths sharing last segment '{schemaName}' ({string.Join(", ", exactConflicts)}). Set '{PathExtensionKey}' on the schema to disambiguate. Skipped.";
            warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, reason));
            skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, reason));
            return null;
        }

        if (resolvedLegacyMap.TryGetValue(schemaName, out var exactMatch))
        {
            return exactMatch;
        }

        var pluralKey = schemaName + "s";
        if (ambiguousLegacySegments.TryGetValue(pluralKey, out var pluralConflicts))
        {
            var reason = $"matches ambiguous GET paths sharing last segment '{pluralKey}' ({string.Join(", ", pluralConflicts)}). Set '{PathExtensionKey}' on the schema to disambiguate. Skipped.";
            warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, reason));
            skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, reason));
            return null;
        }

        if (resolvedLegacyMap.TryGetValue(pluralKey, out var pluralMatch))
        {
            return pluralMatch;
        }

        var fallback = $"/{tableName}";
        if (!TryValidateEndpointPath(fallback, out var fallbackError))
        {
            var reason = $"cannot be mapped to a safe fallback path ({fallbackError}). Skipped.";
            warnings.Add(FormatSchemaWarning(sourceLabel, schemaName, reason));
            skippedSchemas.Add(new SkippedOpenApiSchema(schemaName, tableName, reason));
            return null;
        }

        return fallback;
    }

    private static void AddDistinctPath(Dictionary<string, List<string>> map, string key, string path)
    {
        if (!map.TryGetValue(key, out var list))
        {
            list = new List<string>(1);
            map[key] = list;
        }

        if (!list.Contains(path, StringComparer.Ordinal))
        {
            list.Add(path);
        }
    }

    private static string FormatSchemaWarning(string? sourceLabel, string schemaName, string detail) =>
        string.IsNullOrWhiteSpace(sourceLabel)
            ? $"Schema '{schemaName}' {detail}"
            : $"Schema '{schemaName}' in source '{sourceLabel}' {detail}";

    private static string FormatWithSource(string? sourceLabel, string message) =>
        string.IsNullOrWhiteSpace(sourceLabel)
            ? message
            : $"[source '{sourceLabel}'] {message}";
}
