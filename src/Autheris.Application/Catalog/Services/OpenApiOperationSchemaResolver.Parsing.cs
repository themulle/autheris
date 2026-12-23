namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

internal static partial class OpenApiOperationSchemaResolver
{
    private const string ComponentsSchemasPrefix = "#/components/schemas/";
    private const string DefinitionsPrefix = "#/definitions/";
    private const string ComponentsResponsesPrefix = "#/components/responses/";
    private const string ResponsesPrefix = "#/responses/";

    private static string? TryExtractGet200SchemaName(
        JsonElement root,
        JsonElement getOperation,
        IReadOnlyDictionary<string, JsonElement> schemasByName,
        IReadOnlyDictionary<string, string> schemasByNameIgnoreCase)
    {
        if (!getOperation.TryGetProperty("responses", out var responses) || responses.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (!responses.TryGetProperty("200", out var resp200) || resp200.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (!TryResolveResponseObject(root, resp200, out var resolvedResp))
        {
            return null;
        }

        JsonElement responseSchema = default;
        var hasSchema = false;

        if (resolvedResp.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Object)
        {
            hasSchema = TrySelectMediaSchema(content, out responseSchema);
        }
        else if (resolvedResp.TryGetProperty("schema", out var sw2Schema) && sw2Schema.ValueKind == JsonValueKind.Object)
        {
            responseSchema = sw2Schema;
            hasSchema = true;
        }

        if (!hasSchema)
        {
            return null;
        }

        var visited = new HashSet<string>(StringComparer.Ordinal);
        return TryResolveTargetSchemaName(responseSchema, schemasByName, schemasByNameIgnoreCase, visited);
    }

    private static bool TryResolveResponseObject(JsonElement root, JsonElement respElem, out JsonElement resolved)
    {
        var current = respElem;
        var visited = new HashSet<string>(StringComparer.Ordinal);

        for (var depth = 0; depth < 4; depth++)
        {
            if (current.ValueKind != JsonValueKind.Object)
            {
                resolved = default;
                return false;
            }

            if (!current.TryGetProperty("$ref", out var refProp) || refProp.ValueKind != JsonValueKind.String)
            {
                resolved = current;
                return true;
            }

            var refValue = refProp.GetString();
            if (string.IsNullOrEmpty(refValue) || !visited.Add(refValue))
            {
                resolved = default;
                return false;
            }

            if (!TryLookupResponseByRef(root, refValue, out current))
            {
                resolved = default;
                return false;
            }
        }

        resolved = default;
        return false;
    }

    private static bool TryLookupResponseByRef(JsonElement root, string refValue, out JsonElement target)
    {
        target = default;
        string? name;
        JsonElement container;

        if (refValue.StartsWith(ComponentsResponsesPrefix, StringComparison.Ordinal))
        {
            name = UnescapePointerSegment(refValue[ComponentsResponsesPrefix.Length..]);
            if (name is null ||
                !root.TryGetProperty("components", out var components) || components.ValueKind != JsonValueKind.Object ||
                !components.TryGetProperty("responses", out container) || container.ValueKind != JsonValueKind.Object)
            {
                return false;
            }
        }
        else if (refValue.StartsWith(ResponsesPrefix, StringComparison.Ordinal))
        {
            name = UnescapePointerSegment(refValue[ResponsesPrefix.Length..]);
            if (name is null ||
                !root.TryGetProperty("responses", out container) || container.ValueKind != JsonValueKind.Object)
            {
                return false;
            }
        }
        else
        {
            return false;
        }

        return container.TryGetProperty(name, out target) && target.ValueKind == JsonValueKind.Object;
    }

    private static bool TrySelectMediaSchema(JsonElement content, out JsonElement schema)
    {
        JsonElement? plusJsonMatch = null;
        string? plusJsonName = null;
        JsonElement? wildcardMatch = null;

        foreach (var entry in content.EnumerateObject())
        {
            if (entry.Value.ValueKind != JsonValueKind.Object ||
                !entry.Value.TryGetProperty("schema", out var candidateSchema) ||
                candidateSchema.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var baseMediaType = entry.Name.Split(';', 2)[0].Trim();
            if (string.Equals(baseMediaType, "application/json", StringComparison.OrdinalIgnoreCase))
            {
                schema = candidateSchema;
                return true;
            }

            if (baseMediaType.StartsWith("application/", StringComparison.OrdinalIgnoreCase) &&
                baseMediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase))
            {
                if (plusJsonName is null || StringComparer.OrdinalIgnoreCase.Compare(entry.Name, plusJsonName) < 0)
                {
                    plusJsonName = entry.Name;
                    plusJsonMatch = candidateSchema;
                }

                continue;
            }

            if (string.Equals(baseMediaType, "*/*", StringComparison.Ordinal) && wildcardMatch is null)
            {
                wildcardMatch = candidateSchema;
            }
        }

        if (plusJsonMatch is { } pj)
        {
            schema = pj;
            return true;
        }

        if (wildcardMatch is { } wc)
        {
            schema = wc;
            return true;
        }

        schema = default;
        return false;
    }

    private static string? TryResolveTargetSchemaName(
        JsonElement schemaElem,
        IReadOnlyDictionary<string, JsonElement> schemasByName,
        IReadOnlyDictionary<string, string> schemasByNameIgnoreCase,
        HashSet<string> visited)
    {
        if (schemaElem.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (schemaElem.TryGetProperty("$ref", out var refProp) && refProp.ValueKind == JsonValueKind.String)
        {
            if (!TryExtractComponentSchemaName(refProp.GetString()!, schemasByName, schemasByNameIgnoreCase, out var targetName))
            {
                return null;
            }

            if (!visited.Add(targetName))
            {
                return null;
            }

            var targetObj = schemasByName[targetName];
            if (targetObj.ValueKind == JsonValueKind.Object && !HasProperties(targetObj))
            {
                var unwrapped = TryResolveTargetSchemaName(targetObj, schemasByName, schemasByNameIgnoreCase, visited);
                if (unwrapped is not null)
                {
                    return unwrapped;
                }
            }

            return targetName;
        }

        if (IsArraySchema(schemaElem) &&
            schemaElem.TryGetProperty("items", out var itemsElem) &&
            itemsElem.ValueKind == JsonValueKind.Object)
        {
            return TryResolveTargetSchemaName(itemsElem, schemasByName, schemasByNameIgnoreCase, visited);
        }

        if (schemaElem.TryGetProperty("allOf", out var allOfProp) && allOfProp.ValueKind == JsonValueKind.Array)
        {
            string? resolved = null;
            foreach (var item in allOfProp.EnumerateArray())
            {
                var candidate = TryResolveTargetSchemaName(item, schemasByName, schemasByNameIgnoreCase, new HashSet<string>(visited, StringComparer.Ordinal));
                if (candidate is null)
                {
                    continue;
                }

                if (resolved is not null && !string.Equals(resolved, candidate, StringComparison.Ordinal))
                {
                    return null;
                }

                resolved = candidate;
            }

            if (resolved is not null)
            {
                return resolved;
            }
        }

        if (TryResolveUnionWrapper(schemaElem, "oneOf", schemasByName, schemasByNameIgnoreCase, visited, out var oneOfResolved))
        {
            return oneOfResolved;
        }

        if (TryResolveUnionWrapper(schemaElem, "anyOf", schemasByName, schemasByNameIgnoreCase, visited, out var anyOfResolved))
        {
            return anyOfResolved;
        }

        return null;
    }

    private static bool TryResolveUnionWrapper(
        JsonElement schemaElem,
        string keyword,
        IReadOnlyDictionary<string, JsonElement> schemasByName,
        IReadOnlyDictionary<string, string> schemasByNameIgnoreCase,
        HashSet<string> visited,
        out string? resolvedSchema)
    {
        resolvedSchema = null;
        if (!schemaElem.TryGetProperty(keyword, out var unionProp) || unionProp.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        string? singleTarget = null;
        foreach (var branch in unionProp.EnumerateArray())
        {
            if (IsNullTypeOnly(branch))
            {
                continue;
            }

            var branchTarget = TryResolveTargetSchemaName(
                branch,
                schemasByName,
                schemasByNameIgnoreCase,
                new HashSet<string>(visited, StringComparer.Ordinal));
            if (branchTarget is null)
            {
                return false;
            }

            if (singleTarget is not null && !string.Equals(singleTarget, branchTarget, StringComparison.Ordinal))
            {
                return false;
            }

            singleTarget = branchTarget;
        }

        if (singleTarget is null)
        {
            return false;
        }

        resolvedSchema = singleTarget;
        return true;
    }

    private static bool IsNullTypeOnly(JsonElement elem) =>
        elem.ValueKind == JsonValueKind.Object &&
        elem.TryGetProperty("type", out var tp) &&
        tp.ValueKind == JsonValueKind.String &&
        string.Equals(tp.GetString(), "null", StringComparison.OrdinalIgnoreCase);

    private static bool HasProperties(JsonElement schemaObj) =>
        schemaObj.TryGetProperty("properties", out var props) &&
        props.ValueKind == JsonValueKind.Object &&
        props.EnumerateObject().Any();

    private static bool IsArraySchema(JsonElement elem)
    {
        if (!elem.TryGetProperty("type", out var typeProp))
        {
            return !elem.TryGetProperty("properties", out _);
        }

        if (typeProp.ValueKind == JsonValueKind.String)
        {
            return string.Equals(typeProp.GetString(), "array", StringComparison.OrdinalIgnoreCase);
        }

        if (typeProp.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in typeProp.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String &&
                    string.Equals(item.GetString(), "array", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryExtractComponentSchemaName(
        string refValue,
        IReadOnlyDictionary<string, JsonElement> schemasByName,
        IReadOnlyDictionary<string, string> schemasByNameIgnoreCase,
        out string schemaName)
    {
        schemaName = string.Empty;
        string? rawSegment = null;

        if (refValue.StartsWith(ComponentsSchemasPrefix, StringComparison.Ordinal))
        {
            rawSegment = refValue[ComponentsSchemasPrefix.Length..];
        }
        else if (refValue.StartsWith(DefinitionsPrefix, StringComparison.Ordinal))
        {
            rawSegment = refValue[DefinitionsPrefix.Length..];
        }

        var unescaped = UnescapePointerSegment(rawSegment);
        if (unescaped is null)
        {
            return false;
        }

        if (schemasByName.ContainsKey(unescaped))
        {
            schemaName = unescaped;
            return true;
        }

        if (schemasByNameIgnoreCase.TryGetValue(unescaped, out var canonical))
        {
            schemaName = canonical;
            return true;
        }

        return false;
    }

    private static string? UnescapePointerSegment(string? rawSegment)
    {
        if (string.IsNullOrEmpty(rawSegment) || rawSegment.Contains('/', StringComparison.Ordinal))
        {
            return null;
        }

        var decoded = rawSegment.Contains('%', StringComparison.Ordinal)
            ? Uri.UnescapeDataString(rawSegment)
            : rawSegment;
        if (decoded.Contains("~1", StringComparison.Ordinal))
        {
            decoded = decoded.Replace("~1", "/", StringComparison.Ordinal);
        }

        if (decoded.Contains("~0", StringComparison.Ordinal))
        {
            decoded = decoded.Replace("~0", "~", StringComparison.Ordinal);
        }

        return decoded;
    }

    private static (List<TableColumn> Columns, List<TableColumn> FlaggedColumns) ExtractColumns(
        JsonElement schemaObj,
        string documentationSource)
    {
        var columns = new List<TableColumn>();
        var flaggedColumns = new List<TableColumn>();

        if (!schemaObj.TryGetProperty("properties", out var props) || props.ValueKind != JsonValueKind.Object)
        {
            return (columns, flaggedColumns);
        }

        foreach (var prop in props.EnumerateObject())
        {
            var colVal = prop.Value;
            if (colVal.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var typeStr = ReadSchemaType(colVal);
            var formatStr = colVal.TryGetProperty("format", out var fp) && fp.ValueKind == JsonValueKind.String
                ? fp.GetString()
                : null;
            var colDesc = colVal.TryGetProperty("description", out var cdp) && cdp.ValueKind == JsonValueKind.String
                ? cdp.GetString()
                : null;
            var colLongDesc = colVal.TryGetProperty("x-long-description", out var cldp) && cldp.ValueKind == JsonValueKind.String
                ? cldp.GetString()
                : null;
            var flagged = colVal.TryGetProperty("x-sensitive", out var xSens) && IsSensitiveMarker(xSens);

            var effectiveType = !string.IsNullOrWhiteSpace(formatStr) ? formatStr : typeStr;

            var metaDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (colVal.TryGetProperty("x-dbt-meta", out var xMeta) && xMeta.ValueKind == JsonValueKind.Object)
            {
                foreach (var xm in xMeta.EnumerateObject())
                {
                    metaDict[xm.Name] = JsonValueText.From(xm.Value);
                }
            }

            var column = new TableColumn
            {
                ColumnName = prop.Name,
                DataType = effectiveType,
                Description = colDesc,
                LongDescription = colLongDesc,
                DocumentationSource = documentationSource,
                Meta = metaDict
            };
            columns.Add(column);
            if (flagged)
            {
                flaggedColumns.Add(column);
            }
        }

        return (columns, flaggedColumns);
    }

    /// <summary>
    /// Whether an <c>x-sensitive</c> marker classifies its column. Fail closed: only an explicit negative (false, 0, null, or the
    /// strings "false", "no", "off", "0") leaves the column unclassified; every other value, including a malformed one, classifies it.
    /// </summary>
    private static bool IsSensitiveMarker(JsonElement marker) => marker.ValueKind switch
    {
        JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined => false,
        JsonValueKind.Number => !marker.TryGetDouble(out var number) || number != 0,
        JsonValueKind.String => marker.GetString()?.Trim().ToLowerInvariant() is not ("false" or "no" or "off" or "0"),
        _ => true
    };

    private static string ReadSchemaType(JsonElement colVal)
    {
        if (!colVal.TryGetProperty("type", out var tp))
        {
            return "string";
        }

        if (tp.ValueKind == JsonValueKind.String)
        {
            return tp.GetString() ?? "string";
        }

        if (tp.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in tp.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var val = item.GetString();
                    if (!string.IsNullOrWhiteSpace(val) && !string.Equals(val, "null", StringComparison.OrdinalIgnoreCase))
                    {
                        return val;
                    }
                }
            }
        }

        return "string";
    }
}
