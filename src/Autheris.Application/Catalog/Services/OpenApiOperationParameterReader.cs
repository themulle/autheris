namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Application.Services;
using Autheris.Domain.Model;

/// <summary>
/// Reads the path and query parameters of an OpenAPI GET operation (PathItem and operation level, <c>$ref</c> resolution, OpenAPI 3.x
/// <c>schema</c> and Swagger 2.0 <c>type</c>/<c>format</c>) for <see cref="OpenApiOperationSchemaResolver"/>.
/// </summary>
internal static partial class OpenApiOperationParameterReader
{
    internal static IReadOnlyList<HttpEndpointParameter> ExtractOperationParameters(
        JsonElement root,
        JsonElement pathItemObj,
        JsonElement getOpObj,
        string pathTemplate,
        OperationParameterContext? context = null)
    {
        var merged = new List<HttpEndpointParameter>();
        var indexByKey = new Dictionary<(string Name, HttpParameterLocation Location), int>();

        // OpenAPI spec: PathItem parameters apply first, then operation-level parameters override by (name, in).
        CollectRawParameters(root, pathItemObj, merged, indexByKey, context);
        CollectRawParameters(root, getOpObj, merged, indexByKey, context);
        context?.FinalizeUnsendable(merged);

        foreach (var placeholder in DeclarativeHttpDataSourceExecutor.ExtractPathPlaceholders(pathTemplate))
        {
            var key = (placeholder.ToLowerInvariant(), HttpParameterLocation.Path);
            if (!indexByKey.ContainsKey(key))
            {
                indexByKey[key] = merged.Count;
                merged.Add(new HttpEndpointParameter(
                    Name: placeholder,
                    Location: HttpParameterLocation.Path,
                    Type: "string",
                    Required: true));
            }
        }

        return merged;
    }

    private static void CollectRawParameters(
        JsonElement root,
        JsonElement containerObj,
        List<HttpEndpointParameter> merged,
        Dictionary<(string Name, HttpParameterLocation Location), int> indexByKey,
        OperationParameterContext? context)
    {
        if (containerObj.ValueKind != JsonValueKind.Object ||
            !containerObj.TryGetProperty("parameters", out var paramsProp) ||
            paramsProp.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (var item in paramsProp.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var paramObj = ResolveParameterElementWithCycleGuard(root, item);
            if (paramObj.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (!paramObj.TryGetProperty("in", out var inProp) || inProp.ValueKind != JsonValueKind.String)
            {
                continue;
            }

            HttpParameterLocation? location = inProp.GetString()?.Trim().ToLowerInvariant() switch
            {
                "path" => HttpParameterLocation.Path,
                "query" => HttpParameterLocation.Query,
                _ => null
            };
            if (location is null)
            {
                continue;
            }

            if (!paramObj.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String)
            {
                continue;
            }

            var name = nameProp.GetString()?.Trim();
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            bool required = location == HttpParameterLocation.Path ||
                            (paramObj.TryGetProperty("required", out var reqProp) && reqProp.ValueKind == JsonValueKind.True);

            var (type, format) = ReadParameterTypeAndFormat(root, paramObj);
            var description = paramObj.TryGetProperty("description", out var descProp) && descProp.ValueKind == JsonValueKind.String
                ? NormalizeParameterDescription(descProp.GetString())
                : null;

            var parameter = new HttpEndpointParameter(
                Name: name,
                Location: location.Value,
                Type: type,
                Required: required,
                Format: format,
                Description: description);
            if (location == HttpParameterLocation.Query)
            {
                parameter = ResolveQueryParameterNaming(root, paramObj, parameter, context);
            }

            var key = (name.ToLowerInvariant(), location.Value);
            if (indexByKey.TryGetValue(key, out int existingIdx))
            {
                merged[existingIdx] = parameter;
            }
            else
            {
                indexByKey[key] = merged.Count;
                merged.Add(parameter);
            }
        }
    }

    private static JsonElement ResolveParameterElementWithCycleGuard(JsonElement root, JsonElement item)
    {
        var current = item;
        var visited = new HashSet<string>(StringComparer.Ordinal);
        for (int depth = 0; depth < 4; depth++)
        {
            if (current.ValueKind != JsonValueKind.Object ||
                !current.TryGetProperty("$ref", out var refProp) ||
                refProp.ValueKind != JsonValueKind.String)
            {
                return current;
            }

            var refStr = refProp.GetString();
            if (string.IsNullOrWhiteSpace(refStr) || !visited.Add(refStr))
            {
                return default;
            }

            var next = OpenApiOperationSchemaResolver.ResolveParameterElement(root, current);
            if (next.ValueKind != JsonValueKind.Object)
            {
                return default;
            }

            current = next;
        }

        return current;
    }

    private static (string Type, string? Format) ReadParameterTypeAndFormat(JsonElement root, JsonElement paramObj)
    {
        // OpenAPI 3.x puts type/format on schema (possibly via $ref); Swagger 2.0 puts them directly on parameter.
        if (paramObj.TryGetProperty("schema", out var schemaProp) && schemaProp.ValueKind == JsonValueKind.Object)
        {
            var resolvedSchema = ResolveSchemaElementWithCycleGuard(root, schemaProp);
            if (resolvedSchema.ValueKind == JsonValueKind.Object)
            {
                return ExtractTypeAndFormatFromObject(resolvedSchema);
            }
        }

        return ExtractTypeAndFormatFromObject(paramObj);
    }

    private static (string Type, string? Format) ExtractTypeAndFormatFromObject(JsonElement obj)
    {
        string? rawType = null;
        if (obj.TryGetProperty("type", out var typeProp))
        {
            if (typeProp.ValueKind == JsonValueKind.String)
            {
                rawType = typeProp.GetString();
            }
            else if (typeProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var entry in typeProp.EnumerateArray())
                {
                    if (entry.ValueKind == JsonValueKind.String)
                    {
                        var candidate = entry.GetString();
                        if (!string.IsNullOrWhiteSpace(candidate) &&
                            !string.Equals(candidate, "null", StringComparison.OrdinalIgnoreCase))
                        {
                            rawType = candidate;
                            break;
                        }
                    }
                }
            }
        }

        var normalizedType = string.IsNullOrWhiteSpace(rawType)
            ? "string"
            : rawType.Trim().ToLowerInvariant();

        string? format = obj.TryGetProperty("format", out var formatProp) && formatProp.ValueKind == JsonValueKind.String
            ? formatProp.GetString()?.Trim()
            : null;
        if (string.IsNullOrWhiteSpace(format))
        {
            format = null;
        }

        return (normalizedType, format);
    }

    private static JsonElement ResolveSchemaElementWithCycleGuard(JsonElement root, JsonElement schemaProp)
    {
        var current = schemaProp;
        var visited = new HashSet<string>(StringComparer.Ordinal);
        for (int depth = 0; depth < 4; depth++)
        {
            if (current.ValueKind != JsonValueKind.Object ||
                !current.TryGetProperty("$ref", out var refProp) ||
                refProp.ValueKind != JsonValueKind.String)
            {
                return current;
            }

            var refStr = refProp.GetString();
            if (string.IsNullOrWhiteSpace(refStr) || !visited.Add(refStr))
            {
                return default;
            }

            if (!TryResolveLocalSchemaRef(root, refStr, out var target))
            {
                return default;
            }

            current = target;
        }

        return current;
    }

    private static bool TryResolveLocalSchemaRef(JsonElement root, string refStr, out JsonElement target)
    {
        target = default;
        if (refStr.StartsWith("#/components/schemas/", StringComparison.Ordinal))
        {
            var name = Uri.UnescapeDataString(refStr["#/components/schemas/".Length..]);
            return root.TryGetProperty("components", out var components) &&
                   components.ValueKind == JsonValueKind.Object &&
                   components.TryGetProperty("schemas", out var schemas) &&
                   schemas.ValueKind == JsonValueKind.Object &&
                   schemas.TryGetProperty(name, out target);
        }

        if (refStr.StartsWith("#/definitions/", StringComparison.Ordinal))
        {
            var name = Uri.UnescapeDataString(refStr["#/definitions/".Length..]);
            return root.TryGetProperty("definitions", out var defs) &&
                   defs.ValueKind == JsonValueKind.Object &&
                   defs.TryGetProperty(name, out target);
        }

        return false;
    }

    private static string? NormalizeParameterDescription(string? description)
    {
        if (string.IsNullOrWhiteSpace(description))
        {
            return null;
        }

        var trimmed = description.Trim();
        return trimmed.Length > 500 ? trimmed[..500] : trimmed;
    }
}
