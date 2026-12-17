namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>#1924 table settings of a GET operation: complete response, expected rows and the required parameters that can never be sent.</summary>
internal sealed record OpenApiTableExtensions(bool CompleteResponse, int? ExpectedRows, string[] UnsendableRequiredParameters);

/// <summary>
/// #1924 operation extensions of a declarative HTTP table: <c>x-autheris-complete-response</c>, <c>x-autheris-expected-rows</c>,
/// <c>x-autheris-fixed-query</c> and the per-parameter <c>x-autheris-query-name</c>, plus the wire-name derivation of bracketed
/// query parameter names and constant (single-value enum) query parameters. Invalid extensions are ignored with a warning, like the
/// other resolver extensions; a required parameter that can never be sent is reported so Git sync can reject it.
/// </summary>
internal static partial class OpenApiOperationParameterReader
{
    private const string CompleteResponseExtensionKey = "x-autheris-complete-response";
    private const string ExpectedRowsExtensionKey = "x-autheris-expected-rows";
    private const string FixedQueryExtensionKey = "x-autheris-fixed-query";
    private const string QueryNameExtensionKey = "x-autheris-query-name";

    /// <summary>The parameters of one GET operation (with constants applied) and its #1924 table extensions.</summary>
    internal static (IReadOnlyList<HttpEndpointParameter> Parameters, OpenApiTableExtensions Extensions) Read(
        JsonElement root,
        JsonElement pathItemObj,
        JsonElement getOpObj,
        string pathStr,
        string? sourceLabel,
        List<string> warnings)
    {
        var context = new OperationParameterContext(pathStr, sourceLabel, warnings);
        var parameters = ExtractOperationParameters(root, pathItemObj, getOpObj, pathStr, context);
        var fixedQuery = ReadFixedQueryExtension(getOpObj, pathItemObj, pathStr, sourceLabel, warnings);
        if (fixedQuery is { Count: > 0 })
        {
            parameters = HttpEndpointParameterOverrides.Apply(parameters, queryNames: null, fixedQuery);
        }

        return (parameters, new OpenApiTableExtensions(
            ReadCompleteResponseExtension(getOpObj, pathItemObj, pathStr, sourceLabel, warnings),
            ReadExpectedRowsExtension(getOpObj, pathItemObj, pathStr, sourceLabel, warnings),
            [.. context.UnsendableRequired]));
    }

    /// <summary>Collects the warnings and the unsendable required parameters of one GET operation.</summary>
    internal sealed class OperationParameterContext(string pathStr, string? sourceLabel, List<string> warnings)
    {
        public List<string> UnsendableRequired { get; } = [];

        public void Warn(string message) => warnings.Add(OpenApiOperationSchemaResolver.FormatWithSource(sourceLabel, $"GET '{pathStr}': {message}"));

        /// <summary>Reports every query parameter that can never be sent: a required one for rejection, an optional one as a warning.</summary>
        public void FinalizeUnsendable(IReadOnlyList<HttpEndpointParameter> merged)
        {
            foreach (var raw in merged)
            {
                var p = HttpEndpointParameterRules.Normalize(raw);
                if (p.Location != HttpParameterLocation.Query || p.FixedValue is not null)
                {
                    continue;
                }

                if (HttpEndpointParameterRules.IsAllowedArgumentName(p.Name) &&
                    HttpEndpointParameterRules.IsValidWireName(HttpEndpointParameterRules.WireNameOf(p)))
                {
                    continue;
                }

                var label = SanitizeParameterLabel(raw.Name);
                if (p.Required)
                {
                    UnsendableRequired.Add(label);
                    Warn($"required query parameter '{label}' has a name that cannot be sent; declare {QueryNameExtensionKey}.");
                }
                else
                {
                    Warn($"optional query parameter '{label}' has a name that cannot be sent and is ignored; declare {QueryNameExtensionKey}.");
                }
            }
        }
    }

    /// <summary>
    /// The argument and wire name of a query parameter: <c>x-autheris-query-name</c> maps a clean argument name to the wire name; a bracketed
    /// OpenAPI name (<c>devices[]</c>) gets a derived argument name; a single-value <c>enum</c> makes the parameter a constant.
    /// </summary>
    private static HttpEndpointParameter ResolveQueryParameterNaming(
        JsonElement root,
        JsonElement paramObj,
        HttpEndpointParameter parameter,
        OperationParameterContext? context)
    {
        var result = parameter;
        if (paramObj.TryGetProperty(QueryNameExtensionKey, out var wireProp))
        {
            var wire = wireProp.ValueKind == JsonValueKind.String ? wireProp.GetString()?.Trim() : null;
            if (HttpEndpointParameterOverrides.TryValidateQueryName(parameter.Name, wire, out var error))
            {
                result = parameter with { WireName = wire };
            }
            else
            {
                context?.Warn($"ignored '{QueryNameExtensionKey}' of query parameter '{SanitizeParameterLabel(parameter.Name)}' ({error}).");
            }
        }
        else
        {
            result = HttpEndpointParameterRules.Normalize(parameter);
        }

        if (TryReadSingleEnumValue(root, paramObj, out var constant))
        {
            if (HttpEndpointParameterOverrides.TryValidateFixed(HttpEndpointParameterRules.WireNameOf(result), constant, out _))
            {
                result = result with { FixedValue = constant, Required = false };
            }
            else
            {
                context?.Warn($"single-value enum of query parameter '{SanitizeParameterLabel(parameter.Name)}' is not applied as a constant.");
            }
        }

        return result;
    }

    /// <summary>True when the parameter schema (OpenAPI 3) or the parameter itself (Swagger 2) has an <c>enum</c> of exactly one scalar.</summary>
    private static bool TryReadSingleEnumValue(JsonElement root, JsonElement paramObj, out string value)
    {
        value = string.Empty;
        var holder = paramObj;
        if (paramObj.TryGetProperty("schema", out var schemaProp) && schemaProp.ValueKind == JsonValueKind.Object)
        {
            holder = ResolveSchemaElementWithCycleGuard(root, schemaProp);
        }

        if (holder.ValueKind != JsonValueKind.Object ||
            !holder.TryGetProperty("enum", out var enumProp) ||
            enumProp.ValueKind != JsonValueKind.Array ||
            enumProp.GetArrayLength() != 1)
        {
            return false;
        }

        return TryReadScalar(enumProp[0], out value);
    }

    private static bool TryReadScalar(JsonElement element, out string value)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                value = element.GetString() ?? string.Empty;
                return true;
            case JsonValueKind.Number:
                value = element.GetRawText();
                return true;
            case JsonValueKind.True:
                value = "true";
                return true;
            case JsonValueKind.False:
                value = "false";
                return true;
            default:
                value = string.Empty;
                return false;
        }
    }

    private static bool ReadCompleteResponseExtension(
        JsonElement getOpObj,
        JsonElement pathItemObj,
        string pathStr,
        string? sourceLabel,
        List<string> warnings)
    {
        if (!OpenApiOperationSchemaResolver.TryGetExtensionProperty(getOpObj, pathItemObj, CompleteResponseExtensionKey, out var prop))
        {
            return false;
        }

        if (prop.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            return prop.ValueKind == JsonValueKind.True;
        }

        warnings.Add(OpenApiOperationSchemaResolver.FormatWithSource(sourceLabel, $"GET '{pathStr}': ignored '{CompleteResponseExtensionKey}' because it must be a boolean."));
        return false;
    }

    private static int? ReadExpectedRowsExtension(
        JsonElement getOpObj,
        JsonElement pathItemObj,
        string pathStr,
        string? sourceLabel,
        List<string> warnings)
    {
        if (!OpenApiOperationSchemaResolver.TryGetExtensionProperty(getOpObj, pathItemObj, ExpectedRowsExtensionKey, out var prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Number &&
            prop.TryGetInt32(out var rows) &&
            rows >= HttpEndpointConfigRules.MinStagedRows &&
            rows <= HttpEndpointConfigRules.MaxStagedRows)
        {
            return rows;
        }

        warnings.Add(OpenApiOperationSchemaResolver.FormatWithSource(
            sourceLabel,
            $"GET '{pathStr}': ignored '{ExpectedRowsExtensionKey}' because it must be an integer between {HttpEndpointConfigRules.MinStagedRows} and {HttpEndpointConfigRules.MaxStagedRows}."));
        return null;
    }

    private static IReadOnlyDictionary<string, string>? ReadFixedQueryExtension(
        JsonElement getOpObj,
        JsonElement pathItemObj,
        string pathStr,
        string? sourceLabel,
        List<string> warnings)
    {
        if (!OpenApiOperationSchemaResolver.TryGetExtensionProperty(getOpObj, pathItemObj, FixedQueryExtensionKey, out var prop))
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.Object)
        {
            warnings.Add(OpenApiOperationSchemaResolver.FormatWithSource(sourceLabel, $"GET '{pathStr}': ignored '{FixedQueryExtensionKey}' because it must be an object."));
            return null;
        }

        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in prop.EnumerateObject())
        {
            if (result.Count >= HttpEndpointParameterRules.MaxFixedParameters)
            {
                warnings.Add(OpenApiOperationSchemaResolver.FormatWithSource(
                    sourceLabel,
                    $"GET '{pathStr}': ignored '{FixedQueryExtensionKey}' because it declares more than {HttpEndpointParameterRules.MaxFixedParameters} parameters."));
                return null;
            }

            if (!TryReadScalar(entry.Value, out var value) ||
                !HttpEndpointParameterOverrides.TryValidateFixed(entry.Name, value, out _))
            {
                warnings.Add(OpenApiOperationSchemaResolver.FormatWithSource(
                    sourceLabel,
                    $"GET '{pathStr}': ignored '{FixedQueryExtensionKey}' because entry '{SanitizeParameterLabel(entry.Name)}' is invalid."));
                return null;
            }

            result[entry.Name] = value;
        }

        return result;
    }

    /// <summary>A parameter name for a warning or rejection detail: printable ASCII only, at most 64 characters.</summary>
    internal static string SanitizeParameterLabel(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return string.Empty;
        }

        var buffer = new System.Text.StringBuilder(Math.Min(name.Length, 64));
        foreach (var c in name)
        {
            if (buffer.Length >= 64)
            {
                break;
            }

            buffer.Append(c is >= ' ' and <= '~' && c is not '\'' and not '"' ? c : '?');
        }

        return buffer.ToString();
    }
}
