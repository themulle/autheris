namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Model;

internal static partial class OpenApiOperationSchemaResolver
{
    private const string PaginationExtensionKey = "x-autheris-pagination";
    private const string JsonRootPathExtensionKey = "x-autheris-json-root-path";

    private static readonly HashSet<string> AllowedOpenApiPaginationKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "strategy",
        "pageParamName",
        "sizeParamName",
        "zeroIndexedPage",
        "defaultPageSize",
        "maxPages",
        "nextCursorJsonPath",
        "nextLinkJsonPath",
        "enforceSameHost",
        "maxStagedRows",
        "maxStagedBytes"
    };

    private static readonly HashSet<string> OffsetParamCandidates = new(StringComparer.OrdinalIgnoreCase)
    {
        "offset", "resultoffset", "startoffset", "rowoffset", "skip", "offset_rows", "startindex"
    };

    private static readonly HashSet<string> PageParamCandidates = new(StringComparer.OrdinalIgnoreCase)
    {
        "page", "pagenumber", "page_number", "pagenum", "page_num", "pageindex", "page_index", "pageno", "page_no", "currentpage", "current_page"
    };

    private static readonly HashSet<string> SizeParamCandidates = new(StringComparer.OrdinalIgnoreCase)
    {
        "limit", "resultlimit", "pagelimit", "page_limit", "pagesize", "page_size", "perpage", "per_page", "size", "itemsperpage", "items_per_page", "maxresults", "max_results", "top", "take"
    };

    private static readonly HashSet<string> CursorParamCandidates = new(StringComparer.OrdinalIgnoreCase)
    {
        "cursor", "nextcursor", "next_cursor", "pagetoken", "page_token"
    };

    internal sealed record OpenApiPaginationSuggestionCandidate(
        string SuggestedStrategy,
        string? PageParamName,
        string? SizeParamName,
        IReadOnlyList<string> DetectedQueryParams);

    internal sealed record OpenApiGetOperationMetadata(
        string PathTemplate,
        HttpPaginationConfig? Pagination,
        string? JsonRootPath,
        bool HasPaginationExtension,
        OpenApiPaginationSuggestionCandidate? SuggestionCandidate,
        IReadOnlyList<HttpEndpointParameter>? Parameters = null,
        bool CompleteResponse = false,
        int? ExpectedRows = null,
        IReadOnlyList<string>? UnsendableRequiredParameters = null);

    private static OpenApiGetOperationMetadata ReadGetOperationMetadata(
        JsonElement root,
        JsonElement pathItemObj,
        JsonElement getOpObj,
        string pathStr,
        string? sourceLabel,
        List<string> warnings)
    {
        bool hasPaginationExtension = TryGetExtensionProperty(getOpObj, pathItemObj, PaginationExtensionKey, out var paginationProp);
        HttpPaginationConfig? pagination = null;
        if (hasPaginationExtension)
        {
            pagination = ParseOpenApiPaginationExtension(paginationProp, pathStr, sourceLabel, warnings);
        }

        string? jsonRootPath = null;
        if (TryGetExtensionProperty(getOpObj, pathItemObj, JsonRootPathExtensionKey, out var jsonRootProp))
        {
            jsonRootPath = ParseOpenApiJsonRootPathExtension(jsonRootProp, pathStr, sourceLabel, warnings);
        }

        OpenApiPaginationSuggestionCandidate? suggestion = null;
        if (!hasPaginationExtension)
        {
            suggestion = DetectPaginationSuggestion(root, pathItemObj, getOpObj);
        }

        var parameterContext = new OperationParameterContext(pathStr, sourceLabel, warnings);
        var rawParameters = ExtractOperationParameters(root, pathItemObj, getOpObj, pathStr, parameterContext);
        var fixedQuery = ReadFixedQueryExtension(getOpObj, pathItemObj, pathStr, sourceLabel, warnings);
        if (fixedQuery is { Count: > 0 })
        {
            rawParameters = HttpEndpointParameterOverrides.Apply(rawParameters, queryNames: null, fixedQuery);
        }

        return new OpenApiGetOperationMetadata(
            PathTemplate: pathStr,
            Pagination: pagination,
            JsonRootPath: jsonRootPath,
            HasPaginationExtension: hasPaginationExtension,
            SuggestionCandidate: suggestion,
            Parameters: rawParameters,
            CompleteResponse: ReadCompleteResponseExtension(getOpObj, pathItemObj, pathStr, sourceLabel, warnings),
            ExpectedRows: ReadExpectedRowsExtension(getOpObj, pathItemObj, pathStr, sourceLabel, warnings),
            UnsendableRequiredParameters: parameterContext.UnsendableRequired.Count > 0 ? parameterContext.UnsendableRequired : null);
    }

    private static bool TryGetExtensionProperty(
        JsonElement getOpObj,
        JsonElement pathItemObj,
        string propertyName,
        out JsonElement value)
    {
        if (getOpObj.ValueKind == JsonValueKind.Object && getOpObj.TryGetProperty(propertyName, out value))
        {
            return true;
        }

        if (pathItemObj.ValueKind == JsonValueKind.Object && pathItemObj.TryGetProperty(propertyName, out value))
        {
            return true;
        }

        value = default;
        return false;
    }

    private static string? ParseOpenApiJsonRootPathExtension(
        JsonElement element,
        string pathStr,
        string? sourceLabel,
        List<string> warnings)
    {
        if (element.ValueKind != JsonValueKind.String)
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{JsonRootPathExtensionKey}' because it must be a string."));
            return null;
        }

        var raw = element.GetString();
        if (!HttpEndpointConfigRules.TryValidateJsonRootPath(raw, out var normalized, out var error))
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored invalid '{JsonRootPathExtensionKey}' ({error})."));
            return null;
        }

        return normalized;
    }

    private static HttpPaginationConfig? ParseOpenApiPaginationExtension(
        JsonElement element,
        string pathStr,
        string? sourceLabel,
        List<string> warnings)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because it must be an object."));
            return null;
        }

        foreach (var prop in element.EnumerateObject())
        {
            if (!AllowedOpenApiPaginationKeys.Contains(prop.Name))
            {
                warnings.Add(FormatWithSource(
                    sourceLabel,
                    $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because unknown field '{prop.Name}' is not permitted."));
                return null;
            }
        }

        if (!element.TryGetProperty("strategy", out var strategyProp) || strategyProp.ValueKind != JsonValueKind.String)
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because 'strategy' must be a valid string."));
            return null;
        }

        if (!HttpEndpointConfigRules.TryParseStrategy(strategyProp.GetString(), out var strategy))
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' with unsupported strategy '{strategyProp.GetString()}'."));
            return null;
        }

        if (element.TryGetProperty("enforceSameHost", out var sameHostProp))
        {
            if (sameHostProp.ValueKind != JsonValueKind.True)
            {
                warnings.Add(FormatWithSource(
                    sourceLabel,
                    $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because 'enforceSameHost' must be true."));
                return null;
            }
        }

        bool zeroIndexedPage = false;
        if (element.TryGetProperty("zeroIndexedPage", out var zeroIdxProp))
        {
            if (zeroIdxProp.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                warnings.Add(FormatWithSource(
                    sourceLabel,
                    $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because 'zeroIndexedPage' must be a boolean."));
                return null;
            }

            zeroIndexedPage = zeroIdxProp.GetBoolean();
        }

        if (!TryReadOptionalValidQueryParam(element, "pageParamName", pathStr, sourceLabel, warnings, out var rawPageParam) ||
            !TryReadOptionalValidQueryParam(element, "sizeParamName", pathStr, sourceLabel, warnings, out var rawSizeParam) ||
            !TryReadOptionalValidJsonFieldPath(element, "nextCursorJsonPath", pathStr, sourceLabel, warnings, out var cursorPath) ||
            !TryReadOptionalValidJsonFieldPath(element, "nextLinkJsonPath", pathStr, sourceLabel, warnings, out var nextLinkPath) ||
            !TryReadOptionalInt(element, "defaultPageSize", 100, pathStr, sourceLabel, warnings, out var defaultPageSize) ||
            !TryReadOptionalInt(element, "maxPages", 50, pathStr, sourceLabel, warnings, out var maxPages) ||
            !TryReadOptionalInt(element, "maxStagedRows", 100_000, pathStr, sourceLabel, warnings, out var maxStagedRows) ||
            !TryReadOptionalLong(element, "maxStagedBytes", 52_428_800L, pathStr, sourceLabel, warnings, out var maxStagedBytes))
        {
            return null;
        }

        if (!HttpEndpointConfigRules.AreLimitsInRange(defaultPageSize, maxPages, maxStagedRows, maxStagedBytes))
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because numeric limits are out of allowed bounds."));
            return null;
        }

        if (strategy == HttpPaginationStrategy.None)
        {
            return new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.None,
                PageParamName: null,
                SizeParamName: null,
                ZeroIndexedPage: false,
                DefaultPageSize: defaultPageSize,
                MaxPages: maxPages,
                NextCursorJsonPath: null,
                NextLinkJsonPath: null,
                EnforceSameHost: true,
                MaxStagedRows: maxStagedRows,
                MaxStagedBytes: maxStagedBytes);
        }

        var (effectivePage, effectiveSize) = HttpEndpointConfigRules.ResolveParamNamesForStrategy(strategy, rawPageParam, rawSizeParam);
        return new HttpPaginationConfig(
            Strategy: strategy,
            PageParamName: effectivePage,
            SizeParamName: effectiveSize,
            ZeroIndexedPage: zeroIndexedPage,
            DefaultPageSize: defaultPageSize,
            MaxPages: maxPages,
            NextCursorJsonPath: cursorPath,
            NextLinkJsonPath: nextLinkPath,
            EnforceSameHost: true,
            MaxStagedRows: maxStagedRows,
            MaxStagedBytes: maxStagedBytes);
    }

    private static bool TryReadOptionalValidQueryParam(
        JsonElement element,
        string propertyName,
        string pathStr,
        string? sourceLabel,
        List<string> warnings,
        out string? value)
    {
        value = null;
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return true;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because '{propertyName}' must be a string."));
            return false;
        }

        if (!HttpEndpointConfigRules.TryValidateQueryParamName(prop.GetString(), propertyName, out value, out var error))
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' ({error})."));
            return false;
        }

        return true;
    }

    private static bool TryReadOptionalValidJsonFieldPath(
        JsonElement element,
        string propertyName,
        string pathStr,
        string? sourceLabel,
        List<string> warnings,
        out string? value)
    {
        value = null;
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return true;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because '{propertyName}' must be a string."));
            return false;
        }

        if (!HttpEndpointConfigRules.TryValidateJsonFieldPath(prop.GetString(), propertyName, out value, out var error))
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' ({error})."));
            return false;
        }

        return true;
    }

    private static bool TryReadOptionalInt(
        JsonElement element,
        string propertyName,
        int defaultValue,
        string pathStr,
        string? sourceLabel,
        List<string> warnings,
        out int value)
    {
        value = defaultValue;
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return true;
        }

        if (prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt32(out value))
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because '{propertyName}' must be an integer."));
            return false;
        }

        return true;
    }

    private static bool TryReadOptionalLong(
        JsonElement element,
        string propertyName,
        long defaultValue,
        string pathStr,
        string? sourceLabel,
        List<string> warnings,
        out long value)
    {
        value = defaultValue;
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return true;
        }

        if (prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt64(out value))
        {
            warnings.Add(FormatWithSource(
                sourceLabel,
                $"GET '{pathStr}': ignored '{PaginationExtensionKey}' because '{propertyName}' must be an integer."));
            return false;
        }

        return true;
    }

    private static OpenApiPaginationSuggestionCandidate? DetectPaginationSuggestion(
        JsonElement root,
        JsonElement pathItemObj,
        JsonElement getOpObj)
    {
        var queryParams = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        CollectQueryParameters(root, getOpObj, queryParams, seen);
        CollectQueryParameters(root, pathItemObj, queryParams, seen);

        if (queryParams.Count == 0)
        {
            return null;
        }

        string? offsetParam = null;
        string? pageParam = null;
        string? sizeParam = null;
        string? cursorParam = null;

        foreach (var param in queryParams)
        {
            if (offsetParam is null &&
                (OffsetParamCandidates.Contains(param) || param.EndsWith("Offset", StringComparison.OrdinalIgnoreCase)))
            {
                offsetParam = param;
            }
            else if (pageParam is null && PageParamCandidates.Contains(param))
            {
                pageParam = param;
            }
            else if (sizeParam is null &&
                (SizeParamCandidates.Contains(param) || param.EndsWith("Limit", StringComparison.OrdinalIgnoreCase)))
            {
                sizeParam = param;
            }
            else if (cursorParam is null && CursorParamCandidates.Contains(param))
            {
                cursorParam = param;
            }
        }

        if (offsetParam is not null)
        {
            var detected = sizeParam is not null ? new[] { offsetParam, sizeParam } : new[] { offsetParam };
            return new OpenApiPaginationSuggestionCandidate(
                SuggestedStrategy: "offsetLimit",
                PageParamName: offsetParam,
                SizeParamName: sizeParam ?? "limit",
                DetectedQueryParams: detected);
        }

        if (pageParam is not null)
        {
            var detected = sizeParam is not null ? new[] { pageParam, sizeParam } : new[] { pageParam };
            return new OpenApiPaginationSuggestionCandidate(
                SuggestedStrategy: "pageNumber",
                PageParamName: pageParam,
                SizeParamName: sizeParam ?? "size",
                DetectedQueryParams: detected);
        }

        if (cursorParam is not null)
        {
            var detected = sizeParam is not null ? new[] { cursorParam, sizeParam } : new[] { cursorParam };
            return new OpenApiPaginationSuggestionCandidate(
                SuggestedStrategy: "cursor",
                PageParamName: cursorParam,
                SizeParamName: sizeParam,
                DetectedQueryParams: detected);
        }

        if (sizeParam is not null)
        {
            return new OpenApiPaginationSuggestionCandidate(
                SuggestedStrategy: "offsetLimit",
                PageParamName: "offset",
                SizeParamName: sizeParam,
                DetectedQueryParams: [sizeParam]);
        }

        return null;
    }

    private static void CollectQueryParameters(
        JsonElement root,
        JsonElement ownerObj,
        List<string> queryParams,
        HashSet<string> seen)
    {
        if (ownerObj.ValueKind != JsonValueKind.Object ||
            !ownerObj.TryGetProperty("parameters", out var paramsProp) ||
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

            var paramObj = ResolveParameterElement(root, item);
            if (paramObj.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (!paramObj.TryGetProperty("in", out var inProp) ||
                inProp.ValueKind != JsonValueKind.String ||
                !string.Equals(inProp.GetString(), "query", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (paramObj.TryGetProperty("name", out var nameProp) && nameProp.ValueKind == JsonValueKind.String)
            {
                var name = nameProp.GetString()?.Trim();
                if (!string.IsNullOrEmpty(name) && seen.Add(name))
                {
                    queryParams.Add(name);
                }
            }
        }
    }

    private static JsonElement ResolveParameterElement(JsonElement root, JsonElement item)
    {
        if (!item.TryGetProperty("$ref", out var refProp) || refProp.ValueKind != JsonValueKind.String)
        {
            return item;
        }

        var refStr = refProp.GetString();
        if (string.IsNullOrWhiteSpace(refStr))
        {
            return default;
        }

        const string openApi3Prefix = "#/components/parameters/";
        const string swagger2Prefix = "#/parameters/";

        if (refStr.StartsWith(openApi3Prefix, StringComparison.Ordinal))
        {
            var key = refStr[openApi3Prefix.Length..];
            if (root.TryGetProperty("components", out var comps) &&
                comps.ValueKind == JsonValueKind.Object &&
                comps.TryGetProperty("parameters", out var parameters) &&
                parameters.ValueKind == JsonValueKind.Object &&
                parameters.TryGetProperty(key, out var target))
            {
                return target;
            }
        }
        else if (refStr.StartsWith(swagger2Prefix, StringComparison.Ordinal))
        {
            var key = refStr[swagger2Prefix.Length..];
            if (root.TryGetProperty("parameters", out var parameters) &&
                parameters.ValueKind == JsonValueKind.Object &&
                parameters.TryGetProperty(key, out var target))
            {
                return target;
            }
        }

        return default;
    }

    private static string? FormatPaginationSuggestion(
        OpenApiGetOperationMetadata? opMeta,
        string schemaName,
        string? sourceLabel)
    {
        if (opMeta is null || opMeta.HasPaginationExtension || opMeta.SuggestionCandidate is not { } candidate)
        {
            return null;
        }

        var paramList = string.Join(", ", candidate.DetectedQueryParams);
        var sizeSegment = candidate.SizeParamName is not null
            ? $", \"sizeParamName\": \"{candidate.SizeParamName}\""
            : string.Empty;

        var msg =
            $"Dry-run pagination hint for schema '{schemaName}' on GET '{opMeta.PathTemplate}': " +
            $"query parameter(s) [{paramList}] detected without '{PaginationExtensionKey}'. " +
            $"Consider configuring {PaginationExtensionKey}: {{\"strategy\": \"{candidate.SuggestedStrategy}\", \"pageParamName\": \"{candidate.PageParamName}\"{sizeSegment}}} " +
            "(pagination is not applied automatically).";

        return FormatWithSource(sourceLabel, msg);
    }
}
