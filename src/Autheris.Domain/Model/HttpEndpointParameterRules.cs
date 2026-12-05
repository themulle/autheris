namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

/// <summary>
/// Shared rules for extracting path placeholders, validating argument names, and filtering
/// gateway-reserved or pagination query parameters on <see cref="HttpEndpointDescriptor"/>s.
/// </summary>
public static partial class HttpEndpointParameterRules
{
    [GeneratedRegex(@"\{([^{}]+)\}", RegexOptions.CultureInvariant)]
    private static partial Regex PathPlaceholderRegex();

    public static IReadOnlyList<string> StaticReservedQueryParameterNames { get; } =
        ["tenant_id", "tid", "tenant", "tenantid", "isAdmin", "role", "roles"];

    public static bool IsAllowedArgumentName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 64)
        {
            return false;
        }

        foreach (var c in name)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-' || c == '.'))
            {
                return false;
            }
        }

        return true;
    }

    public static IReadOnlyList<string> ExtractPathPlaceholders(string? pathTemplate)
    {
        if (string.IsNullOrWhiteSpace(pathTemplate))
        {
            return [];
        }

        var matches = PathPlaceholderRegex().Matches(pathTemplate);
        if (matches.Count == 0)
        {
            return [];
        }

        var result = new List<string>(matches.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in matches)
        {
            var name = match.Groups[1].Value.Trim();
            if (name.Length > 0 && seen.Add(name))
            {
                result.Add(name);
            }
        }

        return result;
    }

    /// <summary>
    /// Computes the effective caller-facing operation parameters for an endpoint descriptor,
    /// combining explicit OpenAPI parameters with any path template placeholders and dropping
    /// gateway-reserved or pagination query parameter names.
    /// </summary>
    public static IReadOnlyList<HttpEndpointParameter> ResolveEffectiveParameters(HttpEndpointDescriptor? descriptor)
    {
        if (descriptor is null)
        {
            return [];
        }

        return FilterParameters(
            descriptor.Parameters,
            descriptor.PathTemplate,
            descriptor.Pagination,
            descriptor.TenantIdQueryParam,
            descriptor.TenantIdHeaderName,
            descriptor.ApiKeyHeaderName,
            descriptor.BatchParamName);
    }

    public static IReadOnlyList<HttpEndpointParameter> FilterParameters(
        IReadOnlyList<HttpEndpointParameter>? rawParameters,
        string? pathTemplate,
        HttpPaginationConfig? effectivePagination,
        string? tenantIdQueryParam = null,
        string? tenantIdHeaderName = null,
        string? apiKeyHeaderName = null,
        string? batchParamName = null)
    {
        var pathReserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddIfPresent(pathReserved, tenantIdQueryParam);
        AddIfPresent(pathReserved, tenantIdHeaderName);
        AddIfPresent(pathReserved, apiKeyHeaderName);

        var queryReserved = new HashSet<string>(StaticReservedQueryParameterNames, StringComparer.OrdinalIgnoreCase)
        {
            "limit",
            "offset"
        };
        AddIfPresent(queryReserved, tenantIdQueryParam);
        AddIfPresent(queryReserved, tenantIdHeaderName);
        AddIfPresent(queryReserved, apiKeyHeaderName);
        AddIfPresent(queryReserved, batchParamName);
        if (effectivePagination is not null && effectivePagination.Strategy != HttpPaginationStrategy.None)
        {
            AddIfPresent(queryReserved, effectivePagination.PageParamName);
            AddIfPresent(queryReserved, effectivePagination.SizeParamName);
        }

        var pathArgs = new List<HttpEndpointParameter>();
        var queryArgs = new List<HttpEndpointParameter>();
        var seenPath = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenQuery = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (rawParameters is not null)
        {
            foreach (var p in rawParameters)
            {
                if (string.IsNullOrWhiteSpace(p.Name) || !IsAllowedArgumentName(p.Name))
                {
                    continue;
                }

                if (p.Location == HttpParameterLocation.Path)
                {
                    if (!pathReserved.Contains(p.Name) && seenPath.Add(p.Name))
                    {
                        pathArgs.Add(p with { Required = true });
                    }
                }
                else if (p.Location == HttpParameterLocation.Query)
                {
                    if (!queryReserved.Contains(p.Name) && seenQuery.Add(p.Name))
                    {
                        queryArgs.Add(p);
                    }
                }
            }
        }

        foreach (var placeholder in ExtractPathPlaceholders(pathTemplate))
        {
            if (!pathReserved.Contains(placeholder) &&
                IsAllowedArgumentName(placeholder) &&
                seenPath.Add(placeholder))
            {
                pathArgs.Add(new HttpEndpointParameter(
                    Name: placeholder,
                    Location: HttpParameterLocation.Path,
                    Type: "string",
                    Required: true));
            }
        }

        if (pathArgs.Count == 0 && queryArgs.Count == 0)
        {
            return [];
        }

        var result = new List<HttpEndpointParameter>(pathArgs.Count + queryArgs.Count);
        result.AddRange(pathArgs);
        foreach (var q in queryArgs)
        {
            if (!seenPath.Contains(q.Name))
            {
                result.Add(q);
            }
        }

        return result;

        static void AddIfPresent(HashSet<string> target, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                target.Add(value.Trim());
            }
        }
    }
}
