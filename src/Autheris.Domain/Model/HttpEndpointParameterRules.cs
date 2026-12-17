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

    // A query parameter name as sent upstream: a plain name, optionally followed by up to two bracket groups (PHP/Rails/qs style).
    [GeneratedRegex(@"\A[A-Za-z0-9_.-]{1,64}(\[[A-Za-z0-9_.-]{0,32}\]){0,2}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex WireNameRegex();

    /// <summary>Maximum number of values one repeated (array) query parameter sends upstream.</summary>
    public const int MaxRepeatedValues = 100;

    /// <summary>Maximum number of fixed (constant) query parameters of one endpoint.</summary>
    public const int MaxFixedParameters = 16;

    /// <summary>Maximum length of a fixed query parameter value.</summary>
    public const int MaxFixedValueLength = 256;

    /// <summary>Maximum length of a query parameter wire name.</summary>
    public const int MaxWireNameLength = 64;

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

    /// <summary>Whether <paramref name="name"/> may be sent upstream as a query parameter name (argument grammar plus up to two bracket groups).</summary>
    public static bool IsValidWireName(string? name) =>
        !string.IsNullOrEmpty(name) && name.Length <= MaxWireNameLength && WireNameRegex().IsMatch(name);

    /// <summary>The part of a wire name before its first bracket (<c>devices[]</c> -> <c>devices</c>), used for the reserved-name checks.</summary>
    public static string BareWireName(string wireName)
    {
        var bracket = wireName.IndexOf('[', StringComparison.Ordinal);
        return bracket < 0 ? wireName : wireName[..bracket];
    }

    /// <summary>
    /// Derives the caller-facing argument name of a bracketed wire name: an empty group is dropped, a named group is appended with an
    /// underscore (<c>devices[]</c> -> <c>devices</c>, <c>filter[status]</c> -> <c>filter_status</c>). False when no valid name results.
    /// </summary>
    public static bool TryDeriveArgumentName(string? wireName, out string argumentName)
    {
        argumentName = string.Empty;
        if (!IsValidWireName(wireName))
        {
            return false;
        }

        var builder = new System.Text.StringBuilder(wireName!.Length);
        foreach (var c in wireName)
        {
            if (c == '[')
            {
                builder.Append('_');
            }
            else if (c != ']')
            {
                builder.Append(c);
            }
        }

        var derived = builder.ToString().TrimEnd('_');
        while (derived.Contains("__", StringComparison.Ordinal))
        {
            derived = derived.Replace("__", "_", StringComparison.Ordinal);
        }

        if (!IsAllowedArgumentName(derived))
        {
            return false;
        }

        argumentName = derived;
        return true;
    }

    /// <summary>
    /// Normalizes a declared parameter: a query parameter stored with a bracketed name (no explicit wire name) gets the derived argument
    /// name and keeps the original as wire name, so descriptors persisted before wire names existed keep working.
    /// </summary>
    public static HttpEndpointParameter Normalize(HttpEndpointParameter parameter)
    {
        ArgumentNullException.ThrowIfNull(parameter);
        if (parameter.Location == HttpParameterLocation.Query &&
            parameter.WireName is null &&
            !IsAllowedArgumentName(parameter.Name) &&
            TryDeriveArgumentName(parameter.Name, out var derived))
        {
            return parameter with { Name = derived, WireName = parameter.Name };
        }

        return parameter;
    }

    /// <summary>The query parameter name sent upstream for <paramref name="parameter"/>.</summary>
    public static string WireNameOf(HttpEndpointParameter parameter) => parameter.WireName ?? parameter.Name;

    /// <summary>
    /// Whether <paramref name="table"/> is read through declared operation arguments: a declarative HTTP table, or an HTTP plugin table with
    /// a declared call contract (#1930). Federation of a plugin table additionally requires its plugin in <c>CrossSource:AllowedPlugins</c>.
    /// </summary>
    public static bool IsOperationTable(Table? table) =>
        table is not null &&
        (table.DataSourceType == DataSourceType.HttpDeclarative ||
         (table.DataSourceType == DataSourceType.HttpPlugin && table.HttpEndpoint is not null));

    /// <summary>Whether a parameter accepts a list of values, sent as repeated query parameters (<c>name=a&amp;name=b</c>).</summary>
    public static bool IsRepeatable(HttpEndpointParameter parameter) =>
        parameter.Location == HttpParameterLocation.Query &&
        parameter.FixedValue is null &&
        (string.Equals(parameter.Type, "array", StringComparison.OrdinalIgnoreCase) ||
         WireNameOf(parameter).EndsWith("[]", StringComparison.Ordinal));

    /// <summary>
    /// Upper bound of the rows one read of the endpoint returns: the declared <see cref="HttpEndpointDescriptor.ExpectedRows"/>, else
    /// <c>maxPages * defaultPageSize</c> of a paginated endpoint, else null (no structural bound).
    /// </summary>
    public static long? ResolveRowBound(HttpEndpointDescriptor? descriptor)
    {
        if (descriptor is null)
        {
            return null;
        }

        if (descriptor.ExpectedRows is > 0 and var expected)
        {
            return expected;
        }

        if (descriptor.Pagination is { Strategy: not HttpPaginationStrategy.None } paging &&
            paging.MaxPages > 0 && paging.DefaultPageSize > 0)
        {
            return (long)paging.MaxPages * paging.DefaultPageSize;
        }

        return null;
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

    /// <summary>The fixed (constant) query parameters of an endpoint, normalized; the gateway sends them on every request.</summary>
    public static IReadOnlyList<HttpEndpointParameter> ResolveFixedParameters(HttpEndpointDescriptor? descriptor)
    {
        if (descriptor?.Parameters is not { Count: > 0 } parameters)
        {
            return [];
        }

        var result = new List<HttpEndpointParameter>();
        foreach (var p in parameters)
        {
            if (p is { FixedValue: not null, Location: HttpParameterLocation.Query })
            {
                result.Add(Normalize(p));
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
            descriptor.ApiKeyHeaderName,
            descriptor.BatchParamName);
    }

    public static IReadOnlyList<HttpEndpointParameter> FilterParameters(
        IReadOnlyList<HttpEndpointParameter>? rawParameters,
        string? pathTemplate,
        HttpPaginationConfig? effectivePagination,
        string? apiKeyHeaderName = null,
        string? batchParamName = null,
        bool includeFixed = false)
    {
        var pathReserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddIfPresent(pathReserved, apiKeyHeaderName);

        var queryReserved = new HashSet<string>(StaticReservedQueryParameterNames, StringComparer.OrdinalIgnoreCase)
        {
            "limit",
            "offset"
        };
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
            foreach (var raw in rawParameters)
            {
                if (raw is null || string.IsNullOrWhiteSpace(raw.Name))
                {
                    continue;
                }

                // A fixed parameter is sent by the gateway on every request and is never a caller argument: it is kept only for the stored
                // descriptor (includeFixed), never in the caller-facing list.
                var p = Normalize(raw);
                if ((p.FixedValue is not null && (!includeFixed || p.Location != HttpParameterLocation.Query)) || !IsAllowedArgumentName(p.Name))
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
                    var wire = WireNameOf(p);
                    if (!IsValidWireName(wire) || queryReserved.Contains(BareWireName(wire)))
                    {
                        continue;
                    }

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
