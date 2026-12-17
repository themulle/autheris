namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using Autheris.Application.Services;
using Autheris.Domain.Model;

/// <summary>
/// Validates and applies the operator-declared query parameter overrides of a declarative HTTP table (#1924): wire names
/// (<c>x-autheris-query-name</c>, <c>tables.&lt;t&gt;.queryNames</c>) and fixed values (<c>x-autheris-fixed-query</c>,
/// <c>tables.&lt;t&gt;.fixedQuery</c>). Shared by OpenAPI ingestion and Git sync so both entry points accept the same input (SEC-1924-2).
/// </summary>
internal static class HttpEndpointParameterOverrides
{
    private static readonly HashSet<string> ReservedNames = new(
        [.. DeclarativeHttpDataSourceExecutor.StaticReservedParameterNames, "limit", "offset"],
        StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether <paramref name="wireName"/> may be sent upstream: the wire grammar and not a gateway-reserved name.</summary>
    internal static bool TryValidateWireName(string? wireName, out string? error)
    {
        if (!HttpEndpointParameterRules.IsValidWireName(wireName))
        {
            error = "must match [A-Za-z0-9_.-] with at most two [...] groups and at most 64 characters";
            return false;
        }

        if (ReservedNames.Contains(HttpEndpointParameterRules.BareWireName(wireName!)))
        {
            error = "collides with a gateway-reserved parameter name";
            return false;
        }

        error = null;
        return true;
    }

    /// <summary>Validates one wire-name mapping: a valid argument name mapped to a valid, non-reserved wire name.</summary>
    internal static bool TryValidateQueryName(string? argumentName, string? wireName, out string? error)
    {
        if (!HttpEndpointParameterRules.IsAllowedArgumentName(argumentName))
        {
            error = "the argument name must match [A-Za-z0-9_.-] with at most 64 characters";
            return false;
        }

        return TryValidateWireName(wireName, out error);
    }

    /// <summary>Validates one fixed query parameter: a valid, non-reserved wire name and a bounded scalar value without control characters.</summary>
    internal static bool TryValidateFixed(string? wireName, string? value, out string? error)
    {
        if (!TryValidateWireName(wireName, out error))
        {
            return false;
        }

        if (value is null || value.Length > HttpEndpointParameterRules.MaxFixedValueLength)
        {
            error = $"the value must be a scalar of at most {HttpEndpointParameterRules.MaxFixedValueLength} characters";
            return false;
        }

        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                error = "the value must not contain control characters";
                return false;
            }
        }

        error = null;
        return true;
    }

    /// <summary>
    /// Applies validated overrides to the raw operation parameters. A wire-name mapping renames the matching query parameter (matched by
    /// argument or wire name) or is reported in <paramref name="unmatched"/>; a fixed value turns the matching query parameter into a
    /// constant, or adds a new constant query parameter.
    /// </summary>
    internal static IReadOnlyList<HttpEndpointParameter> Apply(
        IReadOnlyList<HttpEndpointParameter>? parameters,
        IReadOnlyDictionary<string, string>? queryNames,
        IReadOnlyDictionary<string, string>? fixedQuery,
        ICollection<string>? unmatched = null)
    {
        var result = new List<HttpEndpointParameter>(parameters ?? []);
        if (queryNames is { Count: > 0 })
        {
            foreach (var (argumentName, wireName) in queryNames)
            {
                var index = FindQueryParameter(result, argumentName, wireName);
                if (index < 0)
                {
                    unmatched?.Add(argumentName);
                    continue;
                }

                result[index] = result[index] with { Name = argumentName, WireName = wireName };
            }
        }

        if (fixedQuery is { Count: > 0 })
        {
            foreach (var (wireName, value) in fixedQuery)
            {
                var index = FindQueryParameter(result, wireName, wireName);
                if (index >= 0)
                {
                    var existing = HttpEndpointParameterRules.Normalize(result[index]);
                    result[index] = existing with { FixedValue = value, Required = false };
                    continue;
                }

                var argumentName = HttpEndpointParameterRules.IsAllowedArgumentName(wireName)
                    ? wireName
                    : HttpEndpointParameterRules.TryDeriveArgumentName(wireName, out var derived) ? derived : wireName;
                result.Add(new HttpEndpointParameter(
                    Name: argumentName,
                    Location: HttpParameterLocation.Query,
                    WireName: string.Equals(argumentName, wireName, StringComparison.Ordinal) ? null : wireName,
                    FixedValue: value));
            }
        }

        return result;
    }

    private static int FindQueryParameter(List<HttpEndpointParameter> parameters, string argumentName, string wireName)
    {
        for (var i = 0; i < parameters.Count; i++)
        {
            var p = HttpEndpointParameterRules.Normalize(parameters[i]);
            if (p.Location == HttpParameterLocation.Query &&
                (string.Equals(p.Name, argumentName, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(HttpEndpointParameterRules.WireNameOf(p), wireName, StringComparison.Ordinal)))
            {
                return i;
            }
        }

        return -1;
    }
}
