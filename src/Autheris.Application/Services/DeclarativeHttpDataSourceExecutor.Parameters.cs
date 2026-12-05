namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security;
using System.Text.RegularExpressions;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class DeclarativeHttpDataSourceExecutor
{
    internal static IReadOnlyList<string> ExtractPathPlaceholders(string? pathTemplate) =>
        HttpEndpointParameterRules.ExtractPathPlaceholders(pathTemplate);

    internal string BuildValidatedUrl(
        HttpEndpointDescriptor descriptor,
        IReadOnlyDictionary<string, object?> arguments,
        TenantId? tenant)
    {
        var baseUrl = descriptor.BaseUrl.TrimEnd('/');
        var pathTemplate = descriptor.PathTemplate.StartsWith('/', StringComparison.Ordinal)
            ? descriptor.PathTemplate
            : "/" + descriptor.PathTemplate;

        var argsLookup = BuildCaseInsensitiveArgumentLookup(arguments);
        var usedArgs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var reservedNames = GetReservedParameterNames(descriptor, includeStaticNames: true);
        var pathReservedNames = GetReservedParameterNames(descriptor, includeStaticNames: false);

        // 1. Check declared Path parameters & all {placeholder} tokens in PathTemplate (fail closed).
        var declaredParams = descriptor.Parameters ?? [];
        var declaredByName = new Dictionary<string, HttpEndpointParameter>(StringComparer.OrdinalIgnoreCase);
        foreach (var param in declaredParams)
        {
            if (!string.IsNullOrWhiteSpace(param.Name))
            {
                declaredByName.TryAdd(param.Name, param);
            }
        }

        var expandedPath = pathTemplate;
        foreach (var placeholderName in ExtractPathPlaceholders(pathTemplate))
        {
            var placeholder = "{" + placeholderName + "}";
            if (!argsLookup.TryGetValue(placeholderName, out var rawVal))
            {
                // Preserve reserved-name SecurityException priority if reserved path placeholder was supplied differently,
                // otherwise reject missing required placeholder fail-closed before any upstream request.
                throw new HttpRequiredArgumentMissingException(
                    $"Required path argument '{placeholderName}' for endpoint '{pathTemplate}' is missing.");
            }

            if (IsReservedParameter(placeholderName, pathReservedNames))
            {
                throw new SecurityException(
                    $"Parameter '{placeholderName}' is reserved for the gateway and must not be set by the caller.");
            }

            if (rawVal is null)
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required path argument '{placeholderName}' for endpoint '{pathTemplate}' is missing.");
            }

            var strVal = FormatArgumentValue(rawVal);
            ThrowIfUnsafeArgumentValue(placeholderName, strVal);
            if (string.IsNullOrWhiteSpace(strVal))
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required path argument '{placeholderName}' for endpoint '{pathTemplate}' cannot be empty.");
            }

            expandedPath = expandedPath.Replace(placeholder, Uri.EscapeDataString(strVal), StringComparison.OrdinalIgnoreCase);
            usedArgs.Add(placeholderName);
        }

        // Reject any unmatched or malformed braces left in path template.
        if (expandedPath.Contains('{', StringComparison.Ordinal) || expandedPath.Contains('}', StringComparison.Ordinal))
        {
            throw new HttpRequiredArgumentMissingException(
                $"Endpoint path '{pathTemplate}' contains an unexpanded placeholder.");
        }

        // Reject any supplied Path-location argument that was unsafe or reserved even if not present in PathTemplate.
        foreach (var param in declaredParams)
        {
            if (param.Location != HttpParameterLocation.Path)
            {
                continue;
            }

            if (argsLookup.TryGetValue(param.Name, out var val))
            {
                if (IsReservedParameter(param.Name, pathReservedNames))
                {
                    throw new SecurityException(
                        $"Parameter '{param.Name}' is reserved for the gateway and must not be set by the caller.");
                }

                if (val is not null)
                {
                    var formatted = FormatArgumentValue(val);
                    ThrowIfUnsafeArgumentValue(param.Name, formatted);
                    if (param.Required && string.IsNullOrWhiteSpace(formatted))
                    {
                        throw new HttpRequiredArgumentMissingException(
                            $"Required path argument '{param.Name}' for endpoint '{pathTemplate}' cannot be empty.");
                    }
                }
                else if (param.Required)
                {
                    throw new HttpRequiredArgumentMissingException(
                        $"Required path argument '{param.Name}' for endpoint '{pathTemplate}' is missing.");
                }

                usedArgs.Add(param.Name);
            }
            else if (param.Required)
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required path argument '{param.Name}' for endpoint '{pathTemplate}' is missing.");
            }
        }

        // 2. Validate & emit declared Query parameters (preserving declared OpenAPI parameter name casing).
        var queryParams = new List<string>();
        foreach (var param in declaredParams)
        {
            if (param.Location != HttpParameterLocation.Query || usedArgs.Contains(param.Name))
            {
                continue;
            }

            if (!argsLookup.TryGetValue(param.Name, out var rawVal) || rawVal is null)
            {
                if (param.Required)
                {
                    throw new HttpRequiredArgumentMissingException(
                        $"Required query argument '{param.Name}' for endpoint '{pathTemplate}' is missing.");
                }

                continue;
            }

            if (rawVal is IEnumerable<object> && rawVal is not string)
            {
                if (param.Required)
                {
                    throw new HttpRequiredArgumentMissingException(
                        $"Required query argument '{param.Name}' for endpoint '{pathTemplate}' must be a scalar value.");
                }

                continue;
            }

            if (!IsAllowedArgumentName(param.Name) || IsReservedParameter(param.Name, reservedNames))
            {
                _logger.LogWarning("Security: Dropped caller argument '{Argument}' (reserved or malformed parameter name).", param.Name);
                usedArgs.Add(param.Name);
                continue;
            }

            var strVal = FormatArgumentValue(rawVal);
            ThrowIfUnsafeArgumentValue(param.Name, strVal);
            if (param.Required && string.IsNullOrWhiteSpace(strVal))
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required query argument '{param.Name}' for endpoint '{pathTemplate}' cannot be empty.");
            }

            queryParams.Add($"{Uri.EscapeDataString(param.Name)}={Uri.EscapeDataString(strVal)}");
            usedArgs.Add(param.Name);
        }

        // 3. Query parameters for any additional non-declared caller arguments (preserving existing tests & behavior).
        foreach (var (k, v) in arguments)
        {
            if (usedArgs.Contains(k) || v is null || v is IEnumerable<object> && v is not string)
            {
                continue;
            }

            // SEC M-26: only well-formed argument names; reserved (gateway-set) names are dropped.
            if (!IsAllowedArgumentName(k) || IsReservedParameter(k, reservedNames))
            {
                _logger.LogWarning("Security: Dropped caller argument '{Argument}' (reserved or malformed parameter name).", k);
                continue;
            }

            var strVal = FormatArgumentValue(v);
            ThrowIfUnsafeArgumentValue(k, strVal);
            queryParams.Add($"{Uri.EscapeDataString(k)}={Uri.EscapeDataString(strVal)}");
        }

        // 4. Tenant ID Pushdown as query parameter (fail-closed without tenant claim, SEC M-26)
        if (!string.IsNullOrWhiteSpace(descriptor.TenantIdQueryParam))
        {
            var resolvedTenant = TenantPushdown.Require(tenant, descriptor.TenantIdQueryParam);
            queryParams.Add($"{Uri.EscapeDataString(descriptor.TenantIdQueryParam)}={Uri.EscapeDataString(resolvedTenant)}");
        }

        var fullUrl = baseUrl + expandedPath;
        if (queryParams.Count > 0)
        {
            var separator = fullUrl.Contains('?', StringComparison.Ordinal) ? "&" : "?";
            fullUrl += separator + string.Join("&", queryParams);
        }

        return fullUrl;
    }

    private static Dictionary<string, object?> BuildCaseInsensitiveArgumentLookup(IReadOnlyDictionary<string, object?> arguments)
    {
        var lookup = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in arguments)
        {
            if (!string.IsNullOrWhiteSpace(k))
            {
                lookup.TryAdd(k, v);
            }
        }

        return lookup;
    }

    internal static string FormatArgumentValue(object value) =>
        value switch
        {
            bool b => b ? "true" : "false",
            DateOnly d => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            DateTime dt => dt.ToString("O", CultureInfo.InvariantCulture),
            DateTimeOffset dto => dto.ToString("O", CultureInfo.InvariantCulture),
            Guid g => g.ToString("D"),
            IFormattable fmt => fmt.ToString(null, CultureInfo.InvariantCulture),
            _ => value.ToString() ?? string.Empty
        };

    internal static void ThrowIfUnsafeArgumentValue(string parameterName, string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        CheckRawUnsafe(parameterName, value);

        // Decode up to two percent-encoding passes so %2f, %5c, %2e%2e, double-encoded %252e%252e, etc. are rejected fail-closed.
        var current = value;
        for (int pass = 0; pass < 2; pass++)
        {
            if (!current.Contains('%', StringComparison.Ordinal))
            {
                break;
            }

            string decoded;
            try
            {
                decoded = Uri.UnescapeDataString(current);
            }
            catch (UriFormatException)
            {
                throw new SecurityException($"Potential path traversal attack in parameter '{parameterName}': invalid percent-encoding is not allowed.");
            }

            if (string.Equals(decoded, current, StringComparison.Ordinal))
            {
                break;
            }

            CheckRawUnsafe(parameterName, decoded);
            current = decoded;
        }
    }

    private static void CheckRawUnsafe(string parameterName, string candidate)
    {
        foreach (var ch in candidate)
        {
            if (char.IsControl(ch))
            {
                throw new SecurityException($"Potential injection attack in parameter '{parameterName}': control characters are not allowed.");
            }
        }

        if (candidate.Contains("..", StringComparison.Ordinal) ||
            candidate.Contains('/', StringComparison.Ordinal) ||
            candidate.Contains('\\', StringComparison.Ordinal))
        {
            throw new SecurityException($"Potential path traversal attack in parameter '{parameterName}': path separators and '..' are not allowed.");
        }
    }
}
