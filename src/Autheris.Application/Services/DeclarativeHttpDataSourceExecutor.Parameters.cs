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

    /// <summary>
    /// Builds the upstream URL from the descriptor and the arguments. Path values are checked for traversal and dot
    /// segments; query values are only checked for control characters because they are fully percent-encoded.
    /// </summary>
    /// <param name="gatewayQueryArguments">
    /// Names of query arguments whose values the gateway generated itself (pagination offset, page, upstream cursor).
    /// They are not validated as caller input but are still percent-encoded. Path placeholders are always validated.
    /// </param>
    internal string BuildValidatedUrl(
        HttpEndpointDescriptor descriptor,
        IReadOnlyDictionary<string, object?> arguments,
        IReadOnlySet<string>? gatewayQueryArguments = null)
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
            ThrowIfUnsafePathArgumentValue(placeholderName, strVal);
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
                    ThrowIfUnsafePathArgumentValue(param.Name, formatted);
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

        // 2. Validate & emit declared Query parameters: fixed values first-class, then caller values under their wire names.
        var queryParams = new List<string>();
        foreach (var rawParam in declaredParams)
        {
            if (rawParam is null || rawParam.Location != HttpParameterLocation.Query)
            {
                continue;
            }

            var param = HttpEndpointParameterRules.Normalize(rawParam);
            if (usedArgs.Contains(param.Name))
            {
                continue;
            }

            EmitDeclaredQueryParameter(param, pathTemplate, argsLookup, usedArgs, reservedNames, gatewayQueryArguments, queryParams);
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
            if (gatewayQueryArguments?.Contains(k) != true)
            {
                ThrowIfUnsafeQueryArgumentValue(k, strVal);
            }

            queryParams.Add($"{Uri.EscapeDataString(k)}={Uri.EscapeDataString(strVal)}");
        }

        var fullUrl = baseUrl + expandedPath;
        if (queryParams.Count > 0)
        {
            var separator = fullUrl.Contains('?', StringComparison.Ordinal) ? "&" : "?";
            fullUrl += separator + string.Join("&", queryParams);
        }

        ThrowIfPathChangedByNormalization(fullUrl, baseUrl, expandedPath);
        return fullUrl;
    }

    /// <summary>
    /// Emits one declared query parameter. A fixed value is always sent and consumes the name, so a caller can never override it. A
    /// declared name that cannot be sent (invalid wire name) fails closed when it is required or fixed instead of being dropped silently
    /// (#1924). A repeatable parameter sends a list as repeated <c>wire=value</c> pairs, bounded by
    /// <see cref="HttpEndpointParameterRules.MaxRepeatedValues"/> (SEC-1924-2).
    /// </summary>
    private void EmitDeclaredQueryParameter(
        HttpEndpointParameter param,
        string pathTemplate,
        Dictionary<string, object?> argsLookup,
        HashSet<string> usedArgs,
        HashSet<string> reservedNames,
        IReadOnlySet<string>? gatewayQueryArguments,
        List<string> queryParams)
    {
        var wire = HttpEndpointParameterRules.WireNameOf(param);
        var sendable = HttpEndpointParameterRules.IsValidWireName(wire);
        var reserved = IsReservedParameter(param.Name, reservedNames) ||
                       IsReservedParameter(HttpEndpointParameterRules.BareWireName(wire), reservedNames);

        if (param.FixedValue is not null)
        {
            if (!sendable || reserved)
            {
                throw new SecurityException("A fixed query parameter of the endpoint has an invalid or gateway-reserved name.");
            }

            ThrowIfUnsafeQueryArgumentValue(param.Name, param.FixedValue);
            queryParams.Add(wire + "=" + Uri.EscapeDataString(param.FixedValue));
            usedArgs.Add(param.Name);
            usedArgs.Add(wire);
            return;
        }

        if (!argsLookup.TryGetValue(param.Name, out var rawVal) || rawVal is null)
        {
            if (param.Required)
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required query argument '{param.Name}' for endpoint '{pathTemplate}' is missing.");
            }

            return;
        }

        if (!sendable)
        {
            if (param.Required)
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required query argument '{param.Name}' for endpoint '{pathTemplate}' has a name that cannot be sent upstream.");
            }

            _logger.LogWarning("Security: Dropped caller argument '{Argument}' (reserved or malformed parameter name).", param.Name);
            usedArgs.Add(param.Name);
            return;
        }

        if (reserved)
        {
            _logger.LogWarning("Security: Dropped caller argument '{Argument}' (reserved or malformed parameter name).", param.Name);
            usedArgs.Add(param.Name);
            return;
        }

        var values = new List<string>();
        if (rawVal is System.Collections.IEnumerable list && rawVal is not string)
        {
            if (!HttpEndpointParameterRules.IsRepeatable(param))
            {
                if (param.Required)
                {
                    throw new HttpRequiredArgumentMissingException(
                        $"Required query argument '{param.Name}' for endpoint '{pathTemplate}' must be a scalar value.");
                }

                return;
            }

            foreach (var item in list)
            {
                if (item is null)
                {
                    continue;
                }

                if (values.Count >= HttpEndpointParameterRules.MaxRepeatedValues)
                {
                    throw new GatewayInvalidQueryException(
                        $"Query argument '{param.Name}' has more than {HttpEndpointParameterRules.MaxRepeatedValues} values.");
                }

                var formatted = FormatArgumentValue(item);
                if (!string.IsNullOrWhiteSpace(formatted))
                {
                    values.Add(formatted);
                }
            }
        }
        else
        {
            values.Add(FormatArgumentValue(rawVal));
        }

        foreach (var strVal in values)
        {
            if (gatewayQueryArguments?.Contains(param.Name) != true)
            {
                ThrowIfUnsafeQueryArgumentValue(param.Name, strVal);
            }
        }

        if (values.Count == 0 || (param.Required && string.IsNullOrWhiteSpace(values[0])))
        {
            if (param.Required)
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required query argument '{param.Name}' for endpoint '{pathTemplate}' cannot be empty.");
            }

            usedArgs.Add(param.Name);
            return;
        }

        // A validated wire name has only [A-Za-z0-9_.-] and brackets, which are sent literally (PHP/Rails/qs style); values are percent-encoded.
        foreach (var strVal in values)
        {
            queryParams.Add(wire + "=" + Uri.EscapeDataString(strVal));
        }

        usedArgs.Add(param.Name);
        usedArgs.Add(wire);
    }

    /// <summary>
    /// Defense in depth: <see cref="Uri"/> removes dot segments and may rewrite the path. The request must target exactly
    /// the expanded template path, so the parsed path is compared segment by segment with the path that was built.
    /// </summary>
    private static void ThrowIfPathChangedByNormalization(string fullUrl, string baseUrl, string expandedPath)
    {
        if (!Uri.TryCreate(fullUrl, UriKind.Absolute, out var uri) ||
            !Uri.TryCreate(baseUrl, UriKind.Absolute, out var baseUri))
        {
            // An unparsable URL is rejected by the destination validation before any request is sent.
            return;
        }

        var templatePathEnd = expandedPath.AsSpan().IndexOfAny('?', '#');
        var templatePath = templatePathEnd >= 0 ? expandedPath[..templatePathEnd] : expandedPath;
        var expectedSegments = (baseUri.AbsolutePath.TrimEnd('/') + templatePath).Split('/');
        var actualSegments = uri.AbsolutePath.Split('/');

        var matches = expectedSegments.Length == actualSegments.Length;
        for (var i = 0; matches && i < expectedSegments.Length; i++)
        {
            matches = string.Equals(
                Uri.UnescapeDataString(expectedSegments[i]),
                Uri.UnescapeDataString(actualSegments[i]),
                StringComparison.Ordinal);
        }

        if (!matches)
        {
            throw new SecurityException(
                "Potential path traversal attack: the upstream path changed during URL normalization (dot segments are not allowed).");
        }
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

    /// <summary>
    /// Validates an argument value against the check of its location: template placeholders and declared
    /// <see cref="HttpParameterLocation.Path"/> parameters get the path check, every other argument the query check.
    /// </summary>
    internal static void ThrowIfUnsafeArgumentValue(HttpEndpointDescriptor descriptor, string parameterName, string value)
    {
        if (IsPathArgument(descriptor, parameterName))
        {
            ThrowIfUnsafePathArgumentValue(parameterName, value);
        }
        else
        {
            ThrowIfUnsafeQueryArgumentValue(parameterName, value);
        }
    }

    private static bool IsPathArgument(HttpEndpointDescriptor descriptor, string parameterName)
    {
        foreach (var param in descriptor.Parameters ?? [])
        {
            if (param.Location == HttpParameterLocation.Path &&
                string.Equals(param.Name, parameterName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (var placeholder in ExtractPathPlaceholders(descriptor.PathTemplate))
        {
            if (string.Equals(placeholder, parameterName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Query values are percent-encoded completely, so separators and dots cannot change the path; only control
    /// characters are rejected.
    /// </summary>
    internal static void ThrowIfUnsafeQueryArgumentValue(string parameterName, string value) =>
        ThrowIfControlCharacters(parameterName, value);

    /// <summary>
    /// Path values must stay one path segment: control characters, separators, <c>..</c> and dot segments
    /// (<c>.</c> or <c>..</c> after trimming) are rejected, also after up to two percent-decoding passes.
    /// </summary>
    internal static void ThrowIfUnsafePathArgumentValue(string parameterName, string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        CheckRawUnsafePath(parameterName, value);

        // Decode up to two percent-encoding passes so %2f, %5c, %2e, %2e%2e, double-encoded %252e%252e, etc. are rejected fail-closed.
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

            CheckRawUnsafePath(parameterName, decoded);
            current = decoded;
        }
    }

    private static void ThrowIfControlCharacters(string parameterName, string candidate)
    {
        foreach (var ch in candidate)
        {
            if (char.IsControl(ch))
            {
                throw new SecurityException($"Potential injection attack in parameter '{parameterName}': control characters are not allowed.");
            }
        }
    }

    private static void CheckRawUnsafePath(string parameterName, string candidate)
    {
        ThrowIfControlCharacters(parameterName, candidate);

        if (candidate.Contains("..", StringComparison.Ordinal) ||
            candidate.Contains('/', StringComparison.Ordinal) ||
            candidate.Contains('\\', StringComparison.Ordinal))
        {
            throw new SecurityException($"Potential path traversal attack in parameter '{parameterName}': path separators and '..' are not allowed.");
        }

        if (candidate.AsSpan().Trim().SequenceEqual("."))
        {
            throw new SecurityException($"Potential path traversal attack in parameter '{parameterName}': dot segments are not allowed.");
        }
    }
}
