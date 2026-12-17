namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.Security;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Emits the declared query parameters of a declarative HTTP request (#1924): fixed values, wire names and repeated values, with the
/// validation of <see cref="DeclarativeHttpDataSourceExecutor"/> (#1924).
/// </summary>
internal static class DeclarativeHttpQueryParameterEmitter
{
    /// <summary>
    /// Emits one declared query parameter. A fixed value is always sent and consumes the name, so a caller can never override it. A
    /// declared name that cannot be sent (invalid wire name) fails closed when it is required or fixed instead of being dropped silently
    /// (#1924). A repeatable parameter sends a list as repeated <c>wire=value</c> pairs, bounded by
    /// <see cref="HttpEndpointParameterRules.MaxRepeatedValues"/> (#1924).
    /// </summary>
    internal static void Emit(
        HttpEndpointParameter param,
        string pathTemplate,
        Dictionary<string, object?> argsLookup,
        HashSet<string> usedArgs,
        Func<string, bool> isReserved,
        IReadOnlySet<string>? gatewayQueryArguments,
        List<string> queryParams,
        ILogger logger)
    {
        var wire = HttpEndpointParameterRules.WireNameOf(param);
        var sendable = HttpEndpointParameterRules.IsValidWireName(wire);
        var reserved = isReserved(param.Name) ||
                       isReserved(HttpEndpointParameterRules.BareWireName(wire));

        if (param.FixedValue is not null)
        {
            if (!sendable || reserved)
            {
                throw new SecurityException("A fixed query parameter of the endpoint has an invalid or gateway-reserved name.");
            }

            DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeQueryArgumentValue(param.Name, param.FixedValue);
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

            logger.LogWarning("Security: Dropped caller argument '{Argument}' (reserved or malformed parameter name).", param.Name);
            usedArgs.Add(param.Name);
            return;
        }

        if (reserved)
        {
            logger.LogWarning("Security: Dropped caller argument '{Argument}' (reserved or malformed parameter name).", param.Name);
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

                var formatted = DeclarativeHttpDataSourceExecutor.FormatArgumentValue(item);
                if (!string.IsNullOrWhiteSpace(formatted))
                {
                    values.Add(formatted);
                }
            }
        }
        else
        {
            values.Add(DeclarativeHttpDataSourceExecutor.FormatArgumentValue(rawVal));
        }

        foreach (var strVal in values)
        {
            if (gatewayQueryArguments?.Contains(param.Name) != true)
            {
                DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeQueryArgumentValue(param.Name, strVal);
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
}
