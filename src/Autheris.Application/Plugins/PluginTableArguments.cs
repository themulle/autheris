namespace Autheris.Application.Plugins;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Security;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

/// <summary>
/// #1930 (SEC-1930-3): the arguments a declared HTTP plugin table hands to its plugin. Only declared arguments pass; values are scalar,
/// typed, at most <see cref="MaxValueLength"/> characters and free of control characters; a list is accepted only for an
/// <c>array</c> argument and holds at most <see cref="HttpEndpointParameterRules.MaxRepeatedValues"/> values; a missing required
/// argument fails before the plugin is called. Messages name the argument, never its value.
/// </summary>
public static class PluginTableArguments
{
    public const int MaxValueLength = 1024;

    /// <summary>
    /// The normalized arguments of a call: <c>string</c> as <see cref="string"/>, <c>integer</c> as <see cref="long"/>, <c>number</c> as
    /// <see cref="double"/>, <c>boolean</c> as <see cref="bool"/>, <c>date</c> as <see cref="DateOnly"/>, <c>date-time</c> as
    /// <see cref="DateTimeOffset"/>, and an array argument as an <see cref="object"/> array of such items. A plugin table without a
    /// declared call contract keeps its arguments unchanged (tables written before #1930).
    /// </summary>
    public static IReadOnlyDictionary<string, object?> Bind(TableMetadata table, IReadOnlyDictionary<string, object?>? arguments)
    {
        ArgumentNullException.ThrowIfNull(table);
        var contract = table.Table.HttpEndpoint;
        if (table.Table.DataSourceType != DataSourceType.HttpPlugin || contract is null)
        {
            return arguments ?? new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        }

        var bound = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var parameter in contract.Parameters ?? [])
        {
            if (parameter is null || string.IsNullOrWhiteSpace(parameter.Name))
            {
                continue;
            }

            if (!TryGetArgument(arguments, parameter.Name, out var raw) || IsEmpty(raw))
            {
                if (parameter.Required)
                {
                    throw new HttpRequiredArgumentMissingException(
                        $"Required argument '{parameter.Name}' for plugin table '{table.Identifier}' is missing.");
                }

                continue;
            }

            bound[parameter.Name] = IsArray(parameter)
                ? BindList(parameter, raw!)
                : BindScalar(parameter.Name, parameter.Type, raw!);
        }

        return bound;
    }

    private static bool IsArray(HttpEndpointParameter parameter) =>
        string.Equals(parameter.Type, "array", StringComparison.OrdinalIgnoreCase);

    private static object[] BindList(HttpEndpointParameter parameter, object raw)
    {
        var itemType = string.IsNullOrWhiteSpace(parameter.Format) ? "string" : parameter.Format;
        if (raw is string || raw is not IEnumerable list)
        {
            return [BindScalar(parameter.Name, itemType, raw)];
        }

        var items = new List<object>();
        foreach (var item in list)
        {
            if (item is null or DBNull)
            {
                continue;
            }

            if (items.Count == HttpEndpointParameterRules.MaxRepeatedValues)
            {
                throw new GatewayInvalidQueryException(
                    $"Argument '{parameter.Name}' takes at most {HttpEndpointParameterRules.MaxRepeatedValues.ToString(CultureInfo.InvariantCulture)} values.");
            }

            items.Add(BindScalar(parameter.Name, itemType, item));
        }

        return [.. items];
    }

    private static object BindScalar(string name, string type, object value)
    {
        if (value is IEnumerable and not string)
        {
            throw new GatewayInvalidQueryException($"Argument '{name}' takes a single value.");
        }

        var text = Format(value);
        if (text.Length > MaxValueLength)
        {
            throw new GatewayInvalidQueryException($"Argument '{name}' is longer than {MaxValueLength.ToString(CultureInfo.InvariantCulture)} characters.");
        }

        foreach (var c in text)
        {
            if (char.IsControl(c))
            {
                throw new SecurityException($"Argument '{name}' contains control characters.");
            }
        }

        object? typed = type.ToLowerInvariant() switch
        {
            "integer" => value switch
            {
                long or int or short or byte or sbyte or ushort or uint => Convert.ToInt64(value, CultureInfo.InvariantCulture),
                _ => long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l) ? l : null
            },
            "number" => value switch
            {
                double or float or decimal or long or int or short or byte => Convert.ToDouble(value, CultureInfo.InvariantCulture),
                _ => double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && double.IsFinite(d) ? d : null
            },
            "boolean" => value is bool b ? b : bool.TryParse(text, out var parsed) ? parsed : null,
            "date" => value switch
            {
                DateOnly date => date,
                DateTime dt => DateOnly.FromDateTime(dt),
                _ => DateOnly.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null
            },
            "date-time" => value switch
            {
                DateTimeOffset dto => dto,
                DateTime dt => new DateTimeOffset(DateTime.SpecifyKind(dt, dt.Kind == DateTimeKind.Unspecified ? DateTimeKind.Utc : dt.Kind)),
                _ => DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dto) ? dto : null
            },
            _ => text
        };

        return typed ?? throw new GatewayInvalidQueryException($"Argument '{name}' is not a valid {type} value.");
    }

    private static string Format(object value) => value switch
    {
        string s => s,
        bool b => b ? "true" : "false",
        DateOnly d => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
        DateTime dt => dt.ToString("O", CultureInfo.InvariantCulture),
        DateTimeOffset dto => dto.ToString("O", CultureInfo.InvariantCulture),
        Guid g => g.ToString("D"),
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => value.ToString() ?? string.Empty
    };

    private static bool IsEmpty(object? value) => value switch
    {
        null or DBNull => true,
        string s => s.Length == 0,
        ICollection c => c.Count == 0,
        _ => false
    };

    private static bool TryGetArgument(IReadOnlyDictionary<string, object?>? arguments, string name, out object? value)
    {
        value = null;
        if (arguments is null)
        {
            return false;
        }

        if (arguments.TryGetValue(name, out value))
        {
            return true;
        }

        foreach (var (key, v) in arguments)
        {
            if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        return false;
    }
}
