using System;
using System.Collections.Generic;

namespace Autheris.Domain.Common;

/// <summary>
/// The single wire spelling of enum values on HTTP and MCP egress and ingress: UPPER_SNAKE (for example
/// <c>ServicePrincipal</c> becomes <c>SERVICE_PRINCIPAL</c>, see <see cref="EnumWireNamingPolicy"/>). Persisted, audit and hash inputs do not use this spelling.
/// </summary>
public static class EnumWireFormat
{
    /// <summary>Upper bound on the accepted input length; longer input is rejected before any comparison.</summary>
    public const int MaxInputLength = 64;

    private static class Cache<TEnum> where TEnum : struct, Enum
    {
        public static readonly TEnum[] Values = Enum.GetValues<TEnum>();
        public static readonly string[] Names = BuildNames();

        private static string[] BuildNames()
        {
            var names = new string[Values.Length];
            for (var i = 0; i < Values.Length; i++)
            {
                names[i] = EnumWireNamingPolicy.Instance.ConvertName(Values[i].ToString());
            }

            return names;
        }
    }

    /// <summary>Returns the UPPER_SNAKE wire name of a defined member; throws for an undefined value or a flags combination.</summary>
    public static string ToWire<TEnum>(this TEnum value) where TEnum : struct, Enum
    {
        var values = Cache<TEnum>.Values;
        for (var i = 0; i < values.Length; i++)
        {
            if (EqualityComparer<TEnum>.Default.Equals(values[i], value))
            {
                return Cache<TEnum>.Names[i];
            }
        }

        throw new ArgumentOutOfRangeException(nameof(value), "The enum value is not a defined member.");
    }

    /// <summary>
    /// Strict parse of a wire name. Matches defined members only (OrdinalIgnoreCase); rejects null, blank, over-long,
    /// numeric, comma-list and undefined input. Never throws.
    /// </summary>
    public static bool TryParse<TEnum>(string? input, out TEnum value) where TEnum : struct, Enum
    {
        value = default;
        if (input is null || input.Length > MaxInputLength)
        {
            return false;
        }

        var span = input.AsSpan().Trim();
        if (span.IsEmpty)
        {
            return false;
        }

        var names = Cache<TEnum>.Names;
        for (var i = 0; i < names.Length; i++)
        {
            if (span.Equals(names[i], StringComparison.OrdinalIgnoreCase))
            {
                value = Cache<TEnum>.Values[i];
                return true;
            }
        }

        return false;
    }
}
