using System;
using System.Text.Json;

namespace Autheris.Domain.Common;

/// <summary>
/// The single wire spelling of enum values on HTTP and MCP egress and ingress: UPPER_SNAKE (for example
/// <c>ServicePrincipal</c> becomes <c>SERVICE_PRINCIPAL</c>). Persisted, audit and hash inputs do not use this spelling.
/// </summary>
public static class EnumWireFormat
{
    /// <summary>Upper bound on the accepted input length; longer input is rejected before any comparison.</summary>
    public const int MaxInputLength = 64;

    /// <summary>Returns the UPPER_SNAKE wire name of <paramref name="value"/>.</summary>
    public static string ToWire<TEnum>(this TEnum value) where TEnum : struct, Enum =>
        JsonNamingPolicy.SnakeCaseUpper.ConvertName(value.ToString());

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

        foreach (var candidate in Enum.GetValues<TEnum>())
        {
            if (span.Equals(ToWire(candidate), StringComparison.OrdinalIgnoreCase))
            {
                value = candidate;
                return true;
            }
        }

        return false;
    }
}
