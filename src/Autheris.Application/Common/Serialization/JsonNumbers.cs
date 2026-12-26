namespace Autheris.Application.Common.Serialization;

using System;
using System.Globalization;
using System.Text.Json;

/// <summary>The CLR value of a JSON number that is not a 64-bit integer.</summary>
public static class JsonNumbers
{
    /// <summary>The significant digits a double can carry.</summary>
    private const int DoubleDigits = 17;

    /// <summary>
    /// The number as a decimal, unless the decimal has fewer digits of it than a double: a decimal ends 28 places after the point, so it cuts
    /// very small numbers or makes them zero. Null when the value fits neither type, also when it would become zero.
    /// </summary>
    public static object? DecimalOrDouble(JsonElement number)
    {
        var literal = SignificantDigits(number.GetRawText());
        if (number.TryGetDecimal(out var exact)
            && (SignificantDigits(exact.ToString(CultureInfo.InvariantCulture)) is var kept && (kept == literal || kept.Digits.Length >= DoubleDigits)))
        {
            return exact;
        }

        return number.TryGetDouble(out var approximate) && double.IsFinite(approximate) && (approximate != 0 || literal.Digits.Length == 0)
            ? approximate
            : null;
    }

    /// <summary>The digits of a number literal without leading and trailing zeros, and the power of ten of the last one (0 for zero).</summary>
    private static (string Digits, long Power) SignificantDigits(string literal)
    {
        var text = literal.AsSpan().TrimStart('-');
        long power = 0;
        var exponentAt = text.IndexOfAny('e', 'E');
        if (exponentAt >= 0)
        {
            // An exponent beyond 64 bits belongs to a number that no type here can hold.
            power = long.TryParse(text[(exponentAt + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var exponent) ? exponent : int.MinValue;
            text = text[..exponentAt];
        }

        var point = text.IndexOf('.');
        if (point >= 0)
        {
            power -= text.Length - point - 1;
        }

        var digits = text.ToString().Replace(".", string.Empty, StringComparison.Ordinal).TrimStart('0');
        var trimmed = digits.TrimEnd('0');
        return trimmed.Length == 0 ? (string.Empty, 0) : (trimmed, power + digits.Length - trimmed.Length);
    }
}
