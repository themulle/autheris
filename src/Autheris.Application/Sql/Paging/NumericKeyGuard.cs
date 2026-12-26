namespace Autheris.Application.Sql.Paging;

using System;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Key values (paging cursors, cross-source join keys) must reach the next statement exactly as stored. A reader returns a number
/// with more digits than <see cref="decimal"/> keeps rounded, which could skip or repeat rows or join the wrong rows. A decimal key
/// that fills 28 digits may be such a rounded value, so it is refused with <see cref="GovernedSqlErrorCodes.NumericNotRepresentable"/>.
/// </summary>
internal static class NumericKeyGuard
{
    /// <summary>The smallest 96-bit mantissa with 28 digits (10^27).</summary>
    private static readonly UInt128 Threshold = UInt128.Parse("1000000000000000000000000000", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Throws <see cref="SqlNumericNotRepresentableException"/> when <paramref name="value"/> is a decimal with 28 or more significant digits.</summary>
    public static void EnsureExact(object? value)
    {
        if (MayBeRounded(value))
        {
            throw new SqlNumericNotRepresentableException();
        }
    }

    /// <summary>Whether the reader may have rounded <paramref name="value"/>. Trailing zeros count: rounding can produce them.</summary>
    public static bool MayBeRounded(object? value) => value is decimal number && HasRefusedDigits(number);

    internal static bool HasRefusedDigits(decimal value)
    {
        Span<int> bits = stackalloc int[4];
        decimal.GetBits(value, bits);
        var mantissa = ((UInt128)(uint)bits[2] << 64) | ((UInt128)(uint)bits[1] << 32) | (uint)bits[0];
        return mantissa >= Threshold;
    }
}
