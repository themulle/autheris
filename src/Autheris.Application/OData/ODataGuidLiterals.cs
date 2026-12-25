namespace Autheris.Application.OData;

using System;
using Autheris.Domain.Exceptions;

/// <summary>The two spellings of a GUID in a <c>$filter</c>: the OData v4 bare form and the v3 form <c>guid'...'</c>.</summary>
internal static class ODataGuidLiterals
{
    private const int BareLength = 36;

    /// <summary>Reads a bare GUID (<c>3f2504e0-4f89-11d3-9a0c-0305e82c3301</c>) that starts at <paramref name="start"/> and ends at a token boundary.</summary>
    public static bool TryReadBare(string input, int start, out Guid guid)
    {
        guid = default;
        if (start + BareLength > input.Length || !Guid.TryParseExact(input.AsSpan(start, BareLength), "D", out guid))
        {
            return false;
        }

        int end = start + BareLength;
        return end == input.Length || !(char.IsLetterOrDigit(input[end]) || input[end] is '_' or '-' or '.');
    }

    /// <summary>Reads the quoted form after the <c>guid</c> keyword; <paramref name="i"/> is at the opening quote and ends after the closing one.</summary>
    public static (Guid Value, string Text) ReadQuoted(string input, ref int i)
    {
        i++;
        int textStart = i;
        while (i < input.Length && input[i] != '\'')
        {
            i++;
        }

        if (i >= input.Length)
        {
            throw new GatewayInvalidQueryException("Unterminated guid literal in $filter expression.");
        }

        var text = input[textStart..i];
        i++;
        return Guid.TryParse(text, out var parsed)
            ? (parsed, text)
            : throw new GatewayInvalidQueryException($"Invalid guid literal '{text}' in $filter expression.");
    }
}
