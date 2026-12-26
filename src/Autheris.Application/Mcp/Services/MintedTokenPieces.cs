namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Autheris.Application.Security;

/// <summary>
/// Decides whether a finding of an output filter lies inside a token that the gateway minted for this request. The random characters of a
/// token can look like an IBAN by chance; the finding is then no personal data, and replacing it would break the token. The decision needs the
/// whole token around the finding, at the position the finding has in it: the same characters anywhere else in the text are still replaced.
/// </summary>
internal sealed class MintedTokenPieces
{
    private readonly GatewayMintedValueScope _scope;
    private readonly Dictionary<string, HashSet<(int Offset, int Length)>> _pieces = new(StringComparer.Ordinal);

    /// <summary>Collects the findings inside the minted tokens, one pass per token, so that a long text costs one lookup per finding.</summary>
    private MintedTokenPieces(GatewayMintedValueScope scope, Regex pattern, Func<string, bool> isFinding)
    {
        _scope = scope;
        foreach (var token in scope.Tokens)
        {
            for (var match = pattern.Match(token); match.Success; match = match.NextMatch())
            {
                // A token that is a finding as a whole is no token with a chance match inside: it stays filtered. An id of 32 hexadecimal digits
                // is the exception; no country with such a code has account numbers of that length.
                if ((match.Length == token.Length && !Guid.TryParseExact(token, "N", out _)) || !isFinding(match.Value))
                {
                    continue;
                }

                if (!_pieces.TryGetValue(match.Value, out var places))
                {
                    _pieces[match.Value] = places = [];
                }

                places.Add((match.Index, token.Length));
            }
        }
    }

    /// <summary>
    /// Replaces every match of <paramref name="pattern"/> that <paramref name="isFinding"/> confirms by <paramref name="mask"/>, except inside a
    /// token minted for this request. The minted tokens are read only when the text has a finding.
    /// </summary>
    public static string ReplaceFindings(string text, Regex pattern, Func<string, bool> isFinding, string mask)
    {
        var scope = GatewayMintedValues.Current;
        MintedTokenPieces? minted = null;
        return pattern.Replace(text, match =>
        {
            if (!isFinding(match.Value))
            {
                return match.Value;
            }

            if (scope is not null)
            {
                minted ??= new MintedTokenPieces(scope, pattern, isFinding);
            }

            return minted?.Contains(text, match.Index, match.Value) == true ? match.Value : mask;
        });
    }

    /// <summary>True when the finding at <paramref name="index"/> of <paramref name="text"/> is a piece of a minted token that stands there.</summary>
    private bool Contains(string text, int index, string finding)
    {
        if (!_pieces.TryGetValue(finding, out var places))
        {
            return false;
        }

        foreach (var (offset, length) in places)
        {
            var start = index - offset;
            if (start >= 0 && start + length <= text.Length && _scope.IsToken(text.AsSpan(start, length)))
            {
                return true;
            }
        }

        return false;
    }
}
