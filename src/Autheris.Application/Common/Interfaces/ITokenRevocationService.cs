namespace Autheris.Application.Common.Interfaces;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// SEC M-14 (GAP-B): Token revocation store. A revocation entry is keyed by a token id (<c>jti</c>) or a subject
/// (<c>GetUserSid()</c> / <c>sub</c>) and revokes every token whose <c>iat</c> is not
/// later than the revocation time. Tokens without <c>iat</c> are treated as revoked once an entry matches.
/// </summary>
public interface ITokenRevocationService
{
    /// <summary>
    /// Returns true if the principal's token was revoked (by <c>jti</c> or by subject).
    /// Implementations backed by a remote store may throw <see cref="TokenRevocationUnavailableException"/> when the
    /// revocation status cannot be determined and the deployment chose to fail closed; callers must then deny the
    /// request (HTTP 503) or terminate the session, never treat the token as valid.
    /// </summary>
    ValueTask<bool> IsRevokedAsync(ClaimsPrincipal principal, CancellationToken ct = default);

    /// <summary>
    /// Revokes the token id or all tokens of the subject issued up to now. The entry is kept until
    /// <paramref name="until"/>, which should be the (maximum) expiry of the affected tokens.
    /// </summary>
    Task RevokeAsync(string subjectOrJti, DateTimeOffset until, CancellationToken ct = default);
}

/// <summary>
/// SR-L-10: the revocation status of a token could not be determined (for example Redis is unreachable) (the lookup always fails closed, DT-A-13).
/// </summary>
public sealed class TokenRevocationUnavailableException : Exception
{
    public TokenRevocationUnavailableException()
        : base("The token revocation status could not be determined.")
    {
    }

    public TokenRevocationUnavailableException(string message)
        : base(message)
    {
    }

    public TokenRevocationUnavailableException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// SEC M-14 (GAP-B): Shared key and timestamp handling for <see cref="ITokenRevocationService"/> implementations.
/// </summary>
public static class TokenRevocationKeys
{
    /// <summary>
    /// Normalizes a revocation key (subjects/SIDs are case-insensitive; a case collision of two jti values
    /// can only cause over-revocation).
    /// </summary>
    public static string Normalize(string subjectOrJti)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subjectOrJti);
        return subjectOrJti.Trim().ToUpperInvariant();
    }

    private static readonly string[] SubjectClaimTypes =
    {
        "sub",
        ClaimTypes.NameIdentifier,
        "oid",
        "http://schemas.microsoft.com/identity/claims/objectidentifier"
    };

    /// <summary>
    /// Returns the normalized keys to look up for a principal: <c>jti</c>, the user SID and <c>sub</c> (distinct).
    /// </summary>
    public static IReadOnlyList<string> GetLookupKeys(ClaimsPrincipal? principal)
    {
        var keys = new List<string>(3);
        if (principal == null)
        {
            return keys;
        }

        string? jti = principal.FindFirst("jti")?.Value;
        string? sid = principal.GetUserSid()?.Value;
        // Review E-1: the JwtBearer handler maps inbound claims (sub -> NameIdentifier, oid -> objectidentifier URI),
        // the WebSocket validator does not. Accept every spelling so revocation behaves identically on both paths.
        var subjects = new List<string>(4);
        foreach (var claimType in SubjectClaimTypes)
        {
            foreach (var claim in principal.FindAll(claimType))
            {
                if (!string.IsNullOrWhiteSpace(claim.Value))
                {
                    subjects.Add(claim.Value);
                }
            }
        }

        AddKey(keys, jti);
        AddKey(keys, sid);
        foreach (var subject in subjects)
        {
            AddKey(keys, subject);
        }

        // Review E-8: a revocation by a non-GatewayAdmin administrator writes the non-admin key: it matches every token of the subject
        // except a GatewayAdmin token (only a GatewayAdmin can lock out a GatewayAdmin).
        if (!Autheris.Domain.Security.GatewayAdminPolicy.IsGatewayAdmin(principal))
        {
            foreach (var value in new[] { jti, sid }.Concat(subjects))
            {
                if (!string.IsNullOrWhiteSpace(value))
                {
                    AddKey(keys, NonAdminScoped(value));
                }
            }
        }

        return keys;
    }

    /// <summary>The prefix of a non-admin scoped revocation key.</summary>
    public const string NonAdminPrefix = "NONADMIN|";

    /// <summary>Review E-8: revocation key that applies to every token of the subject except a GatewayAdmin token.</summary>
    public static string NonAdminScoped(string subjectOrJti)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subjectOrJti);
        return Normalize(NonAdminPrefix + subjectOrJti.Trim());
    }

    /// <summary>
    /// Reads the <c>iat</c> claim (Unix seconds).
    /// </summary>
    public static DateTimeOffset? GetIssuedAt(ClaimsPrincipal? principal)
    {
        var iat = principal?.FindFirst("iat")?.Value;
        if (!string.IsNullOrWhiteSpace(iat) &&
            long.TryParse(iat, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds) &&
            seconds >= DateTimeOffset.MinValue.ToUnixTimeSeconds() &&
            seconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds())
        {
            return DateTimeOffset.FromUnixTimeSeconds(seconds);
        }

        return null;
    }

    /// <summary>
    /// A token is covered by a revocation entry if it was issued at or before the revocation time
    /// (or if its issue time is unknown).
    /// </summary>
    public static bool IsCovered(DateTimeOffset? issuedAt, DateTimeOffset revokedAt)
        => issuedAt is not { } iat || iat <= revokedAt;

    private static void AddKey(List<string> keys, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var normalized = Normalize(value);
        if (!keys.Contains(normalized))
        {
            keys.Add(normalized);
        }
    }
}
