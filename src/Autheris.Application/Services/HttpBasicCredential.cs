namespace Autheris.Application.Services;

using System;
using System.Security;
using System.Text;

/// <summary>
/// Builds the RFC 7617 Basic credential of a declarative HTTP table (<see cref="Autheris.Domain.Model.HttpAuthMode.Basic"/>).
/// The user comes from the descriptor, or from the secret when it has the form <c>user:password</c>. Failures carry fixed messages
/// only: the secret, the pair and the encoded value never appear in an exception or a log entry (SEC-1924-3).
/// </summary>
public static class HttpBasicCredential
{
    /// <summary>Maximum length of a Basic user name.</summary>
    public const int MaxUsernameLength = 256;

    /// <summary>Whether <paramref name="username"/> is usable as a Basic user: not empty, no colon, no control character, bounded.</summary>
    public static bool IsValidUsername(string? username)
    {
        if (string.IsNullOrEmpty(username) || username.Length > MaxUsernameLength)
        {
            return false;
        }

        foreach (var c in username)
        {
            if (c == ':' || char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Returns <c>base64(utf8(user:password))</c>.</summary>
    /// <exception cref="SecurityException">The configured user or the secret is not usable (fixed message, fail-closed).</exception>
    public static string Encode(string? username, string secret)
    {
        ArgumentNullException.ThrowIfNull(secret);

        // A secret file commonly ends with a line break; it is never part of the credential.
        secret = secret.TrimEnd('\r', '\n');
        string pair;
        if (!string.IsNullOrEmpty(username))
        {
            if (!IsValidUsername(username) || secret.Length == 0 || HasControlCharacter(secret))
            {
                throw new SecurityException("The declarative HTTP API Basic credential is not usable (fail-closed).");
            }

            pair = username + ":" + secret;
        }
        else
        {
            var separator = secret.IndexOf(':', StringComparison.Ordinal);
            if (separator <= 0 || !IsValidUsername(secret[..separator]) || HasControlCharacter(secret))
            {
                throw new SecurityException("The declarative HTTP API Basic credential must have the form user:password (fail-closed).");
            }

            pair = secret;
        }

        return Convert.ToBase64String(Encoding.UTF8.GetBytes(pair));
    }

    private static bool HasControlCharacter(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }
}
