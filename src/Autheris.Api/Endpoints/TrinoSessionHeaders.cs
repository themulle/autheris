namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Reads the session headers of a Trino client and writes the headers that change its session. The client carries its prepared statements
/// in every request, so the gateway keeps no session. The headers are read strictly: a malformed or too large one refuses the request.
/// </summary>
internal static class TrinoSessionHeaders
{
    /// <summary>Most prepared statements a client may carry.</summary>
    internal const int MaxPreparedStatements = 64;

    /// <summary>
    /// Most characters of all encoded prepared statements. The web server accepts 32 KB for all headers of a request and answers a larger
    /// request itself, without a Trino error; the other half is left to the login token and the remaining headers.
    /// </summary>
    internal const int MaxPreparedStatementsLength = 16 * 1024;

    private const int MaxNameLength = 256;
    private const string PreparedStatementHeader = "X-Trino-Prepared-Statement";

    public static TrinoSession ReadSession(HttpContext context) => new(
        Single(context, "X-Trino-Catalog"),
        Single(context, "X-Trino-Schema"),
        context.User.Identity?.Name is { Length: > 0 } name ? name : null,
        Source(context));

    /// <summary>The prepared statements of the request by name.</summary>
    /// <exception cref="TrinoStatementException">A header is malformed, repeated for one name or above the limits.</exception>
    public static IReadOnlyDictionary<string, string> ReadPreparedStatements(HttpContext context)
    {
        var statements = new Dictionary<string, string>(StringComparer.Ordinal);
        var length = 0;
        foreach (var header in context.Request.Headers[PreparedStatementHeader])
        {
            foreach (var entry in (header ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                length += entry.Length;
                var at = entry.IndexOf('=', StringComparison.Ordinal);
                if (length > MaxPreparedStatementsLength || statements.Count == MaxPreparedStatements)
                {
                    throw TooLarge();
                }

                if (at <= 0 || Decode(entry[..at]) is not { Length: > 0 and <= MaxNameLength } name || Decode(entry[(at + 1)..]) is not { Length: > 0 } sql ||
                    !statements.TryAdd(name, sql))
                {
                    throw new TrinoStatementException("INVALID_ARGUMENTS", $"The header {PreparedStatementHeader} is malformed.");
                }
            }
        }

        return statements;
    }

    /// <summary>Checks that the client can send the session change back, and returns the response headers that announce it.</summary>
    /// <exception cref="TrinoStatementException">The change does not fit into the headers of the next request.</exception>
    public static List<KeyValuePair<string, string>> Announce(TrinoSessionUpdate update, IReadOnlyDictionary<string, string> prepared)
    {
        var headers = new List<KeyValuePair<string, string>>();
        if (update.AddedPrepare is { } added)
        {
            if (added.Name.Length > MaxNameLength || (prepared.Count >= MaxPreparedStatements && !prepared.ContainsKey(added.Name)) ||
                prepared.Where(p => p.Key != added.Name).Append(new(added.Name, added.Sql)).Sum(static p => Entry(p.Key, p.Value).Length) > MaxPreparedStatementsLength)
            {
                throw TooLarge();
            }

            headers.Add(new("X-Trino-Added-Prepare", Entry(added.Name, added.Sql)));
        }

        if (update.DeallocatedPrepare is { } removed)
        {
            headers.Add(new("X-Trino-Deallocated-Prepare", WebUtility.UrlEncode(removed)));
        }

        AddName(headers, "X-Trino-Set-Catalog", update.SetCatalog);
        AddName(headers, "X-Trino-Set-Schema", update.SetSchema);
        return headers;
    }

    private static void AddName(List<KeyValuePair<string, string>> headers, string header, string? name)
    {
        if (name is null)
        {
            return;
        }

        // clients read these headers without decoding, so a name that is no plain header text cannot be selected
        if (name.Length > MaxNameLength || !name.All(static c => c is > ' ' and < '\u007f'))
        {
            throw new TrinoStatementException("NOT_SUPPORTED", "A catalog or schema name with spaces or non-ASCII characters cannot be selected with USE.");
        }

        headers.Add(new(header, name));
    }

    private static TrinoStatementException TooLarge() => new(
        "INVALID_ARGUMENTS",
        string.Create(CultureInfo.InvariantCulture, $"The prepared statements of the session exceed {MaxPreparedStatements} statements or {MaxPreparedStatementsLength} encoded characters. Use EXECUTE IMMEDIATE."));

    private static string Entry(string name, string sql) => WebUtility.UrlEncode(name) + "=" + WebUtility.UrlEncode(sql);

    /// <summary>Strict form decoding: only well-formed percent escapes of valid UTF-8, <c>+</c> as space and plain ASCII; null otherwise.</summary>
    private static string? Decode(string text)
    {
        var bytes = new byte[text.Length];
        var count = 0;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '%')
            {
                if (i + 2 >= text.Length || !byte.TryParse(text.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out bytes[count]))
                {
                    return null;
                }

                count++;
                i += 2;
            }
            else if (c is > ' ' and < '\u007f')
            {
                bytes[count++] = c == '+' ? (byte)' ' : (byte)c;
            }
            else
            {
                return null;
            }
        }

        try
        {
            var decoded = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes, 0, count);
            return decoded.Contains('\0', StringComparison.Ordinal) ? null : decoded;
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    private static string? Single(HttpContext context, string header) =>
        context.Request.Headers[header].ToString().Trim() is { Length: > 0 } value ? value : null;

    /// <summary>The client name for the audit: printable, one line, bounded.</summary>
    private static string? Source(HttpContext context)
    {
        if (Single(context, "X-Trino-Source") is not { } source)
        {
            return null;
        }

        var clean = new string([.. source.Where(static c => !char.IsControl(c)).Take(TrinoSession.MaxSourceLength)]);
        return clean.Length == 0 ? null : clean;
    }
}
