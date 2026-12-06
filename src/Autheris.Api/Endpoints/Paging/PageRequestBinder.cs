namespace Autheris.Api.Endpoints.Paging;

using System;
using System.Globalization;
using Autheris.Api.Errors;
using Autheris.Application.Common.Paging;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Binds the one paging convention of list routes from the query string: <c>cursor</c> and <c>limit</c>. Any legacy or
/// unknown paging name, any repeated value and any <c>limit</c> outside <c>1..Max</c> is a 400 <c>INVALID_QUERY</c>.
/// Out-of-range values are rejected, never clamped, and no rejected value is echoed.
/// </summary>
internal static class PageRequestBinder
{
    private const string CursorName = "cursor";
    private const string LimitName = "limit";

    internal static readonly string[] LegacyNames =
    [
        "pageSize", "page_size", "page", "offset", "after", "first", "skip", "top", "$top", "$skip",
    ];

    public static bool TryBind(
        HttpRequest request,
        PagingLimits limits,
        out PageRequest page,
        out IResult? problem,
        params string[] retiredNames)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(limits);

        page = default;
        var context = request.HttpContext;
        var query = request.Query;

        // One pass over the keys, case-insensitive like the request query itself, so a retired name or a repeated
        // value can never slip past under another spelling.
        string? cursor = null;
        string? rawLimit = null;
        var cursorSeen = false;
        var limitSeen = false;
        foreach (var key in query.Keys)
        {
            // A retired or legacy name wins over the known branches, whatever its spelling.
            var legacy = FindName(LegacyNames, key);
            if (legacy is not null)
            {
                problem = Reject(context, $"The paging parameter '{legacy}' is not supported. Use 'cursor' and 'limit'.");
                return false;
            }

            var retired = FindName(retiredNames, key);
            if (retired is not null)
            {
                problem = Reject(context, $"The query parameter '{retired}' is not supported.");
                return false;
            }

            var values = query[key];
            if (string.Equals(key, CursorName, StringComparison.OrdinalIgnoreCase))
            {
                if (cursorSeen || values.Count != 1)
                {
                    problem = Reject(context, "The query parameter 'cursor' must be given at most once.");
                    return false;
                }

                cursorSeen = true;
                cursor = values[0] ?? string.Empty;
                continue;
            }

            if (string.Equals(key, LimitName, StringComparison.OrdinalIgnoreCase))
            {
                if (limitSeen || values.Count != 1)
                {
                    problem = Reject(context, "The query parameter 'limit' must be given at most once.");
                    return false;
                }

                limitSeen = true;
                rawLimit = values[0];
                continue;
            }
        }

        var limit = limits.Default;
        if (limitSeen &&
            (!int.TryParse(rawLimit, NumberStyles.None, CultureInfo.InvariantCulture, out limit) || limit < 1 || limit > limits.Max))
        {
            problem = Reject(context, $"The query parameter 'limit' must be an integer between 1 and {limits.Max}.");
            return false;
        }

        page = new PageRequest(cursor, limit);
        problem = null;
        return true;
    }

    /// <summary>Returns the canonical spelling of the matching fixed name, never the caller's spelling.</summary>
    private static string? FindName(string[] names, string key)
    {
        foreach (var name in names)
        {
            if (string.Equals(name, key, StringComparison.OrdinalIgnoreCase))
            {
                return name;
            }
        }

        return null;
    }

    private static IResult Reject(HttpContext context, string detail) =>
        ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, detail, context);
}
