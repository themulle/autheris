namespace Autheris.Api.Endpoints.Paging;

using System;
using System.Globalization;
using Autheris.Api.Errors;
using Microsoft.AspNetCore.Http;

/// <summary>Strict parsing of the shared non-paging list parameters: <c>updatedAfter</c> (a time filter) and <c>sinceSeq</c> (a feed checkpoint).</summary>
internal static class ListFilterParsing
{
    /// <summary>Earliest accepted <c>updatedAfter</c>; anything older is a malformed filter, not a wider window.</summary>
    internal static readonly DateTimeOffset EarliestUpdatedAfter = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static readonly string[] Rfc3339Formats =
    [
        "yyyy'-'MM'-'dd'T'HH':'mm':'ss'Z'",
        "yyyy'-'MM'-'dd'T'HH':'mm':'sszzz",
        "yyyy'-'MM'-'dd'T'HH':'mm':'ss.FFFFFFF'Z'",
        "yyyy'-'MM'-'dd'T'HH':'mm':'ss.FFFFFFFzzz",
    ];

    /// <summary>
    /// Parses an RFC 3339 <c>updatedAfter</c> value (with an explicit offset) between 2000-01-01 and one day after <paramref name="now"/>.
    /// A missing value is no filter; anything else that does not parse is a 400 that never echoes the value.
    /// </summary>
    public static bool TryParseUpdatedAfter(
        HttpContext context,
        string? raw,
        DateTimeOffset now,
        out DateTimeOffset? value,
        out IResult? problem)
    {
        value = null;
        problem = null;
        if (raw is null)
        {
            return true;
        }

        if (DateTimeOffset.TryParseExact(raw, Rfc3339Formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
            && parsed >= EarliestUpdatedAfter
            && parsed <= now.AddDays(1))
        {
            value = parsed;
            return true;
        }

        problem = ApiProblems.BadRequest(
            ApiErrorCodes.InvalidQuery,
            "The query parameter 'updatedAfter' must be an RFC 3339 timestamp with an offset, for example 2025-06-15T08:30:00Z.",
            context);
        return false;
    }

    /// <summary>Parses a <c>sinceSeq</c> checkpoint: a non-negative integer; a missing value is 0 and anything else is a 400 without echo.</summary>
    public static bool TryParseSinceSeq(HttpContext context, string? raw, out long value, out IResult? problem)
    {
        value = 0;
        problem = null;
        if (raw is null)
        {
            return true;
        }

        if (long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out value))
        {
            return true;
        }

        value = 0;
        problem = ApiProblems.BadRequest(
            ApiErrorCodes.InvalidQuery,
            "The query parameter 'sinceSeq' must be a non-negative integer.",
            context);
        return false;
    }
}
