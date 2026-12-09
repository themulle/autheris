namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using Autheris.Api.Errors;
using Autheris.Application.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>Marks a route that honours an optional <c>If-Match</c> header on its write.</summary>
internal sealed class IfMatchMetadata
{
    internal static readonly IfMatchMetadata Instance = new();
}

/// <summary>
/// Reads an <c>If-Match</c> header into a list of strong entity tags. The write compares the list inside the service, on the same
/// snapshot the commit compares and sets, so the check and the write are one decision. Weak tags are accepted and compared as strong.
/// </summary>
internal static class IfMatchPrecondition
{
    internal const int MaxHeaderLength = 2048;
    internal const int MaxTagCount = 16;
    internal const int MaxTagLength = 128;

    internal static string ToETag(string hash) => string.Concat("\"", hash, "\"");

    /// <summary>
    /// Header absent: ok with a null list (unconditional). <c>*</c>: ok with the wildcard. Otherwise a comma list of entity tags.
    /// Anything malformed gives 412; an absent header with <paramref name="required"/> gives 428.
    /// </summary>
    internal static bool TryRead(HttpContext context, bool required, out IReadOnlyList<string>? expected, out IResult? error)
    {
        expected = null;
        error = null;
        var values = context.Request.Headers.IfMatch;
        if (values.Count == 0)
        {
            if (!required)
            {
                return true;
            }

            error = ApiProblems.Problem(
                StatusCodes.Status428PreconditionRequired,
                ApiErrorCodes.PreconditionRequired,
                "An If-Match header is required for this operation.",
                context,
                title: "Precondition Required");
            return false;
        }

        var raw = values.Count == 1 ? values[0] ?? string.Empty : string.Join(',', values.ToArray());
        if (raw.Length > MaxHeaderLength || !TryParse(raw, out var tags))
        {
            error = Failed(context);
            return false;
        }

        expected = tags;
        return true;
    }

    /// <summary>
    /// Reads the header for a write whose authorization runs in the service. A malformed header is not answered here: it becomes a list
    /// that never matches, so the service answers 412 only after its authorization and the precondition never reveals whether the
    /// resource exists.
    /// </summary>
    internal static IReadOnlyList<string>? ReadDeferred(HttpContext context) =>
        TryRead(context, required: false, out var expected, out _) ? expected : NeverMatches;

    /// <summary>A precondition list that matches no entity tag (an entity tag is never empty).</summary>
    internal static readonly IReadOnlyList<string> NeverMatches = [string.Empty];

    internal static IResult Failed(HttpContext? context) =>
        ApiProblems.Problem(
            StatusCodes.Status412PreconditionFailed,
            ApiErrorCodes.PreconditionFailed,
            "The resource was changed in the meantime.",
            context,
            title: "Precondition Failed");

    internal static TBuilder WithIfMatch<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.WithMetadata(IfMatchMetadata.Instance);
    }

    private static bool TryParse(string raw, out IReadOnlyList<string> tags)
    {
        tags = [];
        var trimmed = raw.Trim();
        if (trimmed == EntityTagMatch.Any)
        {
            tags = [EntityTagMatch.Any];
            return true;
        }

        var parts = trimmed.Split(',');
        if (parts.Length > MaxTagCount)
        {
            return false;
        }

        var list = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            var tag = part.Trim();
            if (tag.StartsWith("W/", StringComparison.Ordinal))
            {
                tag = tag[2..];
            }

            if (tag.Length < 3 || tag[0] != '"' || tag[^1] != '"')
            {
                return false;
            }

            var tagValue = tag.AsSpan(1, tag.Length - 2);
            if (tagValue.Length > MaxTagLength)
            {
                return false;
            }

            foreach (var c in tagValue)
            {
                if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-'))
                {
                    return false;
                }
            }

            list.Add(tagValue.ToString());
        }

        tags = list;
        return true;
    }
}
