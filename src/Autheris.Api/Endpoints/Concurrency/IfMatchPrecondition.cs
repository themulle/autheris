namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using Autheris.Api.Errors;
using Autheris.Application.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// Marks a route whose write requires a precondition (<c>If-Match</c>, or <c>If-None-Match: *</c> for a create): a request with neither header
/// that the route refuses as a failed precondition is answered 428 instead of 412.
/// </summary>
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
    /// <c>If-Match</c>: a comma list of entity tags or <c>*</c>. <c>If-None-Match: *</c> without <c>If-Match</c>: the create-only list
    /// (<see cref="EntityTagMatch.CreateOnly"/>). Neither header: ok with a null list (unconditional) unless <paramref name="required"/>, which
    /// gives 428. Anything malformed, any other <c>If-None-Match</c> value and both headers at once give 412.
    /// </summary>
    internal static bool TryRead(HttpContext context, bool required, out IReadOnlyList<string>? expected, out IResult? error)
    {
        expected = null;
        error = null;
        var values = context.Request.Headers.IfMatch;
        var noneMatch = context.Request.Headers.IfNoneMatch;
        if (values.Count == 0)
        {
            if (noneMatch.Count > 0)
            {
                if (!IsCreateOnly(noneMatch))
                {
                    error = Failed(context);
                    return false;
                }

                expected = EntityTagMatch.CreateOnly;
                return true;
            }

            if (!required)
            {
                return true;
            }

            error = Required(context);
            return false;
        }

        if (noneMatch.Count > 0)
        {
            error = Failed(context);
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
    /// Reads the required precondition of a write whose authorization runs in the service. Nothing is answered here: a malformed header and a
    /// missing one become a list that never matches (or <paramref name="whenMissing"/> for a missing one), so the service refuses only after its
    /// authorization and the precondition never reveals whether the resource exists. <see cref="Failed"/> then tells 428 from 412.
    /// </summary>
    internal static IReadOnlyList<string> ReadDeferred(HttpContext context, IReadOnlyList<string>? whenMissing = null)
    {
        if (TryRead(context, required: true, out var expected, out _))
        {
            return expected!;
        }

        return HasPrecondition(context) ? NeverMatches : whenMissing ?? NeverMatches;
    }

    /// <summary>A precondition list that matches no entity tag (an entity tag is never empty).</summary>
    internal static readonly IReadOnlyList<string> NeverMatches = [string.Empty];

    /// <summary>True when the request carries an <c>If-Match</c> or an <c>If-None-Match</c> header.</summary>
    internal static bool HasPrecondition(HttpContext context) =>
        context.Request.Headers.IfMatch.Count > 0 || context.Request.Headers.IfNoneMatch.Count > 0;

    /// <summary>
    /// The answer to a refused precondition: 412 with one fixed text, or 428 when the route requires a precondition
    /// (<see cref="WithIfMatch{TBuilder}"/>) and the request carried none.
    /// </summary>
    internal static IResult Failed(HttpContext? context)
    {
        if (context is not null && !HasPrecondition(context) && context.GetEndpoint()?.Metadata.GetMetadata<IfMatchMetadata>() is not null)
        {
            return Required(context);
        }

        return ApiProblems.Problem(
            StatusCodes.Status412PreconditionFailed,
            ApiErrorCodes.PreconditionFailed,
            "The resource was changed in the meantime.",
            context,
            title: "Precondition Failed");
    }

    internal static IResult Required(HttpContext? context) =>
        ApiProblems.Problem(
            StatusCodes.Status428PreconditionRequired,
            ApiErrorCodes.PreconditionRequired,
            "An If-Match header (or If-None-Match: * to create) is required for this operation.",
            context,
            title: "Precondition Required");

    private static bool IsCreateOnly(Microsoft.Extensions.Primitives.StringValues values) =>
        values.Count == 1 && string.Equals(values[0]?.Trim(), EntityTagMatch.Any, StringComparison.Ordinal);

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
