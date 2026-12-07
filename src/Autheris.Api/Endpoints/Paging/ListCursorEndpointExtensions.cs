namespace Autheris.Api.Endpoints.Paging;

using System;
using System.Collections.Generic;
using Autheris.Api.Errors;
using Autheris.Application.Common.Paging;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

/// <summary>Builds the cursor binding of a request and wraps or unwraps list cursors with the signed codec.</summary>
internal static class ListCursorEndpointExtensions
{
    private const string InvalidCursorDetail = "The cursor is invalid.";

    /// <summary>
    /// Builds the binding of <paramref name="routeId"/> from the authenticated security context (tenant and caller are never
    /// taken from the request) and from the full non-paging query plus the route values. An empty tenant or caller
    /// is refused before any cursor work.
    /// </summary>
    public static bool TryCreateBinding(
        this HttpContext context,
        string routeId,
        out ListCursorBinding binding,
        out IResult? problem)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentException.ThrowIfNullOrEmpty(routeId);

        binding = null!;
        string? boundTenant;
        try
        {
            boundTenant = EndpointSecurity.GetSecurityContext(context).ResolvedTenant?.Value;
        }
        catch (UnauthorizedAccessException)
        {
            problem = ApiProblems.Unauthorized(detail: "An authenticated caller identity is required.", httpContext: context);
            return false;
        }

        var caller = EndpointSecurity.GetCallerIdentity(context);
        if (string.IsNullOrWhiteSpace(caller))
        {
            problem = ApiProblems.Unauthorized(detail: "An authenticated caller identity is required.", httpContext: context);
            return false;
        }

        if (string.IsNullOrWhiteSpace(boundTenant))
        {
            problem = ApiProblems.Forbidden(ApiErrorCodes.TenantUnresolved, "A valid boundTenant context is required.", context);
            return false;
        }

        binding = new ListCursorBinding(boundTenant, caller, routeId, ComputeFilterHash(context));
        problem = null;
        return true;
    }

    /// <summary>Verifies an incoming cursor and returns its inner position; one uniform 400 for every failure.</summary>
    public static bool TryUnwrapCursor(
        this HttpContext context,
        string? cursor,
        ListCursorBinding binding,
        out string? position,
        out IResult? problem)
    {
        position = null;
        problem = null;
        if (cursor is null)
        {
            return true;
        }

        var codec = context.RequestServices.GetRequiredService<IListCursorCodec>();
        if (codec.TryDecode(cursor, binding, out var decoded))
        {
            position = decoded;
            return true;
        }

        problem = ApiProblems.BadRequest(ApiErrorCodes.InvalidCursor, InvalidCursorDetail, context);
        return false;
    }

    /// <summary>Wraps the inner continuation position of a store into a signed cursor, or returns <see langword="null"/> at the end.</summary>
    public static string? WrapNextCursor(this HttpContext context, string? position, ListCursorBinding binding)
    {
        if (string.IsNullOrEmpty(position))
        {
            return null;
        }

        return context.RequestServices.GetRequiredService<IListCursorCodec>().Encode(position, binding);
    }

    private static string ComputeFilterHash(HttpContext context)
    {
        var pairs = new List<KeyValuePair<string, string?>>();
        foreach (var (key, values) in context.Request.Query)
        {
            foreach (var value in values)
            {
                pairs.Add(new KeyValuePair<string, string?>(key, value));
            }
        }

        foreach (var (key, value) in context.Request.RouteValues)
        {
            pairs.Add(new KeyValuePair<string, string?>("@" + key, Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)));
        }

        return ListCursorBinding.ComputeFilterHash(pairs);
    }
}
