namespace Autheris.Api.Middleware;

using System;
using System.Buffers;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Api.Security;
using Microsoft.AspNetCore.Http;

/// <summary>
/// The one tenant selection rule after authorization: the <c>X-Tenant-ID</c> header of a canonical ClusterAdmin is the only tenant selector.
/// <list type="number">
/// <item>The retired selectors <c>?tenant=</c> and <c>?tenantId=</c> (any spelling) answer 400 <c>INVALID_QUERY</c> on every route except
/// those whose query keys are caller-defined argument names (<see cref="CallerNamedQueryParametersMetadata"/>).</item>
/// <item>On a <see cref="TenantScope.SingleTenant"/> route (<see cref="TenantScopeEndpointExtensions.ResolveTenantScope"/>) a top-level <c>tenantId</c> member of a JSON body answers 400 <c>INVALID_QUERY</c>,
/// and a canonical ClusterAdmin without the tenant header answers 400 <c>INVALID_TENANT_ID</c>.</item>
/// </list>
/// The rejected value is never echoed. The selectors were never honoured; rejecting them makes a stale client fail loudly instead of acting
/// on the server-resolved tenant.
/// </summary>
public sealed class TenantSelectionMiddleware(RequestDelegate next)
{
    /// <summary>Largest JSON body scanned for a <c>tenantId</c> member; a larger body is left to the route's own validation.</summary>
    internal const int MaxBodyScanBytes = 64 * 1024;

    private static readonly string[] RetiredQuerySelectors = ["tenant", "tenantId"];
    private static readonly byte[] TenantIdMember = "tenantId"u8.ToArray();

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var endpoint = context.GetEndpoint();
        if (endpoint is null)
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (endpoint.Metadata.GetMetadata<CallerNamedQueryParametersMetadata>() is null &&
            FindRetiredQuerySelector(context.Request.Query) is { } selector)
        {
            await ApiProblems.BadRequest(
                    ApiErrorCodes.InvalidQuery,
                    $"The query parameter '{selector}' is not supported. A ClusterAdmin selects the tenant with the {SecurityContextFactory.TenantHeaderName} header.",
                    context)
                .ExecuteAsync(context).ConfigureAwait(false);
            return;
        }

        if (TenantScopeEndpointExtensions.ResolveTenantScope(endpoint) == TenantScope.SingleTenant)
        {
            if (await HasTenantIdBodyMemberAsync(context.Request).ConfigureAwait(false))
            {
                await ApiProblems.BadRequest(
                        ApiErrorCodes.InvalidQuery,
                        $"The body member 'tenantId' is not supported. A ClusterAdmin selects the tenant with the {SecurityContextFactory.TenantHeaderName} header.",
                        context)
                    .ExecuteAsync(context).ConfigureAwait(false);
                return;
            }

            if (context.User.Identity?.IsAuthenticated == true &&
                EndpointSecurity.RequireTenantSelectionForClusterAdmin(context) is { } selectionRequired)
            {
                await selectionRequired.ExecuteAsync(context).ConfigureAwait(false);
                return;
            }
        }

        await next(context).ConfigureAwait(false);
    }

    /// <summary>The canonical spelling of a retired tenant selector among the query keys, or null.</summary>
    internal static string? FindRetiredQuerySelector(IQueryCollection query)
    {
        if (query.Count == 0)
        {
            return null;
        }

        foreach (var key in query.Keys)
        {
            foreach (var retired in RetiredQuerySelectors)
            {
                if (string.Equals(key, retired, StringComparison.OrdinalIgnoreCase))
                {
                    return retired;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// True when a JSON request body of at most <see cref="MaxBodyScanBytes"/> bytes is an object with a top-level <c>tenantId</c> member
    /// (any casing). The body stays readable for the route; a malformed body is left to the route.
    /// </summary>
    internal static async Task<bool> HasTenantIdBodyMemberAsync(HttpRequest request)
    {
        if (!(HttpMethods.IsPost(request.Method) || HttpMethods.IsPut(request.Method) || HttpMethods.IsPatch(request.Method)) ||
            !IsJson(request.ContentType) ||
            request.ContentLength is 0 or > MaxBodyScanBytes)
        {
            return false;
        }

        request.EnableBuffering(MaxBodyScanBytes);
        var buffer = ArrayPool<byte>.Shared.Rent(MaxBodyScanBytes + 1);
        try
        {
            var length = 0;
            int read;
            while (length <= MaxBodyScanBytes &&
                   (read = await request.Body.ReadAsync(buffer.AsMemory(length, MaxBodyScanBytes + 1 - length), request.HttpContext.RequestAborted).ConfigureAwait(false)) > 0)
            {
                length += read;
            }

            return length <= MaxBodyScanBytes && HasTopLevelTenantId(buffer.AsSpan(0, length));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            request.Body.Position = 0;
        }
    }

    internal static bool HasTopLevelTenantId(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json, new JsonReaderOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        try
        {
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    return false;
                }

                var isTenantId = reader.TokenType == JsonTokenType.PropertyName && IsTenantIdName(ref reader);

                // Value of the member. A null tenantId selects nothing (clients that serialize every member send it), so only a
                // non-null value is refused; nested objects and arrays are skipped whole.
                reader.Read();
                if (isTenantId && reader.TokenType != JsonTokenType.Null)
                {
                    return true;
                }

                reader.Skip();
            }
        }
        catch (JsonException)
        {
            // Malformed JSON is the route's 400, not a selector.
        }

        return false;
    }

    private static bool IsTenantIdName(ref Utf8JsonReader reader)
    {
        if (reader.HasValueSequence || reader.ValueIsEscaped)
        {
            return string.Equals(reader.GetString(), "tenantId", StringComparison.OrdinalIgnoreCase);
        }

        var name = reader.ValueSpan;
        if (name.Length != TenantIdMember.Length)
        {
            return false;
        }

        for (var i = 0; i < name.Length; i++)
        {
            if ((name[i] | 0x20) != (TenantIdMember[i] | 0x20))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsJson(string? contentType)
    {
        if (string.IsNullOrEmpty(contentType))
        {
            return false;
        }

        var mediaType = contentType.AsSpan();
        var semicolon = mediaType.IndexOf(';');
        if (semicolon >= 0)
        {
            mediaType = mediaType[..semicolon];
        }

        mediaType = mediaType.Trim();
        return mediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase) ||
               mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase);
    }
}
