namespace Autheris.Api.Endpoints;

using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Linq;
using System.Reflection;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using HttpJsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;

/// <summary>Marks a route that honours the optional <c>Idempotency-Key</c> header.</summary>
internal sealed class IdempotencyKeyMetadata
{
    internal static readonly IdempotencyKeyMetadata Instance = new();
}

/// <summary>
/// Optional <c>Idempotency-Key</c> for a creating or applying POST. Keys are scoped per method, route and caller; a duplicate that is
/// still running answers 409, a finished duplicate replays the stored 2xx response, and any other outcome releases the key so a retry can run.
/// The key is stored through <see cref="IIdempotencyStore"/>; the Redis implementation relies on its TTL for expiry, the in-memory one is bounded.
/// </summary>
internal sealed class IdempotencyKeyEndpointFilter : IEndpointFilter
{
    private const int BufferThresholdBytes = 30 * 1024;
    private const long FallbackBodyLimitBytes = 2 * 1024 * 1024;
    private static readonly ConcurrentDictionary<Type, PropertyInfo?> LocationProperties = new();

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        var context = invocation.HttpContext;
        if (!context.Request.Headers.ContainsKey(IdempotentResponses.HeaderName))
        {
            return await next(invocation).ConfigureAwait(false);
        }

        // An invalid dryRun value is refused before a key is reserved; a dry run is never stored or replayed.
        if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
        {
            return dryRunError;
        }

        if (dryRun)
        {
            return await next(invocation).ConfigureAwait(false);
        }

        if (!IdempotentResponses.TryReadKey(context, required: true, out var key, out var keyError))
        {
            return keyError;
        }

        if (!TryResolveScope(context, out var callerScope))
        {
            return ApiProblems.Forbidden(detail: "A resolved caller is required for an Idempotency-Key.", httpContext: context);
        }

        var store = context.RequestServices.GetService<IIdempotencyStore>();
        if (store is null)
        {
            return ApiProblems.ServiceUnavailable(httpContext: context);
        }

        string requestHash;
        try
        {
            requestHash = await ComputeRequestHashAsync(context).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is BadHttpRequestException { StatusCode: StatusCodes.Status413PayloadTooLarge } or System.IO.IOException)
        {
            return ApiProblems.PayloadTooLarge("The request body is too large.", context);
        }

        var storeKey = BuildStoreKey(context.Request.Method, context.Request.Path.Value, callerScope, key!);
        var inFlight = new StoredIdempotentApiResponse(requestHash, 0, string.Empty, string.Empty, null);
        bool reserved;
        try
        {
            reserved = await store.SetIfNotExistsAsync(storeKey, inFlight, IdempotentResponses.ReservationTtl, context.RequestAborted).ConfigureAwait(false);
        }
        catch (IdempotencyStoreCapacityException)
        {
            return ApiProblems.TooManyRequests(ApiErrorCodes.TooManyRequests, "Too many idempotent requests are pending. Retry later.", context, retryAfterSeconds: 60);
        }

        if (!reserved)
        {
            var existing = await store.GetAsync<StoredIdempotentApiResponse>(storeKey, context.RequestAborted).ConfigureAwait(false);
            return existing is null
                ? ApiProblems.Conflict(ApiErrorCodes.Conflict, "A request with this Idempotency-Key is still in progress.", context)
                : IdempotentResponses.ResolveExisting(context, existing, requestHash);
        }

        // The tokens of the answer are stored with it: a replay may go to an agent token, whose answers are filtered.
        using var mintedValues = Autheris.Application.Security.GatewayMintedValues.BeginIfNone();
        object? result;
        try
        {
            result = await next(invocation).ConfigureAwait(false);
        }
        catch
        {
            await ReleaseAsync(store, storeKey).ConfigureAwait(false);
            throw;
        }

        if (!TryCapture(context, result, out var entry))
        {
            await ReleaseAsync(store, storeKey).ConfigureAwait(false);
            return result;
        }

        try
        {
            await store.SetAsync(storeKey, entry! with { RequestBodyHash = requestHash }, IdempotentResponses.Ttl, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await ReleaseAsync(store, storeKey).ConfigureAwait(false);
        }

        return result;
    }

    /// <summary>
    /// Runs after authorization. Enables request buffering only for a marked route that carries the header, after applying the route's
    /// body limit, so the body can be hashed by the filter and read again by the handler.
    /// </summary>
    internal static Task EnableRequestBufferingAsync(HttpContext context, RequestDelegate next)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<IdempotencyKeyMetadata>() is null ||
            !context.Request.Headers.ContainsKey(IdempotentResponses.HeaderName))
        {
            return next(context);
        }

        var limit = ResolveBodyLimit(context);
        try
        {
            context.Request.ApplyMaxRequestBodySize(limit);
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return ApiProblems.PayloadTooLarge("The request body is too large.", context).ExecuteAsync(context);
        }

        context.Request.EnableBuffering(BufferThresholdBytes, limit);
        return next(context);
    }

    internal static string BuildStoreKey(string method, string? path, string callerScope, string key)
    {
        var material = string.Concat(method, "\n", (path ?? string.Empty).ToLowerInvariant(), "\n", callerScope, "\n", key);
        return "idem:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
    }

    private static bool TryResolveScope(HttpContext context, out string callerScope)
    {
        callerScope = string.Empty;
        SecurityPrincipalContext security;
        try
        {
            security = context.GetSecurityContext();
        }
        catch (Exception ex) when (ex is SecurityException or InvalidOperationException or ArgumentException)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(security.UserSid.Value))
        {
            callerScope = "sid:" + security.UserSid.Value;
        }
        else if (ExternalApiPermissions.GetClientId(context.User) is { Length: > 0 } clientId)
        {
            callerScope = "client:" + clientId;
        }
        else
        {
            return false;
        }
        return true;
    }

    private static long ResolveBodyLimit(HttpContext context)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<IRequestSizeLimitMetadata>()?.MaxRequestBodySize is long route)
        {
            return route;
        }

        return context.Features.Get<IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize ?? FallbackBodyLimitBytes;
    }

    private static async Task<string> ComputeRequestHashAsync(HttpContext context)
    {
        var request = context.Request;
        var limit = ResolveBodyLimit(context);
        if (request.ContentLength is long declared && declared > limit)
        {
            throw new BadHttpRequestException("Request body is too large.", StatusCodes.Status413PayloadTooLarge);
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var head = string.Concat(request.Method, "\n", request.Path.Value, "\n", SortedQuery(request), "\n");
        hash.AppendData(Encoding.UTF8.GetBytes(head));

        if (!request.Body.CanSeek)
        {
            // Normally the buffering middleware has run; this keeps a bare pipeline correct as long as nothing consumed the body yet.
            request.EnableBuffering(BufferThresholdBytes, limit);
        }

        request.Body.Position = 0;
        var buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            long total = 0;
            int read;
            while ((read = await request.Body.ReadAsync(buffer.AsMemory(), context.RequestAborted).ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > limit)
                {
                    throw new BadHttpRequestException("Request body is too large.", StatusCodes.Status413PayloadTooLarge);
                }

                hash.AppendData(buffer.AsSpan(0, read));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            request.Body.Position = 0;
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private static string SortedQuery(HttpRequest request)
    {
        if (request.Query.Count == 0)
        {
            return string.Empty;
        }

        return string.Join(
            '&',
            request.Query
                .SelectMany(pair => pair.Value.Select(value => string.Concat(pair.Key, "=", value)))
                .Order(StringComparer.Ordinal));
    }

    private static bool TryCapture(HttpContext context, object? result, out StoredIdempotentApiResponse? entry)
    {
        entry = null;
        if (context.Response.HasStarted)
        {
            return false;
        }

        // Supported results: value results (Ok, Created, Accepted, Json), content results, and status-only results (NoContent).
        // A null status on a result means the framework default of 200. Everything else (files, streams, redirects) is not stored.
        int status;
        object? value = null;
        string? rawContent = null;
        var contentType = "application/json";
        switch (result)
        {
            case null:
                return false;
            case Microsoft.AspNetCore.Http.HttpResults.ContentHttpResult content:
                status = content.StatusCode ?? StatusCodes.Status200OK;
                rawContent = content.ResponseContent ?? string.Empty;
                contentType = content.ContentType ?? "text/plain; charset=utf-8";
                break;
            case IResult http:
                if (http is not IStatusCodeHttpResult statusResult)
                {
                    return false;
                }

                status = statusResult.StatusCode ?? StatusCodes.Status200OK;
                if (http is IValueHttpResult valued)
                {
                    value = valued.Value;
                }

                break;
            default:
                status = StatusCodes.Status200OK;
                value = result;
                break;
        }

        if (status is < 200 or > 299)
        {
            return false;
        }

        var json = rawContent ?? string.Empty;
        if (value is not null)
        {
            var options = context.RequestServices.GetService<IOptions<HttpJsonOptions>>()?.Value.SerializerOptions;
            try
            {
                json = JsonSerializer.Serialize(value, value.GetType(), options ?? JsonSerializerOptions.Web);
            }
            catch (Exception ex) when (ex is NotSupportedException or JsonException)
            {
                return false;
            }
        }

        if (Encoding.UTF8.GetByteCount(json) > IdempotentResponses.MaxStoredBodyBytes)
        {
            return false;
        }

        var eTag = context.Response.Headers.ETag.ToString();
        var location = context.Response.Headers.Location.ToString();
        if (location.Length == 0 && result is not null)
        {
            location = LocationProperties
                .GetOrAdd(result.GetType(), static t => t.GetProperty("Location", BindingFlags.Public | BindingFlags.Instance) is { PropertyType: var pt } p && pt == typeof(string) ? p : null)
                ?.GetValue(result) as string ?? string.Empty;
        }

        entry = new StoredIdempotentApiResponse(
            string.Empty,
            status,
            contentType,
            json,
            eTag.Length == 0 ? null : eTag,
            location.Length == 0 ? null : location)
        {
            MintedTokens = Autheris.Application.Security.GatewayMintedValues.TokensIn(json) is { Count: > 0 } minted ? minted : null,
        };
        return true;
    }

    private static async Task ReleaseAsync(IIdempotencyStore store, string storeKey)
    {
        try
        {
            await store.RemoveAsync(storeKey, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best effort: the reservation expires on its own.
        }
    }
}

internal static class IdempotencyKeyEndpointExtensions
{
    internal static TBuilder WithIdempotencyKey<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.WithMetadata(IdempotencyKeyMetadata.Instance);
        return builder.AddEndpointFilter<TBuilder, IdempotencyKeyEndpointFilter>();
    }
}
