namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Common.Interfaces;
using Microsoft.AspNetCore.Http;

/// <summary>
/// The shared idempotency primitives: header validation, payload hashing, and storing and replaying a finished response.
/// A stored entry with status 0 is an in-flight reservation.
/// </summary>
internal static class IdempotentResponses
{
    internal const string HeaderName = "Idempotency-Key";
    internal const string ReplayedHeaderName = "Idempotent-Replayed";
    internal const int MaxKeyLength = 256;

    /// <summary>Largest response body that is stored; a bigger result is returned normally and the key is released.</summary>
    internal const int MaxStoredBodyBytes = 256 * 1024;

    internal static readonly TimeSpan Ttl = TimeSpan.FromHours(24);

    /// <summary>
    /// How long an in-flight reservation blocks duplicates. It outlives the longest request timeout, so a running handler is never
    /// executed a second time; a crashed node frees the key when it expires.
    /// </summary>
    internal static readonly TimeSpan ReservationTtl = TimeSpan.FromMinutes(15);

    private static readonly JsonSerializerOptions JsonOptions = Autheris.Api.Serialization.ApiJson.Apply(new(JsonSerializerDefaults.Web));

    /// <summary>Consent flow: the key is required.</summary>
    internal static bool TryExtractKey(HttpContext context, out string key, out IResult? error)
    {
        var ok = TryReadKey(context, required: true, out var read, out error);
        key = read ?? string.Empty;
        return ok;
    }

    /// <summary>
    /// Validates the <c>Idempotency-Key</c> header before any store access: one value, trimmed length 1..256, characters
    /// <c>[A-Za-z0-9._:~=+/-]</c> only. An absent header is valid when <paramref name="required"/> is false and yields a null key.
    /// </summary>
    internal static bool TryReadKey(HttpContext context, bool required, out string? key, out IResult? error)
    {
        key = null;
        error = null;
        if (!context.Request.Headers.TryGetValue(HeaderName, out var values) || values.Count == 0)
        {
            if (!required)
            {
                return true;
            }

            error = KeyRequired(context, "An Idempotency-Key header is required for this operation.");
            return false;
        }

        if (values.Count > 1)
        {
            error = ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Exactly one Idempotency-Key header value is allowed.", context);
            return false;
        }

        var raw = values.ToString().Trim();
        if (raw.Length is 0 or > MaxKeyLength || !AllKeyChars(raw))
        {
            error = KeyRequired(context, "Idempotency-Key must be 1 to 256 characters of letters, digits and . _ : ~ = + / -.");
            return false;
        }

        key = raw;
        return true;
    }

    internal static string ComputeBodyHash<T>(T payload)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    internal static async Task<(bool Hit, IResult? ReplayResult)> TryReplayAsync(
        HttpContext context,
        IIdempotencyStore? store,
        string scopedKey,
        string bodyHash,
        CancellationToken ct)
    {
        if (store is null)
        {
            return (false, null);
        }

        var existing = await store.GetAsync<StoredIdempotentApiResponse>(scopedKey, ct).ConfigureAwait(false);
        if (existing is null)
        {
            return (false, null);
        }

        return (true, ResolveExisting(context, existing, bodyHash));
    }

    /// <summary>The answer for a key that already exists: 422 for another payload, 409 while in flight, otherwise the replay.</summary>
    internal static IResult ResolveExisting(HttpContext context, StoredIdempotentApiResponse existing, string bodyHash)
    {
        if (!string.Equals(existing.RequestBodyHash, bodyHash, StringComparison.Ordinal))
        {
            return ApiProblems.Unprocessable(
                ApiErrorCodes.IdempotencyKeyReused,
                "Idempotency-Key was already used with a different request payload.",
                context);
        }

        if (existing.StatusCode == 0)
        {
            return ApiProblems.Conflict(ApiErrorCodes.Conflict, "A request with this Idempotency-Key is still in progress.", context);
        }

        context.Response.Headers[ReplayedHeaderName] = "true";
        foreach (var token in existing.MintedTokens ?? [])
        {
            Autheris.Application.Security.GatewayMintedValues.Mark(token);
        }

        if (!string.IsNullOrWhiteSpace(existing.ETag))
        {
            context.Response.Headers.ETag = existing.ETag;
        }

        if (!string.IsNullOrWhiteSpace(existing.Location))
        {
            context.Response.Headers.Location = existing.Location;
        }

        return existing.JsonBody.Length == 0
            ? Results.StatusCode(existing.StatusCode)
            : Results.Content(existing.JsonBody, existing.ContentType, Encoding.UTF8, existing.StatusCode);
    }

    internal static async Task StoreAsync<T>(
        IIdempotencyStore? store,
        string scopedKey,
        string bodyHash,
        int statusCode,
        T responsePayload,
        string? eTag,
        CancellationToken ct)
    {
        if (store is null)
        {
            return;
        }

        var json = JsonSerializer.Serialize(responsePayload, JsonOptions);
        var entry = new StoredIdempotentApiResponse(bodyHash, statusCode, "application/json", json, eTag);
        try
        {
            await store.SetIfNotExistsAsync(scopedKey, entry, Ttl, ct).ConfigureAwait(false);
        }
        catch (Autheris.Application.Common.IdempotencyStoreCapacityException)
        {
            // Best effort: a full store only means this response is not replayable.
        }
    }

    private static bool AllKeyChars(ReadOnlySpan<char> value)
    {
        foreach (var c in value)
        {
            if (!IsKeyChar(c))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsKeyChar(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '_' or ':' or '~' or '=' or '+' or '/' or '-';

    private static IResult KeyRequired(HttpContext context, string detail) =>
        ApiProblems.Problem(
            StatusCodes.Status428PreconditionRequired,
            ApiErrorCodes.IdempotencyKeyRequired,
            detail,
            context,
            title: "Precondition Required");
}

internal sealed record StoredIdempotentApiResponse(
    string RequestBodyHash,
    int StatusCode,
    string ContentType,
    string JsonBody,
    string? ETag,
    string? Location = null)
{
    /// <summary>The tokens the gateway minted for the stored body: a replay marks them again, so the output filters leave them unchanged.</summary>
    public IReadOnlyList<string>? MintedTokens { get; init; }
}
