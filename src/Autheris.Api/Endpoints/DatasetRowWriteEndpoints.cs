namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Writes;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>Body of a successful REST row write (the GraphQL <c>RowWritePayload</c> shape).</summary>
public sealed record DatasetRowWriteResponse(
    string Dataset,
    string Operation,
    int AffectedRows,
    bool Replayed,
    string IdempotencyKey);

/// <summary>
/// REST row writes on the governed data API: <c>POST /api/v1/data/{domain}/{schema}/{table}</c> (insert, <c>?upsert=true</c> for upsert),
/// <c>PATCH</c> and <c>DELETE /api/v1/data/{domain}/{schema}/{table}/{key}</c> (single-column primary key). The routes only parse the
/// request; every decision (write policy, write grants, columns, row policy, transport allowlist, budgets, idempotency, audit)
/// is made by <see cref="IBoundedRowWriteService"/>, the path of the GraphQL row mutations, with <see cref="AccessTransport.Rest"/>.
/// Mapped only when <c>WebSql:AllowDml</c> and the REST data family are enabled.
/// </summary>
public static class DatasetRowWriteEndpoints
{
    internal const int MaxBodyBytes = 256 * 1024;
    internal const string IdempotencyKeyHeader = "Idempotency-Key";

    private const string InvalidRequestMessage = "The row write request is invalid.";
    private const string InvalidBodyMessage = "The request body must be a JSON object of column names and scalar values.";
    private const string UnsupportedMediaTypeMessage = "The request body must be application/json.";
    private const string TooLargeMessage = "The request body exceeds the maximum size of 256 KiB.";
    private const string InternalErrorMessage = "An internal error occurred while writing the row.";
    private const string GenericDeniedMessage = "Write access to the target dataset is denied.";

    private static readonly JsonDocumentOptions BodyOptions = new() { MaxDepth = 2 };

    // Fixed client text per code; the exception message never reaches the response.
    private static readonly Dictionary<string, (int Status, string Message)> FailureMap = new(StringComparer.Ordinal)
    {
        [BoundedRowWriteErrorCodes.Unauthorized] = (StatusCodes.Status401Unauthorized, "Authentication is required."),
        [BoundedRowWriteErrorCodes.ReadOnlyToken] = (StatusCodes.Status403Forbidden, "Read-only tokens cannot execute writes."),
        [BoundedRowWriteErrorCodes.AccessDenied] = (StatusCodes.Status403Forbidden, GenericDeniedMessage),
        [BoundedRowWriteErrorCodes.TargetNotFound] = (StatusCodes.Status404NotFound, "The requested target was not found."),
        [BoundedRowWriteErrorCodes.TargetNotWritable] = (StatusCodes.Status403Forbidden, "The target table does not allow the requested write operation."),
        [BoundedRowWriteErrorCodes.WritePolicyInvalid] = (StatusCodes.Status400BadRequest, "The table write policy configuration is invalid."),
        [BoundedRowWriteErrorCodes.PrimaryKeyRequired] = (StatusCodes.Status400BadRequest, "Primary key columns are required for this write operation."),
        [BoundedRowWriteErrorCodes.InvalidColumns] = (StatusCodes.Status400BadRequest, "One or more columns are invalid."),
        [BoundedRowWriteErrorCodes.ValidationError] = (StatusCodes.Status400BadRequest, InvalidRequestMessage),
        [BoundedRowWriteErrorCodes.ServerStampedColumnRejected] = (StatusCodes.Status400BadRequest, "A server-stamped column cannot be supplied by the client."),
        [BoundedRowWriteErrorCodes.RequiredRowFilterMissing] = (StatusCodes.Status403Forbidden, "This table requires an active row-level security filter before writes are permitted."),
        [BoundedRowWriteErrorCodes.RowCheckViolation] = (StatusCodes.Status403Forbidden, "The written row does not satisfy the row-level security policy for the caller."),
        [BoundedRowWriteErrorCodes.RowPolicyExpressionNotAllowed] = (StatusCodes.Status403Forbidden, "The row-level security policy cannot be verified for this write."),
        [BoundedRowWriteErrorCodes.DmlWriteConnectionMissing] = (StatusCodes.Status403Forbidden, "The data source does not have a dedicated write connection configured."),
        [BoundedRowWriteErrorCodes.DmlNotSupportedForSource] = (StatusCodes.Status403Forbidden, TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(BoundedRowWriteErrorCodes.DmlNotSupportedForSource)),
        [BoundedRowWriteErrorCodes.IdempotencyKeyRequired] = (StatusCodes.Status400BadRequest, "An Idempotency-Key header (at most 256 characters) is required for this write operation."),
        [BoundedRowWriteErrorCodes.IdempotencyConflict] = (StatusCodes.Status409Conflict, "The idempotency key was already used with a different request payload."),
        [BoundedRowWriteErrorCodes.IdempotencyInProgress] = (StatusCodes.Status409Conflict, "A write with this idempotency key is currently in progress."),
        [BoundedRowWriteErrorCodes.WriteBudgetExhausted] = (StatusCodes.Status429TooManyRequests, "The write rate or row budget has been exceeded. Retry later."),
        [BoundedRowWriteErrorCodes.NotImplemented] = (StatusCodes.Status501NotImplemented, "The write operation is not supported for this data source."),
        [BoundedRowWriteErrorCodes.Unavailable] = (StatusCodes.Status503ServiceUnavailable, "The write service is temporarily unavailable.")
    };

    private static readonly HashSet<string> IntegerTypes = new(StringComparer.Ordinal)
    {
        "tinyint", "smallint", "int", "integer", "bigint", "int2", "int4", "int8", "smallserial", "serial", "bigserial", "long", "short"
    };

    public static IEndpointRouteBuilder MapDatasetRowWriteEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/v1/data/{domain}/{schema}/{table}", HandleInsertAsync)
            .WithName("InsertDatasetRowRest")
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithRequestBodyLimit(MaxBodyBytes)
            .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        app.MapPatch("/api/v1/data/{domain}/{schema}/{table}/{key}", HandleUpdateAsync)
            .WithName("UpdateDatasetRowRest")
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithRequestBodyLimit(MaxBodyBytes)
            .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        app.MapDelete("/api/v1/data/{domain}/{schema}/{table}/{key}", HandleDeleteAsync)
            .WithName("DeleteDatasetRowRest")
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        return app;
    }

    internal static async Task<IResult> HandleInsertAsync(
        string domain,
        string schema,
        string table,
        HttpContext httpContext,
        IBoundedRowWriteService rowWrites,
        IOptions<GatewayOptions> options,
        CancellationToken ct)
    {
        if (!IsEnabled(options))
        {
            return ApiProblems.NotFound(httpContext: httpContext);
        }

        if (!TryReadUpsertFlag(httpContext.Request, out var upsert) || !TryReadIdempotencyKey(httpContext.Request, out var idempotencyKey))
        {
            return ValidationProblem(httpContext);
        }

        var (row, bodyError) = await ReadRowAsync(httpContext, ct).ConfigureAwait(false);
        if (bodyError is not null)
        {
            return bodyError;
        }

        return await ExecuteAsync(
            httpContext,
            domain,
            schema,
            table,
            (principal, tableId, token) => upsert
                ? rowWrites.UpsertRowAsync(principal, tableId, row!, idempotencyKey, AccessTransport.Rest, token)
                : rowWrites.InsertRowAsync(principal, tableId, row!, idempotencyKey, AccessTransport.Rest, token),
            ct).ConfigureAwait(false);
    }

    internal static async Task<IResult> HandleUpdateAsync(
        string domain,
        string schema,
        string table,
        string key,
        HttpContext httpContext,
        IBoundedRowWriteService rowWrites,
        ITableMetadataRepository metadataRepository,
        IOptions<GatewayOptions> options,
        CancellationToken ct)
    {
        if (!IsEnabled(options))
        {
            return ApiProblems.NotFound(httpContext: httpContext);
        }

        if (!TryReadIdempotencyKey(httpContext.Request, out var idempotencyKey))
        {
            return ValidationProblem(httpContext);
        }

        var (patch, bodyError) = await ReadRowAsync(httpContext, ct).ConfigureAwait(false);
        if (bodyError is not null)
        {
            return bodyError;
        }

        return await ExecuteAsync(
            httpContext,
            domain,
            schema,
            table,
            async (principal, tableId, token) =>
            {
                var keyMap = await ResolvePathKeyAsync(metadataRepository, tableId, key, token).ConfigureAwait(false);
                return await rowWrites.UpdateRowByPkAsync(principal, tableId, keyMap, patch!, idempotencyKey, AccessTransport.Rest, token).ConfigureAwait(false);
            },
            ct).ConfigureAwait(false);
    }

    internal static async Task<IResult> HandleDeleteAsync(
        string domain,
        string schema,
        string table,
        string key,
        HttpContext httpContext,
        IBoundedRowWriteService rowWrites,
        ITableMetadataRepository metadataRepository,
        IOptions<GatewayOptions> options,
        CancellationToken ct)
    {
        if (!IsEnabled(options))
        {
            return ApiProblems.NotFound(httpContext: httpContext);
        }

        if (!TryReadIdempotencyKey(httpContext.Request, out var idempotencyKey))
        {
            return ValidationProblem(httpContext);
        }

        return await ExecuteAsync(
            httpContext,
            domain,
            schema,
            table,
            async (principal, tableId, token) =>
            {
                var keyMap = await ResolvePathKeyAsync(metadataRepository, tableId, key, token).ConfigureAwait(false);
                return await rowWrites.DeleteRowByPkAsync(principal, tableId, keyMap, idempotencyKey, AccessTransport.Rest, token).ConfigureAwait(false);
            },
            ct).ConfigureAwait(false);
    }

    private static bool IsEnabled(IOptions<GatewayOptions> options) => options.Value.IsWebSqlDmlAllowed;

    private static async Task<IResult> ExecuteAsync(
        HttpContext httpContext,
        string domain,
        string schema,
        string table,
        Func<System.Security.Claims.ClaimsPrincipal, TableIdentifier, CancellationToken, Task<BoundedRowWriteResult>> write,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(schema) || string.IsNullOrWhiteSpace(table))
        {
            return ValidationProblem(httpContext);
        }

        try
        {
            var tableId = new TableIdentifier(domain, schema, table);
            var result = await write(httpContext.User, tableId, ct).ConfigureAwait(false);
            return Results.Ok(new DatasetRowWriteResponse(
                result.DatasetId,
                result.Operation,
                result.AffectedRows,
                result.Replayed,
                result.IdempotencyKey));
        }
        catch (BoundedRowWriteException ex)
        {
            return MapFailure(httpContext, ex);
        }
        catch (TransportNotAllowedException ex)
        {
            ApiProblems.LogFailure(httpContext, ex, ApiErrorCodes.TransportNotAllowed);
            return ApiProblems.Forbidden(ApiErrorCodes.TransportNotAllowed, "Access to the data source is not allowed over this transport.", httpContext);
        }
        catch (Exception ex) when (ex is GatewaySecurityException or System.Security.SecurityException or UnauthorizedAccessException)
        {
            ApiProblems.LogFailure(httpContext, ex, ApiErrorCodes.AccessDenied);
            return ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, GenericDeniedMessage, httpContext);
        }
        catch (ArgumentException ex)
        {
            ApiProblems.LogFailure(httpContext, ex, BoundedRowWriteErrorCodes.ValidationError);
            return ValidationProblem(httpContext);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            ApiProblems.LogFailure(httpContext, ex, ApiErrorCodes.InternalError);
            return ApiProblems.Problem(StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, InternalErrorMessage, httpContext);
        }
    }

    internal static IResult MapFailure(HttpContext httpContext, BoundedRowWriteException ex)
    {
        var code = ex.Code;
        if (!FailureMap.TryGetValue(code, out var failure))
        {
            code = BoundedRowWriteErrorCodes.AccessDenied;
            failure = FailureMap[code];
        }

        ApiProblems.LogFailure(httpContext, ex, code);
        return failure.Status == StatusCodes.Status429TooManyRequests
            ? ApiProblems.TooManyRequests(code, failure.Message, httpContext, retryAfterSeconds: 60)
            : ApiProblems.Problem(failure.Status, code, failure.Message, httpContext);
    }

    private static IResult ValidationProblem(HttpContext httpContext, string message = InvalidRequestMessage) =>
        ApiProblems.BadRequest(BoundedRowWriteErrorCodes.ValidationError, message, httpContext);

    /// <summary><c>upsert</c>: absent, or exactly once with <c>true</c> or <c>false</c>.</summary>
    internal static bool TryReadUpsertFlag(HttpRequest request, out bool upsert)
    {
        upsert = false;
        var values = request.Query["upsert"];
        return values.Count == 0 || (values.Count == 1 && bool.TryParse(values[0], out upsert));
    }

    /// <summary>
    /// <c>Idempotency-Key</c>: at most one header value. A missing key reaches the service as empty and is refused there with
    /// <c>IDEMPOTENCY_KEY_REQUIRED</c>, exactly as a missing GraphQL argument.
    /// </summary>
    internal static bool TryReadIdempotencyKey(HttpRequest request, out string idempotencyKey)
    {
        var values = request.Headers[IdempotencyKeyHeader];
        idempotencyKey = values.Count == 1 ? values[0] ?? string.Empty : string.Empty;
        return values.Count <= 1;
    }

    private static async Task<(IReadOnlyDictionary<string, object?>? Row, IResult? Error)> ReadRowAsync(HttpContext httpContext, CancellationToken ct)
    {
        // A JSON content type is required: an HTML form or text/plain cross-site request (no CORS preflight) never reaches a write.
        if (!httpContext.Request.HasJsonContentType())
        {
            return (null, ApiProblems.UnsupportedMediaType(UnsupportedMediaTypeMessage, httpContext));
        }

        var (body, error) = await EndpointSecurity.TryReadBodyAsync(httpContext.Request, MaxBodyBytes, TooLargeMessage, ct).ConfigureAwait(false);
        if (error is not null)
        {
            return (null, error);
        }

        return TryParseRow(body!, out var row) ? (row, null) : (null, ValidationProblem(httpContext, InvalidBodyMessage));
    }

    /// <summary>
    /// Parses a row body into the column map of the bounded write service with the value types of the GraphQL <c>RowFieldInput</c>:
    /// string, integer (<see cref="long"/>), other number (<see cref="double"/>), boolean, null. Anything but a flat JSON object of scalars,
    /// and a column named twice (case-insensitive, as the service compares columns), is rejected.
    /// </summary>
    internal static bool TryParseRow(string body, out IReadOnlyDictionary<string, object?> row)
    {
        var map = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        row = map;
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(body, BodyOptions);
        }
        catch (JsonException)
        {
            return false;
        }

        using (document)
        {
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (string.IsNullOrWhiteSpace(property.Name) || !TryConvert(property.Value, out var value) || !map.TryAdd(property.Name.Trim(), value))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool RoundTripsThroughDouble(decimal exact)
    {
        var asDouble = (double)exact;
        return double.IsFinite(asDouble) && (decimal)asDouble == exact;
    }

    private static bool TryConvert(JsonElement element, out object? value)
    {
        value = null;
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                value = element.GetString();
                return true;
            case JsonValueKind.Number when element.TryGetInt64(out var integer):
                value = integer;
                return true;
            case JsonValueKind.Number when IsIntegerLiteral(element):
                // An integer outside the 64-bit range would silently become a rounded double and could address or write a different
                // key or value than the caller sent (the GraphQL Long scalar refuses it as well).
                return false;
            case JsonValueKind.Number when element.TryGetDecimal(out var exact):
                // A decimal literal keeps its full precision up to the decimal range; the database converts it to the column type.
                value = exact;
                return true;
            case JsonValueKind.Number when element.TryGetDecimal(out var exact) && !RoundTripsThroughDouble(exact):
                // A decimal literal that a double cannot hold exactly keeps its full precision; the database converts it to the column type.
                value = exact;
                return true;
            case JsonValueKind.Number when element.TryGetDouble(out var number) && double.IsFinite(number):
                value = number;
                return true;
            case JsonValueKind.True:
                value = true;
                return true;
            case JsonValueKind.False:
                value = false;
                return true;
            case JsonValueKind.Null:
                return true;
            default:
                return false;
        }
    }

    private static bool IsIntegerLiteral(JsonElement element) =>
        element.GetRawText().AsSpan().IndexOfAny('.', 'e', 'E') < 0;

    /// <summary>
    /// Maps the path key onto the single primary key column (integer family as <see cref="long"/>, otherwise text). An unknown, inactive
    /// or foreign table, a missing or composite primary key, and an integer key that does not parse yield an empty key map, so the
    /// service answers with its own codes in its own order (target, write policy, primary key) and the route adds no oracle.
    /// </summary>
    internal static async Task<IReadOnlyDictionary<string, object?>> ResolvePathKeyAsync(
        ITableMetadataRepository metadataRepository,
        TableIdentifier table,
        string rawKey,
        CancellationToken ct)
    {
        var keyMap = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        var metadata = await metadataRepository.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
        if (!CatalogTargetEligibility.IsEligibleTarget(metadata) || string.IsNullOrEmpty(rawKey))
        {
            return keyMap;
        }

        if (TryResolveSingleKey(metadata!, rawKey, out var keyColumn, out var keyValue) == PathKeyResolution.Resolved)
        {
            keyMap[keyColumn!.ColumnName] = keyValue;
        }

        return keyMap;
    }

    /// <summary>
    /// Maps a raw path key onto the declared single primary key column of <paramref name="metadata"/>: the integer family parses as
    /// <see cref="long"/> (<see cref="PathKeyResolution.KeyTypeMismatch"/> when it does not), every other type stays text. A missing or
    /// composite primary key, or one that names no catalogued column, gives <see cref="PathKeyResolution.NoSingleKey"/>.
    /// </summary>
    internal static PathKeyResolution TryResolveSingleKey(TableMetadata metadata, string rawKey, out TableColumn? column, out object? value)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        column = null;
        value = null;
        if (metadata.PrimaryKeyColumns.Count != 1)
        {
            return PathKeyResolution.NoSingleKey;
        }

        var keyColumn = metadata.PrimaryKeyColumns[0];
        column = metadata.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, keyColumn, StringComparison.OrdinalIgnoreCase));
        if (column is null)
        {
            return PathKeyResolution.NoSingleKey;
        }

        if (IsIntegerType(column.DataType))
        {
            if (!long.TryParse(rawKey, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var integerKey))
            {
                return PathKeyResolution.KeyTypeMismatch;
            }

            value = integerKey;
            return PathKeyResolution.Resolved;
        }

        value = rawKey;
        return PathKeyResolution.Resolved;
    }

    private static bool IsIntegerType(string? dataType)
    {
        if (string.IsNullOrWhiteSpace(dataType))
        {
            return false;
        }

        var normalized = dataType.Trim().ToLowerInvariant();
        var paren = normalized.IndexOf('(', StringComparison.Ordinal);
        if (paren >= 0)
        {
            normalized = normalized[..paren].TrimEnd();
        }

        return IntegerTypes.Contains(normalized);
    }
}

/// <summary>Outcome of mapping a path key onto a table's declared single-column primary key.</summary>
internal enum PathKeyResolution
{
    Resolved,
    NoSingleKey,
    KeyTypeMismatch
}
