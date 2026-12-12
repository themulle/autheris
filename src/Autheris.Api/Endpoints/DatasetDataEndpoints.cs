namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Application.Sql.Errors;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>
/// Universal Governed REST Data API Endpoints (/api/v1/data/*).
/// Exposes governed datasets and virtual system entities with high-performance Utf8JsonWriter streaming serialization.
/// </summary>
public static class DatasetDataEndpoints
{
    private const string GenericForbiddenMessage = "The request was rejected by the gateway security policy.";

    /// <summary>The meaning of the first path segment, shared with the OData routes.</summary>
    internal const string DomainSegmentDescription =
        "{domain} is the data-source namespace (the name of the registered data source), not a governance domain and not a catalog container.";

    public static IEndpointRouteBuilder MapDatasetDataEndpoints(this IEndpointRouteBuilder app)
    {
        // Issue #447: every route of this group declares its ingress transport via endpoint metadata.
        var ingress = app.MapGroup("").WithIngressTransport(DataSourceTransportFlags.Rest);
        // 1. GET /api/v1/data/{domain}/{schema}/{table}
        ingress.MapGet("/api/v1/data/{domain}/{schema}/{table}", HandleQueryThreePartAsync)
            .WithName("QueryDatasetThreePart")
            .WithDescription(DomainSegmentDescription)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        // 2. GET /api/v1/data/{domain}/{schema}/{table}/{id}
        ingress.MapGet("/api/v1/data/{domain}/{schema}/{table}/{id}", HandleGetByIdAsync)
            .WithName("GetDatasetRecordById")
            .WithDescription(DomainSegmentDescription)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        // 3. GET /api/v1/data/{datasetId} (e.g. /api/v1/data/sales.dbo.customers)
        ingress.MapGet("/api/v1/data/{datasetId}", HandleQueryDatasetIdAsync)
            .WithName("QueryDatasetByIdentifier")
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        return app;
    }

    internal static async Task HandleQueryThreePartAsync(
        string domain,
        string schema,
        string table,
        HttpContext httpContext,
        IGovernedDataQueryService queryService,
        ILoggerFactory loggerFactory,
        CancellationToken ct,
        string? select = null,
        string? filter = null,
        string? orderBy = null)
    {
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(schema) || string.IsNullOrWhiteSpace(table))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "Domain, schema, and table must be specified.", httpContext.RequestAborted).ConfigureAwait(false);
            return;
        }

        var tableId = new TableIdentifier(domain, schema, table);
        await ExecuteAndStreamQueryAsync(
            tableId,
            select,
            filter,
            orderBy,
            httpContext,
            queryService,
            loggerFactory.CreateLogger(typeof(DatasetDataEndpoints)),
            ct).ConfigureAwait(false);
    }

    internal static async Task HandleQueryDatasetIdAsync(
        string datasetId,
        HttpContext httpContext,
        IGovernedDataQueryService queryService,
        ILoggerFactory loggerFactory,
        CancellationToken ct,
        string? select = null,
        string? filter = null,
        string? orderBy = null)
    {
        if (!Autheris.Domain.Common.DatasetId.TryParse(datasetId, out var tableId))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "Invalid dataset identifier format. Expected domain.schema.table.", httpContext.RequestAborted).ConfigureAwait(false);
            return;
        }

        await ExecuteAndStreamQueryAsync(
            tableId,
            select,
            filter,
            orderBy,
            httpContext,
            queryService,
            loggerFactory.CreateLogger(typeof(DatasetDataEndpoints)),
            ct).ConfigureAwait(false);
    }

    /// <summary>
    /// One record by its declared single-column primary key, the same key resolution as <c>PATCH</c> and <c>DELETE</c> on
    /// <c>{key}</c>: an integer-family key compares as a number, every other key as text. The governed read authorizes first in every
    /// case: a key that cannot match its integer column reads zero rows, and a table without a single-column primary key is refused
    /// with <c>PRIMARY_KEY_REQUIRED</c> only after the zero-row read was allowed, so an unknown or denied table keeps its fixed 403.
    /// </summary>
    internal static async Task HandleGetByIdAsync(
        string domain,
        string schema,
        string table,
        string id,
        HttpContext httpContext,
        IGovernedDataQueryService queryService,
        ITableMetadataRepository metadataRepository,
        ILoggerFactory loggerFactory,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(schema) || string.IsNullOrWhiteSpace(table) || string.IsNullOrWhiteSpace(id))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "Domain, schema, table, and id must be specified.", httpContext.RequestAborted).ConfigureAwait(false);
            return;
        }

        var tableId = new TableIdentifier(domain, schema, table);
        var metadata = await metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
        TableColumn? keyColumn = null;
        object? keyValue = null;
        var resolution = metadata is null
            ? PathKeyResolution.NoSingleKey
            : DatasetRowWriteEndpoints.TryResolveSingleKey(metadata, id, out keyColumn, out keyValue);
        if (resolution == PathKeyResolution.Resolved && !FilterIdentifier.IsMatch(keyColumn!.ColumnName))
        {
            resolution = PathKeyResolution.NoSingleKey;
        }

        string? filter = null;
        if (resolution == PathKeyResolution.Resolved)
        {
            filter = keyValue is long integerKey
                ? string.Create(CultureInfo.InvariantCulture, $"{keyColumn!.ColumnName} eq {integerKey}")
                : $"{keyColumn!.ColumnName} eq '{id.Replace("'", "''", StringComparison.Ordinal)}'";
        }

        await ExecuteAndStreamQueryAsync(
            tableId,
            select: null,
            filter: filter,
            orderBy: null,
            httpContext,
            queryService,
            loggerFactory.CreateLogger(typeof(DatasetDataEndpoints)),
            ct,
            limit: resolution == PathKeyResolution.Resolved ? 1 : 0,
            offset: 0,
            primaryKeyMissing: resolution == PathKeyResolution.NoSingleKey).ConfigureAwait(false);
    }

    /// <summary>A key column the REST filter grammar can name unquoted.</summary>
    private static readonly System.Text.RegularExpressions.Regex FilterIdentifier =
        new("^[A-Za-z_][A-Za-z0-9_]*$", System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.Compiled);

    private const string PrimaryKeyRequiredMessage = "A single-column primary key is required to address a record by key.";

    private static async Task ExecuteAndStreamQueryAsync(
        TableIdentifier tableId,
        string? select,
        string? filter,
        string? orderBy,
        HttpContext httpContext,
        IGovernedDataQueryService queryService,
        ILogger logger,
        CancellationToken ct,
        int? limit = null,
        int? offset = null,
        bool primaryKeyMissing = false)
    {
        var includeCount = false;
        string? after = null;
        if (limit is null || offset is null)
        {
            if (!TryParsePaging(httpContext.Request, out var parsedLimit, out var parsedOffset) ||
                !TryParseCount(httpContext.Request, out includeCount) ||
                !TryParseAfter(httpContext.Request, out after))
            {
                await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidQuery, InvalidQueryMessage, httpContext.RequestAborted).ConfigureAwait(false);
                return;
            }

            limit = parsedLimit;
            offset = parsedOffset;
        }

        var tenant = EndpointSecurity.GetRequestTenant(httpContext);
        var clientIp = httpContext.Connection.RemoteIpAddress?.ToString();
        var requestContext = new RequestContext(httpContext.User, tenant, clientIp);

        IReadOnlyList<string>? selectCols = null;
        if (!string.IsNullOrWhiteSpace(select))
        {
            selectCols = select.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }

        var request = new DatasetQueryRequest(
            Table: tableId,
            SelectColumns: selectCols,
            FilterExpression: filter,
            OrderBy: orderBy,
            Limit: limit.Value,
            Offset: offset.Value,
            Transport: SqlTransports.Rest)
        {
            IncludeTotalCount = includeCount,
            After = after
        };

        SqlErrorMapping mapped = default;
        try
        {
            var envelope = await queryService.ExecuteQueryAsync(request, requestContext, ct).ConfigureAwait(false);
            if (primaryKeyMissing)
            {
                await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, Autheris.Application.Governance.Writes.BoundedRowWriteErrorCodes.PrimaryKeyRequired, PrimaryKeyRequiredMessage, httpContext.RequestAborted).ConfigureAwait(false);
                return;
            }

            await StreamDatasetEnvelopeAsync(httpContext.Response, envelope, ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.ScopeConcurrencyExceededException ex)
        {
            logger.LogWarning("Dataset query rejected due to scope concurrency limit for {Table}", tableId);
            await ApiProblems.WriteTooManyRequests(
                httpContext,
                ApiErrorCodes.ScopeConcurrencyExceeded,
                "Too many concurrent queries are active for this client scope. Retry later.",
                ex.RetryAfterSeconds,
                ct).ConfigureAwait(false);
        }
        catch (InvalidCursorException ex)
        {
            // Tampered, expired, foreign or other-surface cursors share one fixed answer; the reason stays in the log.
            logger.LogWarning("Invalid keyset cursor for {Table}: {Reason}", tableId, ex.Message);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidCursor, InvalidCursorMessage, httpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (KeysetStreamingUnavailableException)
        {
            logger.LogInformation("Keyset paging unavailable for {Table}", tableId);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.KeysetStreamingUnavailable, KeysetUnavailableMessage, httpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (TotalCountUnavailableException)
        {
            logger.LogInformation("Total count unavailable for {Table}", tableId);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status501NotImplemented, ApiErrorCodes.NotImplemented, TotalCountUnavailableException.FixedMessage, httpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception ex) when (Autheris.Application.Sql.Services.SqlDataSourceResolver.IsSourceNotUsableDenial(ex))
        {
            // A dataset of a source that is not enabled (also one removed from DataSources:Allowlist at run time, or disabled between the rewrite
            // and the transport gate) or not allowed for the tenant is hidden from the catalog, so it answers exactly like a missing dataset, never
            // with the SQL policy or transport code that would confirm it exists.
            logger.LogInformation("Dataset query for {Table} names a source that is not usable: {Kind}", tableId, ex.GetType().Name);
            await WriteDeniedAsync(httpContext).ConfigureAwait(false);
        }
        catch (Exception ex) when (SqlCompilerErrorMapper.TryMap(ex, out mapped))
        {
            if (mapped.Code == TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.SyntaxError)
            {
                // #329: REST builds the SQL from quoted select and orderBy parts, so the filter is the only free text that reaches the
                // parser: a parser failure is a malformed request, answered like every other bad parameter. Only the code is logged (no filter text).
                logger.LogWarning("Malformed filter for {Table}: governed SQL error {Code}", tableId, mapped.Code);
                await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidQuery, InvalidQueryMessage, httpContext.RequestAborted).ConfigureAwait(false);
            }
            else
            {
                // Phase 5 M4: governed SQL errors (compiler, policy, DML, source unavailable, timeout) answer with their stable code and the
                // fixed message of that code, exactly as WebSQL does. Nothing of the exception reaches the response.
                await SqlErrorResponse.WriteAsync(httpContext, ex, mapped, logger, "Dataset query", ct).ConfigureAwait(false);
            }
        }
        catch (TableNotFoundException ex)
        {
            logger.LogInformation("Table not found: {Table}", ex.Table);
            await WriteDeniedAsync(httpContext).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException ex)
        {
            logger.LogWarning("Access forbidden to {Table}: {Message}", tableId, ex.Message);
            await WriteDeniedAsync(httpContext).ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            // ArgumentException messages name internal parameters; they stay in the log.
            logger.LogWarning("Invalid query parameters for {Table}: {Message}", tableId, ex.Message);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidQuery, InvalidQueryMessage, httpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is GatewaySecurityException or System.Security.SecurityException)
        {
            // Policy denials from the SQL/federation layer (e.g. cross-source disabled, incomplete HTTP response,
            // WebSQL policy) are fail-closed 403s, never 500s. Details stay in the log, not in the response.
            logger.LogWarning("Governed data query denied for {Table}: {Message}", tableId, ex.Message);
            await WriteDeniedAsync(httpContext).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            logger.LogWarning(ex, "Governed data query timed out for {Table}", tableId);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status504GatewayTimeout, ApiErrorCodes.GatewayTimeout, "The query exceeded the execution time limit.", httpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Unexpected error executing governed data query for {Table}", tableId);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, "An internal error occurred executing the governed query.", httpContext.RequestAborted).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A hidden, unknown or denied dataset: fixed bytes (no path, trace or correlation id), so a missing dataset cannot be told apart
    /// from one the caller may not see.
    /// </summary>
    private static Task WriteDeniedAsync(HttpContext httpContext) =>
        ApiProblems.Indistinguishable(StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, GenericForbiddenMessage).ExecuteAsync(httpContext);

    private const string InvalidQueryMessage = "The query parameters are invalid.";
    private const string InvalidCursorMessage = "The supplied cursor is invalid.";
    private const string KeysetUnavailableMessage = "Keyset paging is unavailable for this dataset or request.";
    private const int MaxCursorLength = 4096;

    /// <summary><c>count</c>: absent, or exactly once with <c>true</c> or <c>false</c> (case-insensitive).</summary>
    internal static bool TryParseCount(HttpRequest request, out bool includeCount)
    {
        includeCount = false;
        var values = request.Query["count"];
        if (values.Count == 0)
        {
            return true;
        }

        return values.Count == 1 && bool.TryParse(values[0], out includeCount);
    }

    /// <summary><c>after</c>: absent, or exactly once, non-empty and at most <see cref="MaxCursorLength"/> characters (the content is verified by the encoder).</summary>
    internal static bool TryParseAfter(HttpRequest request, out string? after)
    {
        after = null;
        var values = request.Query["after"];
        if (values.Count == 0)
        {
            return true;
        }

        if (values.Count != 1 || string.IsNullOrWhiteSpace(values[0]) || values[0]!.Length > MaxCursorLength)
        {
            return false;
        }

        after = values[0];
        return true;
    }
    private const int DefaultLimit = 50;
    private const int MaxParamDigits = 10;

    /// <summary>
    /// #313 / #301, strict parse of<c>limit</c> and <c>offset</c>. Each must occur at most once and consist of ASCII
    /// digits only (no sign, whitespace, exponent or fraction), at most <see cref="MaxParamDigits"/> long before parsing, and fit an int.
    /// </summary>
    internal static bool TryParsePaging(HttpRequest request, out int limit, out int offset)
    {
        limit = DefaultLimit;
        offset = 0;
        return TryParseNonNegative(request.Query["limit"], DefaultLimit, out limit)
            && TryParseNonNegative(request.Query["offset"], 0, out offset);
    }

    private static bool TryParseNonNegative(Microsoft.Extensions.Primitives.StringValues values, int fallback, out int result)
    {
        result = fallback;
        if (values.Count == 0)
        {
            return true;
        }

        if (values.Count != 1)
        {
            return false;
        }

        var text = values[0];
        if (string.IsNullOrEmpty(text) || text.Length > MaxParamDigits)
        {
            return false;
        }

        foreach (var c in text)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out result);
    }

    private static async Task StreamDatasetEnvelopeAsync(
        HttpResponse response,
        DatasetQueryEnvelope envelope,
        CancellationToken ct)
    {
        response.ContentType = "application/json; charset=utf-8";
        response.StatusCode = StatusCodes.Status200OK;
        if (envelope.Truncated)
        {
            response.Headers["X-Autheris-Truncated"] = "true";
        }

        await using var writer = new Utf8JsonWriter(response.Body);

        writer.WriteStartObject();
        writer.WriteString("dataset", envelope.Dataset);
        writer.WriteNumber("count", envelope.Count);
        writer.WriteNumber("offset", envelope.Offset);
        writer.WriteNumber("limit", envelope.Limit);
        writer.WriteBoolean("hasMore", envelope.HasMore);
        writer.WriteBoolean("truncated", envelope.Truncated);
        if (envelope.TotalCount is { } totalCount)
        {
            writer.WriteNumber("totalCount", totalCount);
        }

        if (envelope.NextCursor is { } nextCursor)
        {
            writer.WriteString("nextCursor", nextCursor);
        }

        writer.WriteStartArray("columns");
        foreach (var col in envelope.Columns)
        {
            writer.WriteStartObject();
            writer.WriteString("name", col.Name);
            writer.WriteString("type", col.Type);
            writer.WriteBoolean("masked", col.Masked);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteStartArray("data");
        foreach (var row in envelope.Data)
        {
            writer.WriteStartObject();
            foreach (var (k, v) in row)
            {
                writer.WritePropertyName(k);
                WriteValue(writer, v);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteEndObject();
        await writer.FlushAsync(ct).ConfigureAwait(false);
    }

    private static void WriteValue(Utf8JsonWriter writer, object? val)
    {
        if (val is null or DBNull)
        {
            writer.WriteNullValue();
            return;
        }

        switch (val)
        {
            case bool b:
                writer.WriteBooleanValue(b);
                break;
            case byte by:
                writer.WriteNumberValue(by);
                break;
            case short s:
                writer.WriteNumberValue(s);
                break;
            case int i:
                writer.WriteNumberValue(i);
                break;
            case long l:
                writer.WriteNumberValue(l);
                break;
            case float f:
                if (float.IsFinite(f)) writer.WriteNumberValue(f);
                else writer.WriteNullValue();
                break;
            case double d:
                if (double.IsFinite(d)) writer.WriteNumberValue(d);
                else writer.WriteNullValue();
                break;
            case decimal dec:
                writer.WriteNumberValue(dec);
                break;
            case DateTime dt:
                writer.WriteStringValue(dt.ToString("o"));
                break;
            case DateTimeOffset dto:
                writer.WriteStringValue(dto.ToString("o"));
                break;
            case Guid g:
                writer.WriteStringValue(g.ToString());
                break;
            case byte[] bytes:
                writer.WriteBase64StringValue(bytes);
                break;
            default:
                writer.WriteStringValue(val.ToString());
                break;
        }
    }
}
