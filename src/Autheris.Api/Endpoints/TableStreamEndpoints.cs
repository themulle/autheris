namespace Autheris.Api.Endpoints;

using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Options.DataSources;
using System;
using System.Buffers;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.IO;
using System.IO.Pipelines;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Apache.Arrow.Ipc;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Common.Serialization;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Usage;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Dedicated Governed Single-Table Bulk Keyset Streaming Endpoint.
/// Strictly scoped to a single table, authorized for read-only callers, with monotonic keyset cursor seek,
/// bounded zero-allocation chunked streaming, and two-phase token bucket usage metering.
/// </summary>
public static class TableStreamEndpoints
{
    private static readonly byte[] NewLineBytes = [(byte)'\n'];
    private static readonly JsonSerializerOptions JsonOptions = Autheris.Api.Serialization.ApiJson.Apply(new() { PropertyNameCaseInsensitive = true });

    /// <summary>An HMAC rule keyed by its own key id, else <paramref name="defaultKeyId"/>, else <c>default</c>; every other rule unchanged.</summary>
    private static MaskingRule ScopeHmacRule(MaskingRule rule, string? defaultKeyId = null) =>
        rule.IsHmac
            ? rule with
            {
                RuleType = "HMAC_SHA256",
                HmacKeyId = !string.IsNullOrWhiteSpace(rule.HmacKeyId)
                    ? rule.HmacKeyId
                    : !string.IsNullOrWhiteSpace(defaultKeyId) ? defaultKeyId : "default"
            }
            : rule;

    public static IEndpointRouteBuilder MapTableStreamEndpoints(this IEndpointRouteBuilder app)
    {
        // Issue #447: every route of this group declares its ingress transport via endpoint metadata.
        var ingress = app.MapGroup("").WithIngressTransport(DataSourceTransportFlags.Rest);
        ArgumentNullException.ThrowIfNull(app);

        // Canonical: POST /api/v1/data/{domain}/{schema}/{table}/stream
        ingress.MapPost("/api/v1/data/{domain}/{schema}/{table}/stream", HandleBulkStreamAsync)
            .WithName("StreamDatasetBulkKeyset")
            .WithReadOnlyTokenAccess(HttpMethods.Post, strictRawPath: true)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        // Alias: POST /api/v1/data/{domain}/{schema}/{table}/bulk
        ingress.MapPost("/api/v1/data/{domain}/{schema}/{table}/bulk", HandleBulkStreamAsync)
            .WithName("StreamDatasetBulkKeysetAlias")
            .WithReadOnlyTokenAccess(HttpMethods.Post, strictRawPath: true)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        return app;
    }

    /// <summary>One byte-identical body for every table that is missing, hidden or not authorized (NL-SC-22).</summary>
    private static IResult TableNotFound() =>
        ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The table was not found.");

    internal static async Task HandleBulkStreamAsync(
        string domain,
        string schema,
        string table,
        HttpContext httpContext,
        ITableMetadataRepository metadataRepository,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint pdp,
        IGovernedTableReadPlanner planner,
        IGovernedSqlExecutionService sqlExecutionService,
        IKeysetCursorEncoder cursorEncoder,
        IColumnMaskingProvider maskingProvider,
        ILoggerFactory loggerFactory,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        var logger = loggerFactory.CreateLogger(typeof(TableStreamEndpoints));

        var readPathSwitches = httpContext.RequestServices?.GetService<IReadPathSwitches>();
        if (readPathSwitches != null && !readPathSwitches.BulkStreamEnabled)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The bulk streaming endpoint is not available.", ct).ConfigureAwait(false);
            return;
        }

        // 1. Validate route identifiers
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(schema) || string.IsNullOrWhiteSpace(table) ||
            domain.Contains('/', StringComparison.Ordinal) || schema.Contains('/', StringComparison.Ordinal) || table.Contains('/', StringComparison.Ordinal) ||
            domain.Contains('\\', StringComparison.Ordinal) || schema.Contains('\\', StringComparison.Ordinal) || table.Contains('\\', StringComparison.Ordinal) ||
            domain.Contains(';', StringComparison.Ordinal) || schema.Contains(';', StringComparison.Ordinal) || table.Contains(';', StringComparison.Ordinal))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "The domain, schema and table must be valid single segment identifiers.", ct).ConfigureAwait(false);
            return;
        }

        // Reject OFFSET pagination
        if (httpContext.Request.Query.ContainsKey("offset"))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.OffsetNotSupported, "OFFSET pagination is not supported on the bulk keyset streaming endpoint. Use cursor-based keyset pagination instead.", ct).ConfigureAwait(false);
            return;
        }

        // 2. Deserialize request payload
        BulkTableStreamRequest request;
        if (httpContext.Request.ContentLength > 0 || httpContext.Request.ContentType?.Contains("json", StringComparison.OrdinalIgnoreCase) == true)
        {
            try
            {
                request = await JsonSerializer.DeserializeAsync<BulkTableStreamRequest>(
                    httpContext.Request.Body,
                    JsonOptions,
                    ct).ConfigureAwait(false) ?? new BulkTableStreamRequest();
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to deserialize bulk stream request body");
                await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidJson, "The request body is not valid JSON.", ct).ConfigureAwait(false);
                return;
            }
        }
        else
        {
            request = new BulkTableStreamRequest();
        }

        if (request.AdditionalProperties != null && request.AdditionalProperties.ContainsKey("offset"))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.OffsetNotSupported, "OFFSET pagination is not supported on the bulk keyset streaming endpoint. Use cursor-based keyset pagination instead.", ct).ConfigureAwait(false);
            return;
        }

        var tableId = new TableIdentifier(domain, schema, table);

        // 3. Resolve TableMetadata & Enforce Visibility
        TableMetadata? metadata;
        try
        {
            metadata = await metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false)
                ?? VirtualSystemTables.Get(tableId);
        }
        catch (TableMetadataUnavailableException)
        {
            metadata = null;
        }

        var rawCallerId = EndpointSecurity.GetCallerIdentity(httpContext);
        if (string.IsNullOrWhiteSpace(rawCallerId))
        {
            await TableNotFound().ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }
        var userSid = new Sid(rawCallerId);
        var callerSid = userSid.Value;

        // Non-existent, inactive, or hidden tables return 404 anti-enumeration parity
        if (metadata == null || !await IsTableVisibleForStreamAsync(httpContext, tableId, metadata, userSid, ct).ConfigureAwait(false))
        {
            await TableNotFound().ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }

        // 4. Governance Authorization Stage (PDP)
        var usageRecorder = httpContext.RequestServices?.GetService<IUsageRecorder>();
        var clientIp = httpContext.Connection.RemoteIpAddress?.ToString();

        TableAccessDecision decision;
        try
        {
            decision = await GovernedQueryStages.AuthorizeTableAsync(
                pdp,
                tableId,
                metadata,
                httpContext.User,
                clientIp,
                request.Select,
                ct,
                logger).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            usageRecorder?.Record(
                new UsageFact(tableId, metadata.Table.SourceName ?? string.Empty, UsageOutcome.DenyAccess, 0, false, 0, Array.Empty<GrantRef>(), default),
                userSid);
            // Anti-enumeration parity: unauthorized table returns 404
            await TableNotFound().ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }

        // Anti-enumeration parity: unauthorized table returns 404
        if (!decision.IsAllowed)
        {
            await TableNotFound().ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }

        // 5. Enforce Primary Key & Masking Gating
        var streamKey = BulkStreamKey.TryResolve(metadata);
        if (streamKey is null)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.KeysetStreamingUnavailable, "The table requires a primary key or unique index for keyset streaming.", ct).ConfigureAwait(false);
            return;
        }

        IReadOnlyList<string> pkCols = streamKey.Columns;

        foreach (var pk in pkCols)
        {
            var access = decision.GetEffectiveColumnAccess(pk, metadata);
            if (access == ColumnAccessLevel.Mask || access == ColumnAccessLevel.Deny)
            {
                await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.KeysetStreamingUnavailable, "A primary key column is masked or denied for the caller.", ct).ConfigureAwait(false);
                return;
            }
        }

        // 5b. Resolve the caller policy and the admissible slice before planning (I418-SC-01..05)
        var rateLimiter = httpContext.RequestServices!.GetService<IRateLimiterService>();
        var tierResolver = httpContext.RequestServices!.GetService<IClientTierResolver>();
        var scopeGuard = httpContext.RequestServices!.GetService<Autheris.Application.Common.Quota.IScopeQueryExecutionGuard>()
            ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
        string? apiKey = httpContext.Request.Headers.TryGetValue("X-API-Key", out var ak) ? ak.ToString() : null;
        try
        {
            await scopeGuard.RunAsync(httpContext.User, apiKey, clientIp, async (scopeLease, scopedCt) =>
            {
        int maxSliceLimit = Math.Max(1, scopeLease.ClampRows(GovernedTableReadPlanner.MaxStreamSliceLimit));
        int defaultSliceLimit = Math.Max(1, scopeLease.ClampRows(GovernedTableReadPlanner.DefaultStreamSliceLimit));

        ClientQuotaPolicy policy;
        ClientQuotaContext? clientContext = null;
        string subjectId = EndpointSecurity.GetCallerIdentity(httpContext) ?? "anonymous";
        if (tierResolver != null)
        {
            clientContext = await tierResolver.ResolveAsync(httpContext.User, apiKey, clientIp, scopedCt).ConfigureAwait(false);
            policy = clientContext.Policy;
            subjectId = clientContext.SubjectId;
        }
        else
        {
            policy = ClientQuotaPolicy.ForTier(ClientTier.Internal);
        }

        const int baseCost = 10;
        const int costPerRow = 1;
        // I418-SC-02/03: the slice must fit the caller's bucket (capacity - base cost). Long arithmetic avoids overflow;
        // a capacity at or below the base cost can never admit a slice and fails closed.
        long maxAdmissibleLimit = Math.Min((long)policy.MaxTokensCapacity - baseCost, maxSliceLimit);
        if (maxAdmissibleLimit < 1)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "The streaming request cannot be admitted for this caller.", scopedCt).ConfigureAwait(false);
            return;
        }

        if (request.Limit is <= 0)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "The streaming arguments are invalid.", scopedCt).ConfigureAwait(false);
            return;
        }

        int sliceLimit;
        if (request.Limit is > 0)
        {
            int requested = Math.Min(request.Limit.Value, maxSliceLimit);
            if (requested > maxAdmissibleLimit)
            {
                await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, $"The limit must not exceed {maxAdmissibleLimit.ToString(CultureInfo.InvariantCulture)} for this caller.", scopedCt).ConfigureAwait(false);
                return;
            }

            sliceLimit = requested;
        }
        else
        {
            sliceLimit = (int)Math.Min(defaultSliceLimit, maxAdmissibleLimit);
        }

        int reservedCost = baseCost + (sliceLimit * costPerRow);

        // 6. Plan the Keyset Stream Query
        PlannedTableRead planned;
        try
        {
            planned = planner.PlanKeysetStream(request with { Limit = sliceLimit }, metadata, decision, callerSid);
        }
        catch (InvalidCursorException ex)
        {
            logger.LogWarning(ex, "Invalid cursor in bulk stream request");
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidCursor, "The supplied cursor is invalid.", scopedCt).ConfigureAwait(false);
            return;
        }
        catch (TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException ex)
        {
            logger.LogWarning(ex, "Required filter column missing in bulk stream request");
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.RequiredFilterColumnMissing, "A required filter column is missing.", scopedCt).ConfigureAwait(false);
            return;
        }
        catch (KeysetStreamingUnavailableException ex)
        {
            logger.LogWarning(ex, "Keyset streaming unavailable for bulk stream request");
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.KeysetStreamingUnavailable, "Keyset streaming is unavailable for this query.", scopedCt).ConfigureAwait(false);
            return;
        }
        catch (ArgumentException ex)
        {
            logger.LogWarning(ex, "Invalid argument in bulk stream request");
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "The streaming arguments are invalid.", scopedCt).ConfigureAwait(false);
            return;
        }

        // 7. Token Bucket Admission (Phase 1: Upfront Reservation); policy and slice were resolved before planning.
        if (rateLimiter != null)
        {
            var reservation = await rateLimiter.ReserveCostQuotaAsync(subjectId, reservedCost, policy, scopedCt).ConfigureAwait(false);
            if (!reservation.Allowed)
            {
                usageRecorder?.Record(
                    new UsageFact(tableId, metadata.Table.SourceName ?? string.Empty, UsageOutcome.DenyRateLimit, 0, false, reservedCost, Array.Empty<GrantRef>(), default),
                    userSid);
                if (!string.IsNullOrWhiteSpace(clientContext?.ResolvedScope))
                {
                    httpContext.Response.Headers["X-RateLimit-Scope"] = clientContext.ResolvedScope;
                }
                await ApiProblems.WriteTooManyRequests(httpContext, ApiErrorCodes.TooManyRequests, "Rate limit exceeded. Wait until the next time window.", reservation.RetryAfterSeconds, scopedCt).ConfigureAwait(false);
                return;
            }
        }

        // 8. Stream Execution (NDJSON or Arrow IPC)
        bool isArrow = string.Equals(request.Format, "arrow", StringComparison.OrdinalIgnoreCase) ||
            (httpContext.Request.Headers.Accept.ToString()?.Contains(IArrowExportService.ArrowStreamContentType, StringComparison.OrdinalIgnoreCase) == true);

        SourceExecutionStats sourceStats = default;
        var queryRequest = new GovernedSqlQueryRequest(
            Sql: planned.Sql,
            Parameters: planned.Parameters,
            Transport: SqlTransports.Rest,
            PlannedTableRead: true)
        {
            OnSourceStats = stats => sourceStats = stats
        };

        int rowsEmitted = 0;
        bool hasMore = false;
        string? nextCursor = null;
        string? truncatedReason = null;
        bool preStartError = false;
        int maxDeadlineSeconds = scopeLease.MaxQueryDurationSeconds is > 0 and var maxSecs ? Math.Min(15, maxSecs) : 15;
        var deadline = DateTimeOffset.UtcNow.AddSeconds(maxDeadlineSeconds);

        try
        {
            if (isArrow)
            {
                var arrowService = httpContext.RequestServices!.GetRequiredService<IArrowExportService>();
                httpContext.Response.ContentType = IArrowExportService.ArrowStreamContentType;
                httpContext.Response.StatusCode = StatusCodes.Status200OK;

                var microBatch = new List<IReadOnlyDictionary<string, object?>>(256);
                Dictionary<string, object?>? lastRowPk = null;

                await sqlExecutionService.ExecuteGovernedQueryAsync(queryRequest, httpContext.User, async (reader, token) =>
                {
                    int colCount = reader.FieldCount;
                    string[] colNames = new string[colCount];
                    for (int i = 0; i < colCount; i++) colNames[i] = reader.GetName(i);

                    var maskedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var c in colNames)
                    {
                        if (decision.GetEffectiveColumnAccess(c, metadata) == ColumnAccessLevel.Mask)
                        {
                            maskedCols.Add(c);
                        }
                    }

                    int[] pkOrdinals = ResolvePkOrdinals(reader, metadata, pkCols);

                    // The reader runs with CommandBehavior.SequentialAccess: every column is read once, in ordinal order, into this
                    // buffer; the emitted values and the continuation key are taken from it (a second read of a column fails).
                    var rowValues = new object?[colCount];

                    HashSet<string>? selectSet = request.Select is { Count: > 0 }
                        ? new HashSet<string>(request.Select, StringComparer.OrdinalIgnoreCase)
                        : null;

                    var arrowSchema = BuildArrowSchema(arrowService, reader, colNames, maskedCols, selectSet);
                    ArrowStreamWriter? arrowWriter = null;
                    try
                    {
                        while (await reader.ReadAsync(token).ConfigureAwait(false))
                        {
                            if (rowsEmitted >= sliceLimit)
                            {
                                hasMore = true;
                                break;
                            }

                            if (DateTimeOffset.UtcNow >= deadline)
                            {
                                truncatedReason = "timeout";
                                break;
                            }

                            if (httpContext.Items.ContainsKey("QuotaExhausted"))
                            {
                                truncatedReason = "quota_exhausted";
                                break;
                            }

                            for (int i = 0; i < colCount; i++)
                            {
                                rowValues[i] = reader.IsDBNull(i) ? null : reader.GetValue(i);
                            }

                            var rowDict = new Dictionary<string, object?>(colCount, StringComparer.OrdinalIgnoreCase);
                            for (int i = 0; i < colCount; i++)
                            {
                                var name = colNames[i];
                                if (selectSet != null && !selectSet.Contains(name))
                                {
                                    continue;
                                }

                                var val = rowValues[i];
                                if (val != null && maskedCols.Contains(name))
                                {
                                    var rule = metadata.ColumnMaskingRules.TryGetValue(name, out var r) ? r : new MaskingRule { RuleType = "REDACT" };
                                    var scoped = ScopeHmacRule(rule, maskingProvider.DefaultHmacKeyId);
                                    val = maskingProvider.MaskValue(name, val, scoped);
                                }
                                rowDict[name] = val;
                            }

                            lastRowPk = new Dictionary<string, object?>(pkCols.Count, StringComparer.OrdinalIgnoreCase);
                            for (int i = 0; i < pkCols.Count; i++)
                            {
                                var pkName = pkCols[i];
                                var pkVal = rowValues[pkOrdinals[i]];
                                lastRowPk[pkName] = pkVal;
                            }

                            microBatch.Add(rowDict);
                            rowsEmitted++;

                            if (microBatch.Count >= 256)
                            {
                                arrowWriter = await WriteArrowBatchAsync(arrowService, arrowSchema, arrowWriter, httpContext.Response.Body, microBatch, token).ConfigureAwait(false);
                                if (rateLimiter != null)
                                {
                                    var quotaStatus = await rateLimiter.CheckCostQuotaAsync(subjectId, 0, policy, token).ConfigureAwait(false);
                                    if (!quotaStatus.Allowed && quotaStatus.RemainingTokens <= 0)
                                    {
                                        truncatedReason = "quota_exhausted";
                                        break;
                                    }
                                }
                            }
                        }

                        if (microBatch.Count > 0)
                        {
                            arrowWriter = await WriteArrowBatchAsync(arrowService, arrowSchema, arrowWriter, httpContext.Response.Body, microBatch, token).ConfigureAwait(false);
                        }
                        else
                        {
                            arrowWriter ??= await CreateEmptyArrowWriterAsync(httpContext.Response.Body, arrowSchema, token).ConfigureAwait(false);
                        }

                        await arrowWriter.WriteEndAsync(token).ConfigureAwait(false);
                    }
                    finally
                    {
                        arrowWriter?.Dispose();
                    }
                }, scopedCt).ConfigureAwait(false);

                if (lastRowPk != null && (hasMore || truncatedReason != null))
                {
                    // Same factory and encoder the planner verifies continuation cursors with.
                    var cursorContext = KeysetCursorContextFactory.ForBulkStream(metadata, pkCols, callerSid, request, streamKey.Directions);
                    nextCursor = cursorEncoder.EncodeCursor(lastRowPk, cursorContext);
                }
            }
            else
            {
                // Default: NDJSON (application/x-ndjson) directly to PipeWriter
                httpContext.Response.ContentType = "application/x-ndjson; charset=utf-8";
                httpContext.Response.StatusCode = StatusCodes.Status200OK;

                Dictionary<string, object?>? lastRowPk = null;

                await sqlExecutionService.ExecuteGovernedQueryAsync(queryRequest, httpContext.User, async (reader, token) =>
                {
                    int colCount = reader.FieldCount;
                    string[] colNames = new string[colCount];
                    for (int i = 0; i < colCount; i++) colNames[i] = reader.GetName(i);

                    var maskedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var c in colNames)
                    {
                        if (decision.GetEffectiveColumnAccess(c, metadata) == ColumnAccessLevel.Mask)
                        {
                            maskedCols.Add(c);
                        }
                    }

                    int[] pkOrdinals = ResolvePkOrdinals(reader, metadata, pkCols);

                    // The reader runs with CommandBehavior.SequentialAccess: every column is read once, in ordinal order, into this
                    // buffer; the emitted values and the continuation key are taken from it (a second read of a column fails).
                    var rowValues = new object?[colCount];

                    HashSet<string>? selectSet = request.Select is { Count: > 0 }
                        ? new HashSet<string>(request.Select, StringComparer.OrdinalIgnoreCase)
                        : null;

                    var bodyWriter = httpContext.Response.BodyWriter;
                    using var jsonWriter = new Utf8JsonWriter(bodyWriter);

                    while (await reader.ReadAsync(token).ConfigureAwait(false))
                    {
                        if (rowsEmitted >= sliceLimit)
                        {
                            hasMore = true;
                            break;
                        }

                        if (DateTimeOffset.UtcNow >= deadline)
                        {
                            truncatedReason = "timeout";
                            break;
                        }

                        if (httpContext.Items.ContainsKey("QuotaExhausted"))
                        {
                            truncatedReason = "quota_exhausted";
                            break;
                        }

                        for (int i = 0; i < colCount; i++)
                        {
                            rowValues[i] = reader.IsDBNull(i) ? null : reader.GetValue(i);
                        }

                        jsonWriter.WriteStartObject();
                        for (int i = 0; i < colCount; i++)
                        {
                            var name = colNames[i];
                            if (selectSet != null && !selectSet.Contains(name))
                            {
                                continue;
                            }

                            var val = rowValues[i];
                            if (val != null && maskedCols.Contains(name))
                            {
                                var rule = metadata.ColumnMaskingRules.TryGetValue(name, out var r) ? r : new MaskingRule { RuleType = "REDACT" };
                                var scoped = ScopeHmacRule(rule, maskingProvider.DefaultHmacKeyId);
                                val = maskingProvider.MaskValue(name, val, scoped);
                            }

                            jsonWriter.WritePropertyName(name);
                            WriteJsonValue(jsonWriter, val);
                        }
                        jsonWriter.WriteEndObject();
                        await jsonWriter.FlushAsync(token).ConfigureAwait(false);
                        bodyWriter.Write(NewLineBytes);
                        jsonWriter.Reset();

                        lastRowPk = new Dictionary<string, object?>(pkCols.Count, StringComparer.OrdinalIgnoreCase);
                        for (int i = 0; i < pkCols.Count; i++)
                        {
                            var pkName = pkCols[i];
                            var pkVal = rowValues[pkOrdinals[i]];
                            lastRowPk[pkName] = pkVal;
                        }

                        rowsEmitted++;

                        // TCP backpressure check every 256 rows
                        if (rowsEmitted % 256 == 0)
                        {
                            var flushResult = await bodyWriter.FlushAsync(token).ConfigureAwait(false);
                            if (flushResult.IsCanceled || flushResult.IsCompleted)
                            {
                                break;
                            }

                            if (rateLimiter != null)
                            {
                                var quotaStatus = await rateLimiter.CheckCostQuotaAsync(subjectId, 0, policy, token).ConfigureAwait(false);
                                if (!quotaStatus.Allowed && quotaStatus.RemainingTokens <= 0)
                                {
                                    truncatedReason = "quota_exhausted";
                                    break;
                                }
                            }
                        }
                    }

                    await bodyWriter.FlushAsync(token).ConfigureAwait(false);
                }, scopedCt).ConfigureAwait(false);

                if (lastRowPk != null && (hasMore || truncatedReason != null))
                {
                    // Same factory and encoder the planner verifies continuation cursors with.
                    var cursorContext = KeysetCursorContextFactory.ForBulkStream(metadata, pkCols, callerSid, request, streamKey.Directions);
                    nextCursor = cursorEncoder.EncodeCursor(lastRowPk, cursorContext);
                }

                if (hasMore || truncatedReason != null || request.IncludeMetadata)
                {
                    var metaObj = new
                    {
                        _meta = new
                        {
                            nextCursor,
                            hasMore,
                            truncatedReason,
                            rowsStreamed = rowsEmitted
                        }
                    };
                    var metaBytes = JsonSerializer.SerializeToUtf8Bytes(metaObj, JsonOptions);
                    var bodyWriter = httpContext.Response.BodyWriter;
                    bodyWriter.Write(metaBytes);
                    bodyWriter.Write(NewLineBytes);
                    await bodyWriter.FlushAsync(scopedCt).ConfigureAwait(false);
                }
            }
        }
        catch (GatewayThrottledException ex) when (!httpContext.Response.HasStarted)
        {
            preStartError = true;
            httpContext.Response.Clear();
            await ApiProblems.WriteTooManyRequests(httpContext, ApiErrorCodes.TooManyRequests, "Too many concurrent requests. Retry later.", ex.RetryAfterSeconds, CancellationToken.None).ConfigureAwait(false);
            return;
        }
        catch (TimeoutException) when (!httpContext.Response.HasStarted)
        {
            preStartError = true;
            httpContext.Response.Clear();
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status504GatewayTimeout, ApiErrorCodes.GatewayTimeout, "The streaming query exceeded the execution time limit.", CancellationToken.None).ConfigureAwait(false);
            return;
        }
        finally
        {
            if (!preStartError &&
                httpContext.Response.StatusCode != StatusCodes.Status429TooManyRequests &&
                httpContext.Response.StatusCode != StatusCodes.Status504GatewayTimeout)
            {
                // 9. Post-Stream Settlement & Response Metadata
                int actualCost = rateLimiter != null ? baseCost + (rowsEmitted * costPerRow) : 0;
                usageRecorder?.Record(
                    new UsageFact(tableId, metadata.Table.SourceName ?? string.Empty, UsageOutcome.Allow, rowsEmitted, RowsMeasured: true, actualCost, GovernedQueryStages.ToGrantRefs(decision), sourceStats),
                    userSid);
                SetResponseMetadata(httpContext.Response, "X-Rows-Streamed", rowsEmitted.ToString(CultureInfo.InvariantCulture));
                if (!string.IsNullOrEmpty(nextCursor))
                {
                    SetResponseMetadata(httpContext.Response, "X-Next-Cursor", nextCursor);
                }
                SetResponseMetadata(httpContext.Response, "X-Has-More", hasMore ? "true" : "false");
                SetResponseMetadata(httpContext.Response, "X-Stream-Truncated", truncatedReason ?? "false");

                if (rateLimiter != null)
                {
                    // CancellationToken.None: on a client abort the request token is already cancelled; settling with it
                    // would throw from this finally block, mask the original exception and never refund the reservation.
                    var settlement = await rateLimiter.SettleCostQuotaAsync(subjectId, reservedCost, actualCost, policy, CancellationToken.None).ConfigureAwait(false);
                    SetResponseMetadata(httpContext.Response, "X-RateLimit-Remaining", settlement.RemainingTokens.ToString(CultureInfo.InvariantCulture));
                }
            }
            else if (rateLimiter != null)
            {
                await rateLimiter.SettleCostQuotaAsync(subjectId, reservedCost, baseCost, policy, CancellationToken.None).ConfigureAwait(false);
            }
        }
            }, ct).ConfigureAwait(false);
        }
        catch (HitLStepUpRequiredException ex) when (!httpContext.Response.HasStarted)
        {
            httpContext.Response.Clear();
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                HitLStepUpRequiredException.FixedMessage,
                CancellationToken.None,
                new Dictionary<string, object?> { ["ticketId"] = ex.TicketId }).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.ScopeConcurrencyExceededException ex) when (!httpContext.Response.HasStarted)
        {
            httpContext.Response.Clear();
            await ApiProblems.WriteTooManyRequests(
                httpContext,
                ApiErrorCodes.ScopeConcurrencyExceeded,
                "Too many concurrent queries are active for this client scope. Retry later.",
                ex.RetryAfterSeconds,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (TimeoutException) when (!httpContext.Response.HasStarted)
        {
            httpContext.Response.Clear();
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status504GatewayTimeout,
                ApiErrorCodes.GatewayTimeout,
                "The streaming query exceeded the execution time limit.",
                CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static void SetResponseMetadata(HttpResponse response, string key, string value)
    {
        if (!response.HasStarted)
        {
            response.Headers[key] = value;
        }

        try
        {
            if (response.SupportsTrailers())
            {
                response.AppendTrailer(key, value);
            }
        }
        catch
        {
            // Ignore in environments where trailers are unsupported
        }
    }

    private static void WriteJsonValue(Utf8JsonWriter writer, object? val)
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
                writer.WriteNumberValue(f);
                break;
            case double d:
                writer.WriteNumberValue(d);
                break;
            case decimal dec:
                writer.WriteNumberValue(dec);
                break;
            case DateTime dt:
                writer.WriteStringValue(dt.ToString("o", CultureInfo.InvariantCulture));
                break;
            case DateTimeOffset dto:
                writer.WriteStringValue(dto.ToString("o", CultureInfo.InvariantCulture));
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

    private static async Task<bool> IsTableVisibleForStreamAsync(
        HttpContext httpContext,
        TableIdentifier tableId,
        TableMetadata metadata,
        Sid userSid,
        CancellationToken ct)
    {
        if (!metadata.Table.IsActive)
        {
            return false;
        }

        var visibility = httpContext.RequestServices?.GetService<ICatalogVisibilityService>();
        if (visibility is not null && VirtualSystemTables.Get(tableId) is null)
        {
            var caller = new CatalogCaller(httpContext.User, CatalogChannel.Rest);
            if (await visibility.FindVisibleAsync(caller, tableId, ct).ConfigureAwait(false) is not null)
            {
                return true;
            }
        }
        else if (!metadata.Table.DiscoveryHidden)
        {
            return true;
        }

        if (Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(httpContext.User))
        {
            return true;
        }

        var ownership = httpContext.RequestServices?.GetService<IContainerOwnership>();
        if (ownership is not null)
        {
            try
            {
                return await ownership.IsAuthorizedApproverForTableAsync(tableId, userSid, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                var logger = httpContext.RequestServices?.GetService<Microsoft.Extensions.Logging.ILoggerFactory>()
                    ?.CreateLogger("Autheris.Api.Endpoints.TableStreamEndpoints");
                if (logger is not null)
                {
                    Autheris.Application.Common.SafeLog.Warning(logger, ex, "Ownership visibility check failed for table stream.");
                }

                return false;
            }
        }

        return false;
    }

    private static async Task<ArrowStreamWriter> WriteArrowBatchAsync(
        IArrowExportService arrowService,
        Apache.Arrow.Schema schema,
        ArrowStreamWriter? arrowWriter,
        Stream responseBody,
        List<IReadOnlyDictionary<string, object?>> microBatch,
        CancellationToken token)
    {
        using var batch = arrowService.BuildRecordBatch(schema, microBatch);
        arrowWriter ??= new ArrowStreamWriter(responseBody, schema, leaveOpen: true);
        await arrowWriter.WriteRecordBatchAsync(batch, token).ConfigureAwait(false);
        await responseBody.FlushAsync(token).ConfigureAwait(false);
        microBatch.Clear();
        return arrowWriter;
    }

    private static async Task<ArrowStreamWriter> CreateEmptyArrowWriterAsync(
        Stream responseBody,
        Apache.Arrow.Schema schema,
        CancellationToken token)
    {
        var arrowWriter = new ArrowStreamWriter(responseBody, schema, leaveOpen: true);
        await arrowWriter.WriteStartAsync(token).ConfigureAwait(false);
        return arrowWriter;
    }

    /// <summary>
    /// #2011 M-2: the one schema of the whole stream, from the reader's column types (a batch never re-infers types), restricted to the selected columns. A masked column is text: the masked value
    /// replaces the source value and need not have its type.
    /// </summary>
    private static Apache.Arrow.Schema BuildArrowSchema(
        IArrowExportService arrowService,
        System.Data.Common.DbDataReader reader,
        string[] colNames,
        HashSet<string> maskedCols,
        HashSet<string>? selectSet)
    {
        var columns = new List<KeyValuePair<string, Type>>(colNames.Length);
        for (int i = 0; i < colNames.Length; i++)
        {
            var name = colNames[i];
            if (selectSet != null && !selectSet.Contains(name))
            {
                continue;
            }

            columns.Add(new(name, maskedCols.Contains(name) ? typeof(string) : reader.GetFieldType(i)));
        }

        return arrowService.BuildSchema(columns);
    }

    private static int[] ResolvePkOrdinals(System.Data.Common.DbDataReader reader, TableMetadata metadata, IReadOnlyList<string> pkCols)
    {
        var pkOrdinals = new int[pkCols.Count];
        for (int i = 0; i < pkCols.Count; i++)
        {
            pkOrdinals[i] = reader.GetOrdinal(metadata.GetColumn(pkCols[i])!.ColumnName);
        }

        return pkOrdinals;
    }
}
