namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Common.Serialization;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;

/// <summary>
/// F-DATA-04: HTTP endpoints for streaming governed relational data directly in Apache Arrow IPC columnar format.
/// </summary>
public static class ArrowExportEndpoints
{
    public sealed record ArrowExportPayload(
        string Table,
        string? Sql = null);

    public static IEndpointRouteBuilder MapArrowExportEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // Issue #447: every route of this group declares its ingress transport via endpoint metadata.
        var ingress = endpoints.MapGroup("").WithIngressTransport(DataSourceTransportFlags.Rest);
        ArgumentNullException.ThrowIfNull(endpoints);

        ingress.MapPost("/api/v1/export/arrow", HandleArrowExportAsync)
            .WithName("ExportTableToArrow")
            .WithSummary("Exports governed tabular rows directly into Apache Arrow IPC streaming format")
            .WithReadOnlyTokenAccess(HttpMethods.Post)
            .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        return endpoints;
    }

    internal static async Task<IResult> HandleArrowExportAsync(
        HttpContext httpContext,
        IArrowExportService arrowService,
        IGovernedSqlExecutionService? sqlExecutionService,
        IGovernedTableReadPlanner planner,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(arrowService);

        // 1. Resolve Identity
        var caller = EndpointSecurity.GetCallerIdentity(httpContext);
        if (string.IsNullOrWhiteSpace(caller))
        {
            return ApiProblems.Problem(StatusCodes.Status401Unauthorized, ApiErrorCodes.Unauthorized, "Authentication required for Arrow export.", httpContext, "Unauthorized");
        }

        // 2. Resolve Table or SQL from Query or Body
        string? table = httpContext.Request.Query["table"].ToString();
        string? sql = null;

        if (string.IsNullOrWhiteSpace(table))
        {
            if (httpContext.Request.ContentType != null &&
                httpContext.Request.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase))
            {
                httpContext.Request.EnableBuffering();
                try
                {
                    using var doc = await JsonDocument.ParseAsync(httpContext.Request.Body, cancellationToken: ct).ConfigureAwait(false);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var prop in doc.RootElement.EnumerateObject())
                        {
                            if (!seen.Add(prop.Name))
                            {
                                return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "Duplicate properties in JSON request body are not permitted.", httpContext, "Bad Request");
                            }

                            if (string.Equals(prop.Name, "table", StringComparison.OrdinalIgnoreCase) && prop.Value.ValueKind == JsonValueKind.String)
                            {
                                table = prop.Value.GetString();
                            }
                            else if (string.Equals(prop.Name, "sql", StringComparison.OrdinalIgnoreCase) && prop.Value.ValueKind == JsonValueKind.String)
                            {
                                sql = prop.Value.GetString();
                            }
                        }
                    }
                }
                catch (JsonException)
                {
                    // Fall-through
                }
                finally
                {
                    httpContext.Request.Body.Position = 0;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(table) && string.IsNullOrWhiteSpace(sql))
        {
            return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "Target table parameter or SQL query is required.", httpContext, "Bad Request");
        }

        TableIdentifier? tableId = null;
        if (!string.IsNullOrWhiteSpace(table))
        {
            // The strict dataset id of every channel (domain.schema.table or semantic.<model>, or a short product name);
            // a shorter name is never completed with a default domain or schema.
            if (!RequestCatalogNames.TryParseRoute(httpContext, table, out var parsed))
            {
                return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "Invalid table identifier.", httpContext, "Bad Request");
            }

            tableId = parsed;
            // The download name uses the client-visible name, never the internal schema of a product or semantic model.
            table = CatalogObjectNames.TryShortParts(parsed, out var shortSchema, out var shortName)
                ? (shortSchema is null ? shortName : $"{shortSchema}.{shortName}")
                : parsed.ToQualifiedName();
        }

        // The decision point decides a read of the named table and of every table the SQL references
        // (fail closed when the statement cannot be analyzed or the decision point is unavailable).
        if (!await IsReadPermittedAsync(httpContext, tableId, sql, ct).ConfigureAwait(false))
        {
            return ApiProblems.Problem(StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, "Access denied by access policy.", httpContext, "Forbidden");
        }

        var effectiveSql = !string.IsNullOrWhiteSpace(sql)
            ? sql
            : planner.BuildFullTableSelect(tableId!.Value);

        // 3. Execute Governed Query (RLS + Masking + AST Security)
        if (sqlExecutionService == null)
        {
            return ApiProblems.Problem(StatusCodes.Status503ServiceUnavailable, ApiErrorCodes.ServiceUnavailable, "Governed SQL execution is not available.", httpContext, "Service Unavailable");
        }

        try
        {
            // Row limits of the Arrow transport (Gateway:RowLimits:ArrowExport, falling back to WebSql).
            var gatewayOptions = httpContext.RequestServices?.GetService<IOptions<GatewayOptions>>()?.Value;
            var scopeGuard = httpContext.RequestServices?.GetService<Autheris.Application.Common.Quota.IScopeQueryExecutionGuard>()
                ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
            string? apiKey = httpContext.Request.Headers.TryGetValue("X-API-Key", out var ak) ? ak.ToString() : null;
            string? clientIp = httpContext.Connection.RemoteIpAddress?.ToString();
            var baseRowLimit = ArrowExportRowLimit(gatewayOptions);

            bool clientSql = !string.IsNullOrWhiteSpace(sql);
            bool truncated = false;
            var exported = await scopeGuard.RunAsync(httpContext.User, apiKey, clientIp, async (lease, scopedCt) =>
            {
                var rowLimit = lease.ClampRowLimit(baseRowLimit);
                var queryRequest = new GovernedSqlQueryRequest(
                    effectiveSql,
                    RowLimit: rowLimit,
                    Transport: SqlTransports.ArrowExport);
                if (!clientSql)
                {
                    // A table-only export is a gateway-built single-table read: outside the cost bucket by policy.
                    var tableResult = await sqlExecutionService.ExecuteQueryBufferedAsync(queryRequest, httpContext.User, scopedCt).ConfigureAwait(false);
                    truncated = tableResult.Truncated;
                    return await arrowService.ExportToBytesAsync(tableResult.Rows, scopedCt).ConfigureAwait(false);
                }

                // Client SQL pays the WebSQL statement cost from the caller's bucket before it runs.
                var services = httpContext.RequestServices;
                var costQuota = services?.GetService<Autheris.Application.Common.Quota.IQueryCostQuota>();
                var admission = await Autheris.Application.Sql.Cost.ClientSqlCostMeter.EstimateAndAdmitAsync(
                    costQuota, services?.GetService<ISqlEngine>(), httpContext.User, effectiveSql, gatewayOptions, scopedCt).ConfigureAwait(false);
                var started = System.Diagnostics.Stopwatch.GetTimestamp();
                long rows = 0;
                bool failed = true;
                try
                {
                    var queryResult = await sqlExecutionService.ExecuteQueryBufferedAsync(queryRequest, httpContext.User, scopedCt).ConfigureAwait(false);
                    rows = queryResult.RowCount;
                    truncated = queryResult.Truncated;
                    var bytes = await arrowService.ExportToBytesAsync(queryResult.Rows, scopedCt).ConfigureAwait(false);
                    failed = false;
                    return bytes;
                }
                finally
                {
                    await Autheris.Application.Sql.Cost.ClientSqlCostMeter.SettleAsync(
                        costQuota, admission, rows, System.Diagnostics.Stopwatch.GetElapsedTime(started), failed, gatewayOptions,
                        services?.GetService<ILoggerFactory>()?.CreateLogger("Autheris.Api.Endpoints.ArrowExport")).ConfigureAwait(false);
                }
            }, ct).ConfigureAwait(false);

            if (truncated)
            {
                httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
            }

            var sanitizedName = !string.IsNullOrWhiteSpace(table)
                ? System.Text.RegularExpressions.Regex.Replace(table, @"[^a-zA-Z0-9_\-]", "_")
                : "export";
            return Results.File(
                exported,
                contentType: IArrowExportService.ArrowStreamContentType,
                fileDownloadName: $"{sanitizedName}.arrow");
        }
        catch (Autheris.Domain.Exceptions.ScopeConcurrencyExceededException ex)
        {
            return ApiProblems.TooManyRequests(
                ApiErrorCodes.ScopeConcurrencyExceeded,
                "Too many concurrent queries are active for this client scope. Retry later.",
                httpContext,
                ex.RetryAfterSeconds);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (TimeoutException)
        {
            var traceId = httpContext.TraceIdentifier;
            return ApiProblems.Problem(StatusCodes.Status504GatewayTimeout, ApiErrorCodes.GatewayTimeout, "The query exceeded the execution time limit.", httpContext, "Gateway Timeout", new Dictionary<string, object?> { ["traceId"] = traceId });
        }
        catch (Exception ex)
        {
            // RR-L3-03: never echo exception, parser or database messages (table/column oracle, backend details).
            var logger = httpContext.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger("Autheris.Api.Endpoints.ArrowExport");
            var traceId = httpContext.TraceIdentifier;

            if (SqlCompilerErrorMapper.TryMap(ex, out var mapping))
            {
                SqlCompilerErrorMapper.RecordOutcome(mapping);
                Dictionary<string, object?>? mappedExt = new Dictionary<string, object?> { ["errorCode"] = mapping.Code };
                SqlErrorResponse.AddMappedExtensions(ref mappedExt, mapping);
                SqlErrorResponse.AddFigureExtensions(ref mappedExt, httpContext, ex, mapping);
                if (ex is Autheris.Domain.Exceptions.HitLStepUpRequiredException stepUp)
                {
                    mappedExt ??= new Dictionary<string, object?>();
                    mappedExt["ticketId"] = stepUp.TicketId;
                }
                var ext = mappedExt;

                return ApiProblems.Problem(
                    mapping.Status,
                    mapping.Code,
                    mapping.Title,
                    httpContext,
                    mapping.Title,
                    ext);
            }

            switch (ex)
            {
                case System.Security.SecurityException secEx:
                    logger?.LogWarning(secEx, "Arrow export rejected by security policy. TraceId={TraceId}", traceId);
                    return ApiProblems.Problem(StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, WebSqlEndpoints.GenericForbiddenMessage, httpContext, "Forbidden", new Dictionary<string, object?> { ["traceId"] = traceId });
                case ArgumentException argEx:
                    logger?.LogWarning(argEx, "Arrow export bad request. TraceId={TraceId}", traceId);
                    return ApiProblems.Problem(StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, WebSqlEndpoints.GenericBadRequestMessage, httpContext, "Bad Request", new Dictionary<string, object?> { ["traceId"] = traceId });
                default:
                    logger?.LogError(ex, "Arrow export failed. TraceId={TraceId}", traceId);
                    return ApiProblems.Problem(StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, "The export could not be completed.", httpContext, "Internal Server Error", new Dictionary<string, object?> { ["traceId"] = traceId });
            }
        }
    }

    /// <summary>Gateway:RowLimits:ArrowExport (falling back to WebSql), never above Arrow:MaxExportRows.</summary>
    private static SqlRowLimit ArrowExportRowLimit(GatewayOptions? options)
    {
        var limit = SqlRowLimit.For(options?.WebSql ?? new WebSqlOptions(), options?.RowLimits?.ArrowExport);
        long maxExportRows = options?.Arrow?.MaxExportRows ?? 0;
        return maxExportRows > 0 ? limit.CappedAt(maxExportRows) : limit;
    }

    /// <summary>
    /// True when the decision point allows an <see cref="Autheris.Application.Policy.Pdp.AccessTransport.ArrowExport"/> read on the named
    /// table and on every table <paramref name="sql"/> references. A statement that cannot be analyzed, references no table, names an
    /// unknown table or meets a failing decision point is not permitted.
    /// </summary>
    internal static async Task<bool> IsReadPermittedAsync(HttpContext httpContext, TableIdentifier? tableId, string? sql, CancellationToken ct)
    {
        var services = httpContext.RequestServices;
        var pdp = services?.GetService<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
        var repository = services?.GetService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>();
        if (pdp == null || repository == null)
        {
            return false;
        }

        var targets = new List<TableIdentifier>();
        if (tableId.HasValue)
        {
            targets.Add(tableId.Value);
        }

        if (!string.IsNullOrWhiteSpace(sql))
        {
            var engine = services!.GetService<TrinoSqlEngine.ISqlEngine>();
            if (engine == null)
            {
                return false;
            }

            IReadOnlyList<TrinoSqlEngine.Analysis.TableAccessTarget> referencedTables;
            try
            {
                referencedTables = (await engine.AnalyzeAsync(sql.AsMemory(), cancellationToken: ct).ConfigureAwait(false)).ReferencedTables;
            }
            catch (Exception) when (!ct.IsCancellationRequested)
            {
                // A syntax error surfaces as a ParseCanceledException (an OperationCanceledException): it denies, it is no cancellation.
                return false;
            }

            foreach (var target in referencedTables)
            {
                if (!TableIdentifierNormalizer.TryNormalize(target.FullName, out var normalized))
                {
                    return false;
                }

                // A short product name is expanded to the object the execution reads.
                targets.Add(RequestCatalogNames.Expand(httpContext, normalized));
            }
        }

        if (targets.Count == 0)
        {
            return false;
        }

        try
        {
            var subject = httpContext.GetSecurityContext();
            foreach (var target in targets)
            {
                var metadata = await repository.GetTableMetadataAsync(target, ct).ConfigureAwait(false);
                if (metadata == null)
                {
                    return false;
                }

                var decision = await pdp.DecideAsync(
                    new Autheris.Application.Policy.Pdp.AccessRequest(
                        subject, metadata, Autheris.Application.Policy.Pdp.AccessOperation.Read, Autheris.Application.Policy.Pdp.AccessTransport.ArrowExport),
                    ct).ConfigureAwait(false);
                if (!decision.IsAllowed)
                {
                    return false;
                }
            }
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return false;
        }

        return true;
    }
}
