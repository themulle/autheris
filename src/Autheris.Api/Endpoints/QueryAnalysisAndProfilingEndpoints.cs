namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Support;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Exceptions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// HTTP request payload for <c>POST /api/v1/governance/queries/analyze</c> (Issue #79).
/// </summary>
public sealed record AnalyzeQueriesHttpRequest(
    IReadOnlyList<QueryAnalysisItem> Queries,
    string? TargetSubjectId = null,
    IReadOnlyList<string>? TargetRoles = null,
    string? TargetScope = null);

/// <summary>
/// HTTP request payload for <c>POST /api/v1/consents/bundle</c> (Issue #79).
/// </summary>
public sealed record SubmitBundledConsentHttpRequest(
    IReadOnlyList<RequestableConsentItem> Items,
    string Purpose,
    string? ConsumerReference = null,
    DateTimeOffset? RequestedUntilUtc = null);

/// <summary>
/// Issues #79 &amp; #80: Zero-read static query analysis, bundled per-Data-Owner consent requests,
/// and governed sample rows endpoint.
/// </summary>
public static class QueryAnalysisAndProfilingEndpoints
{
    /// <param name="mapSampleRows">
    /// 115 C-115-1: the sample-rows route returns rows, so it belongs to the REST data family and is mapped only while
    /// <c>Gateway:RestApi:DataEndpoint:Enabled</c> is on.
    /// </param>
    /// <param name="mapQueryAnalysis">
    /// Whether to map <c>POST /api/v1/governance/queries/analyze</c> (always enabled in production; parameterized for endpoint tests).
    /// </param>
    public static IEndpointRouteBuilder MapQueryAnalysisAndProfilingEndpoints(
        this IEndpointRouteBuilder app,
        bool mapSampleRows = true,
        bool mapQueryAnalysis = true)
    {
        if (mapQueryAnalysis)
        {
            app.MapPost("/api/v1/governance/queries/analyze", HandleAnalyzeQueriesAsync)
                .WithName("AnalyzeQueriesStatic")
                .WithReadOnlyTokenAccess(HttpMethods.Post)
                .RequireAuthorization()
                .WithAudit(AuditLevel.Summarized, AuditEventTypes.QueryAnalysisEvaluated);
        }

        app.MapPost("/api/v1/consents/bundle", HandleSubmitBundledConsentAsync)
            .WithName("SubmitBundledConsentRequest")
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.ConsentRequested);

        if (mapSampleRows)
        {
            // Issue #447: sample-rows reads live rows through the C3 choke point, so the route carries the REST ingress.
            var ingress = app.MapGroup("").WithIngressTransport(Autheris.Domain.Options.DataSources.DataSourceTransportFlags.Rest);
            ingress.MapGet("/api/v1/catalog/datasets/{dataset}/sample-rows", HandleSampleRowsAsync)
                .WithName("GetDatasetSampleRows")
                .RequireAuthorization()
                .WithAudit(AuditLevel.Summarized, AuditEventTypes.MetadataSampleRead);
        }

        return app;
    }

    internal static async Task<IResult> HandleAnalyzeQueriesAsync(
        [FromBody] AnalyzeQueriesHttpRequest? request,
        HttpContext httpContext,
        IQueryAnalysisService analysisService,
        CancellationToken ct)
    {
        if (request?.Queries is null || request.Queries.Count == 0)
        {
            return SafeErrorResults.BadRequest("INVALID_ANALYSIS_REQUEST", "At least one query item is required.", httpContext);
        }

        if (request.Queries.Count > QueryAnalysisService.MaxItemsPerRequest)
        {
            return SafeErrorResults.BadRequest(
                "INVALID_ANALYSIS_REQUEST",
                $"At most {QueryAnalysisService.MaxItemsPerRequest.ToString(System.Globalization.CultureInfo.InvariantCulture)} query items are allowed per request.",
                httpContext);
        }

        var pageError = ValidateAnalysisPages(request.Queries, httpContext.RequestServices?.GetService<Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>>()?.Value);
        if (pageError is not null)
        {
            return SafeErrorResults.BadRequest("INVALID_ANALYSIS_REQUEST", pageError, httpContext);
        }

        if (ValidateMaskedAggregates(request.Queries) is { } maskedAggregatesError)
        {
            return SafeErrorResults.BadRequest("INVALID_ANALYSIS_REQUEST", maskedAggregatesError, httpContext);
        }

        // A target subject or target roles make the request a simulation, whatever subject id is sent (the caller's own SID included):
        // the roles are asserted by the client, so the simulation privilege is required before any synthetic identity is built.
        var hasTargetSubject = !string.IsNullOrWhiteSpace(request.TargetSubjectId);
        var hasTargetRoles = request.TargetRoles is { Count: > 0 };
        ClaimsPrincipal? targetPrincipal = null;
        if (hasTargetSubject || hasTargetRoles)
        {
            if (!QueryAnalysisService.HasSimulatePrivilege(httpContext.User))
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status403Forbidden,
                    "FORBIDDEN",
                    "Evaluating queries for a target principal requires the 'Governance.Simulate' functional right or the 'GovernanceAdmin' role.",
                    httpContext);
            }

            if (!hasTargetSubject)
            {
                return SafeErrorResults.BadRequest("INVALID_ANALYSIS_REQUEST", "TargetRoles requires TargetSubjectId.", httpContext);
            }
            targetPrincipal = QueryAnalysisService.CreateSimulatedTargetPrincipal(request.TargetSubjectId!, request.TargetRoles);
        }

        try
        {
            var result = request.TargetScope is null
                ? await analysisService.AnalyzeQueriesAsync(
                    request.Queries,
                    httpContext.User,
                    targetPrincipal,
                    ct).ConfigureAwait(false)
                : await analysisService.AnalyzeQueriesAsync(
                    request.Queries,
                    httpContext.User,
                    targetPrincipal,
                    request.TargetScope,
                    ct).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(request.TargetScope))
            {
                httpContext.Features.Get<AuditContext>()?.AdditionalDetails["target_scope"] =
                    Autheris.Domain.Security.ScopeNames.ToBareName(request.TargetScope.Trim());
            }

            return Results.Ok(result);
        }
        catch (ArgumentException ex)
        {
            if (request.TargetScope is not null)
            {
                httpContext.Features.Get<AuditContext>()?.AdditionalDetails["target_scope"] = "INVALID";
            }

            SafeErrorResults.LogFailure(httpContext, ex, "INVALID_TARGET_SCOPE");
            return SafeErrorResults.BadRequest("INVALID_TARGET_SCOPE", "The requested targetScope is invalid or not in the configured allowlist.", httpContext);
        }
        catch (HitLStepUpRequiredException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, ApiErrorCodes.StepUpRequired);
            return SafeErrorResults.Problem(
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                HitLStepUpRequiredException.FixedMessage,
                httpContext,
                new Dictionary<string, object?> { ["ticketId"] = ex.TicketId });
        }
        catch (UnauthorizedAccessException ex)
        {
            if (request.TargetScope is not null)
            {
                httpContext.Features.Get<AuditContext>()?.AdditionalDetails["target_scope"] = "DENIED";
            }

            SafeErrorResults.LogFailure(httpContext, ex, "FORBIDDEN");
            return SafeErrorResults.Problem(StatusCodes.Status403Forbidden, "FORBIDDEN", "Access denied by governance policy.", httpContext);
        }
    }

    /// <summary>The fixed error text of an invalid <c>maskedAggregates</c> option on an analysis item, or null. Never echoes input.</summary>
    private static string? ValidateMaskedAggregates(IReadOnlyList<QueryAnalysisItem> items)
    {
        foreach (var item in items)
        {
            if (item?.MaskedAggregates is null) continue;
            if (!Autheris.Application.Sql.MaskedAggregatesOption.TryParse(item.MaskedAggregates, out _)) return Autheris.Application.Sql.MaskedAggregatesOption.InvalidMessage;
            if (string.IsNullOrWhiteSpace(item.SqlQuery) || !string.IsNullOrWhiteSpace(item.GraphQlQuery) || item.SqlEndpoint is not null || item.StoredProcedure is not null)
            {
                return "The 'maskedAggregates' option is only supported on SQL query items.";
            }
        }

        return null;
    }

    /// <summary>The fixed error text of an invalid page request on an analysis item, or null. Never echoes input.</summary>
    private static string? ValidateAnalysisPages(IReadOnlyList<QueryAnalysisItem> items, Autheris.Domain.Options.GatewayOptions? options)
    {
        var webSql = options?.WebSql ?? new Autheris.Domain.Options.WebSqlOptions();
        long maxRows = Autheris.Application.Sql.SqlRowLimit.For(webSql).MaxAllowedRows;
        long maxOffset = webSql.Paging?.MaxOffset ?? 10_000;
        foreach (var item in items)
        {
            if (item is null || (item.PageSize is null && item.PageOffset is null))
            {
                continue;
            }

            if (options is null)
            {
                // Fail closed: the page limits cannot be checked without the configured options.
                return "Page fields are not available.";
            }

            if (string.IsNullOrWhiteSpace(item.SqlQuery) || !string.IsNullOrWhiteSpace(item.GraphQlQuery) || item.SqlEndpoint is not null || item.StoredProcedure is not null)
            {
                return "Page fields are only supported on SQL query items.";
            }

            if (item.PageSize is null)
            {
                return "Page offset requires a page size.";
            }

            if (item.PageSize < 1 || (maxRows > 0 && item.PageSize > maxRows) || item.PageSize > int.MaxValue)
            {
                return maxRows > 0
                    ? $"Page size must be between 1 and {maxRows}."
                    : "Page size must be at least 1.";
            }

            if (item.PageOffset is < 0 || item.PageOffset > maxOffset)
            {
                return $"Page offset must be between 0 and {maxOffset}.";
            }
        }

        return null;
    }

    internal static async Task<IResult> HandleSubmitBundledConsentAsync(
        [FromBody] SubmitBundledConsentHttpRequest? request,
        HttpContext httpContext,
        IBundledConsentRequestService bundledConsentService,
        CancellationToken ct)
    {
        if (request?.Items is null || request.Items.Count == 0)
        {
            return SafeErrorResults.BadRequest("INVALID_CONSENT_BUNDLE", "At least one consent item is required.", httpContext);
        }

        try
        {
            var result = await bundledConsentService.SubmitBundledRequestAsync(
                httpContext.User,
                new BundledConsentRequest(
                    Items: request.Items,
                    Purpose: request.Purpose,
                    ConsumerReference: request.ConsumerReference,
                    RequestedUntilUtc: request.RequestedUntilUtc),
                ct).ConfigureAwait(false);

            return Results.Ok(result);
        }
        catch (KeyNotFoundException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, "NOT_FOUND");
            return SafeErrorResults.Problem(StatusCodes.Status404NotFound, "NOT_FOUND", "One or more requested datasets were not found.", httpContext);
        }
        catch (HitLStepUpRequiredException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, ApiErrorCodes.StepUpRequired);
            return SafeErrorResults.Problem(
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                HitLStepUpRequiredException.FixedMessage,
                httpContext,
                new Dictionary<string, object?> { ["ticketId"] = ex.TicketId });
        }
        catch (UnauthorizedAccessException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, "FORBIDDEN");
            return SafeErrorResults.Problem(StatusCodes.Status403Forbidden, "FORBIDDEN", "Access denied by governance policy.", httpContext);
        }
        catch (ConsentRequestException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, ex.Code);
            if (string.Equals(ex.Code, "FORBIDDEN", StringComparison.OrdinalIgnoreCase))
            {
                return SafeErrorResults.Problem(StatusCodes.Status403Forbidden, "FORBIDDEN", "You are not permitted to submit this consent request.", httpContext);
            }

            if (string.Equals(ex.Code, "RATE_LIMIT_EXCEEDED", StringComparison.OrdinalIgnoreCase))
            {
                if (ex.RetryAfterSeconds is { } retryAfter && !httpContext.Response.HasStarted)
                {
                    httpContext.Response.Headers.RetryAfter = retryAfter.ToString(System.Globalization.CultureInfo.InvariantCulture);
                }

                return SafeErrorResults.Problem(StatusCodes.Status429TooManyRequests, "RATE_LIMIT_EXCEEDED", "Consent request rate limit exceeded. Please retry later.", httpContext);
            }

            return SafeErrorResults.BadRequest(ex.Code, "Bundled consent request failed validation.", httpContext);
        }
        catch (GrantPolicyViolationException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, ex.ErrorCode);
            return SafeErrorResults.BadRequest(ex.ErrorCode, "Bundled consent request violates grant policy.", httpContext);
        }
    }

    internal static async Task<IResult> HandleSampleRowsAsync(
        string dataset,
        [FromQuery] int? count,
        HttpContext httpContext,
        IMcpDatasetCatalog mcpCatalog,
        [FromServices] Autheris.Application.DataSources.IDataSourceTransportGate transportGate,
        CancellationToken ct)
    {
        // The client names the source in the dataset id: a disabled and an unknown source are denied alike by the transport gate,
        // before the catalog (which would hide the table and answer with the generic access denial).
        // A malformed address is a 400 before any gate or lookup, and the input is never echoed.
        if (!Autheris.Domain.Common.DatasetId.TryParse(dataset, out var requested))
        {
            return SafeErrorResults.BadRequest(ApiErrorCodes.BadRequest, "The dataset identifier is invalid.", httpContext);
        }

        await transportGate.EnsureCatalogSourceAsync(requested.Domain, ct).ConfigureAwait(false);

        try
        {
            var result = await mcpCatalog.SampleRowsAsync(
                httpContext.User,
                dataset,
                count ?? 5,
                ct).ConfigureAwait(false);

            return Results.Ok(result);
        }
        catch (KeyNotFoundException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, "NOT_FOUND");
            return SafeErrorResults.Problem(StatusCodes.Status404NotFound, "NOT_FOUND", "Requested dataset was not found.", httpContext);
        }
        catch (HitLStepUpRequiredException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, ApiErrorCodes.StepUpRequired);
            return SafeErrorResults.Problem(
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                HitLStepUpRequiredException.FixedMessage,
                httpContext,
                new Dictionary<string, object?> { ["ticketId"] = ex.TicketId });
        }
        catch (UnauthorizedAccessException ex)
        {
            SafeErrorResults.LogFailure(httpContext, ex, "FORBIDDEN");
            return SafeErrorResults.Problem(StatusCodes.Status403Forbidden, "FORBIDDEN", "Access denied by governance policy.", httpContext);
        }
    }
}
