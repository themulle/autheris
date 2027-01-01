namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

internal static partial class DbtEndpoints
{

    private static readonly JsonSerializerOptions DecisionJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
    };

    private const long MaxDecisionBodyBytes = 16 * 1024;

    /// <summary>Body of a proposal decision: <c>action</c> is <c>APPROVE</c> or <c>REJECT</c>; the service records no reason, so none is accepted.</summary>
    internal sealed record DbtProposalDecisionRequest(string? Action);

    /// <summary>
    /// Decides a proposal. dbt proposals change global masking metadata, so only a global governance administrator may decide
    /// (APPROVE and REJECT share the gate); the body is read and the action parsed only afterwards.
    /// </summary>
    internal static async Task<IResult> HandleProposalDecisionAsync(
        [FromServices] IModuleRequestContext requestContext,
        Guid id,
        [FromServices] IDbtMetadataIngestionService dbtService,
        HttpContext context)
    {
        if (!requestContext.IsGlobalGovernanceAdmin(context.User))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // EP-13: the decision is attributed to the canonical caller identity (SID), never to a display name or a placeholder.
        var user = requestContext.GetCallerIdentity(context);
        if (string.IsNullOrWhiteSpace(user))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        const string invalidDecision = "The decision request is invalid; the action must be APPROVE or REJECT.";
        var (json, readError) = await requestContext.TryReadBodyAsync(context.Request, MaxDecisionBodyBytes, "The decision body exceeds the maximum allowed size (16 KB).", context.RequestAborted);
        if (json == null)
        {
            return readError!;
        }

        DbtProposalDecisionRequest? body = null;
        if (!string.IsNullOrWhiteSpace(json))
        {
            try
            {
                body = JsonSerializer.Deserialize<DbtProposalDecisionRequest>(json, DecisionJsonOptions);
            }
            catch (JsonException)
            {
                body = null;
            }
        }

        var isApprove = string.Equals(body?.Action, "APPROVE", StringComparison.Ordinal);
        var isReject = string.Equals(body?.Action, "REJECT", StringComparison.Ordinal);
        if (!isApprove && !isReject)
        {
            return requestContext.BadRequest("BAD_REQUEST", invalidDecision, context);
        }

        try
        {
            if (isApprove)
            {
                return Results.Ok(await dbtService.ApproveProposalAsync(id, user, context.RequestAborted));
            }

            var rejected = await dbtService.RejectProposalAsync(id, user, context.RequestAborted);
            context.Features.Get<AuditContext>()?.Allow(AuditEventTypes.ConsentDenied);
            return Results.Ok(rejected);
        }
        catch (KeyNotFoundException)
        {
            return requestContext.NotFound("The proposal was not found.", context);
        }
        catch (InvalidOperationException ex)
        {
            // R-EXT-1: not pending, not applicable (RLS) or blocked by the ratchet; the status is unchanged.
            LogFailure(context, ex, "DBT_PROPOSAL_CONFLICT");
            return requestContext.Problem(
                StatusCodes.Status409Conflict,
                "DBT_PROPOSAL_CONFLICT",
                isApprove ? "The proposal cannot be approved in its current state." : "The proposal cannot be rejected in its current state.",
                context);
        }
    }

    public static void MapEndpoints(IModuleEndpointRegistrar endpoints, long maxManifestBytes = DbtModuleOptions.DefaultMaxManifestBytes)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var validatedMaxManifestBytes = DbtModuleOptions.ValidateLimit(maxManifestBytes);
        var app = endpoints.MapGroup(ApiRoutes.DbtIntegration);

        // dbt Ingestion & Exposure Endpoints (F-DATA-11)
        app.MapPost("/sync", HandleSyncAsync)
          .WithModuleRequestBodyLimit(validatedMaxManifestBytes) // SEC M-01: explicit large-body exception to the global Kestrel limit
          .WithModuleAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        // dbt Governance Ingestion Endpoint (R-24)
        app.MapPost("/governance", HandleGovernanceAsync)
          .WithModuleRequestBodyLimit(validatedMaxManifestBytes)
          .WithModuleAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        app.MapGet("/exposures", async (
            [FromServices] IModuleRequestContext requestContext,
            [FromServices] IDbtExposurePublisher exposurePublisher,
            HttpContext context) =>
        {
            // Review E-7: dbt state is global and carries no table ownership; a plain DataOwner role may not read it.
            var isPrivileged = requestContext.IsGlobalGovernanceAdmin(context.User);
            if (!isPrivileged)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var yaml = await exposurePublisher.GenerateExposuresYamlAsync(context.RequestAborted);
            return Results.Content(yaml, "text/yaml; charset=utf-8");
        }).WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        app.MapGet("/proposals", ListProposalsAsync)
          .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        app.MapPost("/proposals/{id:guid}/decision", HandleProposalDecisionAsync)
          .WithModuleAudit(AuditLevel.Full, AuditEventTypes.ConsentApproved)
          .WithModuleIdempotencyKey();

        // dbt Health & Circuit Breaker Endpoints (F-DBT-1)
        app.MapPost("/run-results", async (
            [FromServices] IModuleRequestContext requestContext,
            HttpContext context,
            [FromServices] IDbtHealthCircuitBreaker circuitBreaker) =>
        {
            // Review E-7: this endpoint changes global state (metadata, quarantine); a DataOwner role is not enough because
            // it carries no table ownership here. Only global governance administrators or the dedicated DbtAdmin role.
            var isPrivileged = requestContext.IsGlobalGovernanceAdmin(context.User) ||
                               Autheris.Application.Security.ControlPlanePrivileges.IsDbtAdministrator(context.User);
            if (!isPrivileged)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            // SEC M-07: Server-side body limit instead of a bypassable Content-Length check.
            const string runResultsTooLarge = "Run results payload exceeds maximum allowed size (50 MB).";
            var limitError = requestContext.TryApplyBodyLimit(context.Request, 50 * 1024 * 1024, runResultsTooLarge);
            if (limitError != null)
            {
                return limitError;
            }

            return await requestContext.WithBodyLimitAsync(async () =>
            {
                var report = await circuitBreaker.RecordRunResultsAsync(context.Request.Body, context.RequestAborted);
                return Results.Ok(report);
            }, runResultsTooLarge);
        })
          .WithModuleRequestBodyLimit(50 * 1024 * 1024) // SEC M-01: explicit large-body exception to the global Kestrel limit
          .WithModuleAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        app.MapGet("/health", HandleGetHealthAsync)
          .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        app.MapPost("/health/reset", HandleResetHealthAsync)
          .WithModuleAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        // Wave 4 / Issue #38: dbt Semantic Manifest Ingestion & Metrics Catalog
        app.MapPost("/semantic-manifest", HandleImportSemanticManifestAsync)
          .WithModuleRequestBodyLimit(10 * 1024 * 1024)
          .WithModuleAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);
    }

    private const int MaxAuditedCreatedTables = 100;
    private const int MaxAuditedReleasedColumns = 500;
    private const int MaxAuditedWarnings = 50;
    private const int MaxAuditedWarningLength = 512;
    private const int LargeSyncCompactionThreshold = 500;
    internal const int MaxConcurrentIngestions = 4;
    private static readonly TimeSpan IngestionAcquireTimeout = TimeSpan.FromMilliseconds(200);
    private static readonly SemaphoreSlim IngestionConcurrencyLimiter = new(MaxConcurrentIngestions, MaxConcurrentIngestions);
    internal static readonly TimeSpan CompactionCooldown = TimeSpan.FromMinutes(5);
    private static long _lastCompactionTickMs = long.MinValue;

    internal static async Task<IResult> RunBoundedIngestionAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        Func<Task<IResult>> action,
        SemaphoreSlim? limiter = null,
        TimeSpan? waitTimeout = null)
    {
        var gate = limiter ?? IngestionConcurrencyLimiter;
        var timeout = waitTimeout ?? IngestionAcquireTimeout;
        // Intended: the concurrency cap is process-wide. A busy gateway answers 429 instead of queueing manifests in memory.
        if (!await gate.WaitAsync(timeout, context.RequestAborted).ConfigureAwait(false))
        {
            return requestContext.Problem(
                StatusCodes.Status429TooManyRequests,
                "DBT_INGESTION_BUSY",
                "Too many concurrent dbt ingestion requests are active. Retry later.",
                context);
        }

        try
        {
            return await action().ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }

    internal static bool TryClaimCompactionWindow(long nowMs, ref long lastTickMs, long cooldownMs)
    {
        while (true)
        {
            var previous = Volatile.Read(ref lastTickMs);
            if (previous != long.MinValue && nowMs - previous < cooldownMs)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref lastTickMs, nowMs, previous) == previous)
            {
                return true;
            }
        }
    }

    private static void ReclaimLargeSyncMemory()
    {
        if (!TryClaimCompactionWindow(Environment.TickCount64, ref _lastCompactionTickMs, (long)CompactionCooldown.TotalMilliseconds))
        {
            return;
        }

        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, blocking: false, compacting: false);
    }

    private static IResult HandleInsufficientMemory(
        HttpContext context,
        IModuleRequestContext requestContext,
        OutOfMemoryException ex,
        string detail)
    {
        LogFailure(context, ex, "INSUFFICIENT_MEMORY");
        ReclaimLargeSyncMemory();
        return requestContext.Problem(
            StatusCodes.Status503ServiceUnavailable,
            "INSUFFICIENT_MEMORY",
            detail,
            context);
    }

    /// <summary>Logs the original exception server-side (never returned to the client).</summary>
    private static void LogFailure(HttpContext context, Exception exception, string code)
    {
        context.RequestServices.GetService<ILoggerFactory>()?
            .CreateLogger(typeof(DbtEndpoints).FullName!)
            .LogWarning(exception, "Request failed with code {ErrorCode} (trace {TraceId}).", code, context.TraceIdentifier);
    }

    private static readonly string[] KnownLegacyProtectionTokens = ["1_public", "2_internal", "3_confidential", "4_secret"];

    private static string[] ExtractLegacyProtectionTokens(IReadOnlyList<string> deprecationWarnings)
    {
        if (deprecationWarnings.Count == 0)
        {
            return [];
        }

        List<string>? tokens = null;
        foreach (var token in KnownLegacyProtectionTokens)
        {
            if (deprecationWarnings.Any(w => w.Contains(token, StringComparison.OrdinalIgnoreCase)))
            {
                tokens ??= [];
                tokens.Add(token);
            }
        }

        return tokens?.ToArray() ?? [];
    }

    private static string SanitizeAuditWarning(string? warning)
    {
        if (string.IsNullOrEmpty(warning))
        {
            return string.Empty;
        }

        var length = Math.Min(warning.Length, MaxAuditedWarningLength);
        var sanitized = string.Create(length, warning, static (span, source) =>
        {
            for (var i = 0; i < span.Length; i++)
            {
                var c = source[i];
                span[i] = char.IsControl(c) || c is '\u2028' or '\u2029' ? '_' : c;
            }
        });
        return warning.Length > MaxAuditedWarningLength ? sanitized + "..." : sanitized;
    }

    /// <summary>Issue #282: the created table names (capped) and counts go into the audit entry; never columns or secrets.</summary>
    internal static void WriteSyncAudit(
        HttpContext context,
        DbtSyncResult? result,
        bool dryRun,
        bool rebindOrphaned = false,
        bool updateDisplayNames = false,
        bool deactivateOrphaned = false,
        bool addColumns = true)
    {
        if (context.Features.Get<AuditContext>() is not { } auditContext)
        {
            return;
        }

        var created = result?.CreatedTables ?? [];
        var rebound = result?.Rebound ?? [];
        var warnings = result?.Warnings ?? [];
        var deprecationWarnings = result?.DeprecationWarnings ?? [];
        auditContext.AdditionalDetails["dry_run"] = dryRun;
        auditContext.AdditionalDetails["created_tables_count"] = created.Count;
        auditContext.AdditionalDetails["created_tables"] = created.Count > MaxAuditedCreatedTables
            ? created.Take(MaxAuditedCreatedTables).ToArray()
            : created.ToArray();
        auditContext.AdditionalDetails["created_tables_truncated"] = created.Count > MaxAuditedCreatedTables;
        auditContext.AdditionalDetails["skipped_items_count"] = result?.SkippedItems.Count ?? 0;
        auditContext.AdditionalDetails["add_new_fields"] = addColumns;
        auditContext.AdditionalDetails["new_fields_count"] = result?.AddedColumnsCount ?? 0;
        auditContext.AdditionalDetails["new_fields_tables"] = (result?.AddedColumns ?? []).Select(static c => c.Table).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxAuditedCreatedTables).ToArray();
        auditContext.AdditionalDetails["skipped_fields_count"] = result?.SkippedColumnsCount ?? 0;
        auditContext.AdditionalDetails["skipped_relations_total"] = result?.SkippedRelationsTotal ?? 0;
        auditContext.AdditionalDetails["removed_relations_count"] = result?.RemovedRelationsCount ?? 0;
        auditContext.AdditionalDetails["rebind_orphaned"] = rebindOrphaned;
        auditContext.AdditionalDetails["rebound_count"] = result?.ReboundCount ?? 0;
        auditContext.AdditionalDetails["skipped_by_precedence_count"] = result?.SkippedByPrecedenceCount ?? 0;
        auditContext.AdditionalDetails["rebound_tables"] = rebound.Count > MaxAuditedCreatedTables
            ? rebound.Take(MaxAuditedCreatedTables).Select(static r => r.Table).ToArray()
            : rebound.Select(static r => r.Table).ToArray();
        auditContext.AdditionalDetails["rebound_truncated"] = result?.ReboundTruncated ?? false;
        auditContext.AdditionalDetails["update_display_names"] = updateDisplayNames;
        auditContext.AdditionalDetails["renamed_count"] = result?.RenamedCount ?? 0;
        auditContext.AdditionalDetails["orphaned_count"] = result?.OrphanedCount ?? 0;
        auditContext.AdditionalDetails["deactivate_orphaned"] = deactivateOrphaned;
        auditContext.AdditionalDetails["deactivated_count"] = result?.DeactivatedCount ?? 0;
        auditContext.AdditionalDetails["warnings_count"] = warnings.Count;
        auditContext.AdditionalDetails["warnings"] = warnings.Count > MaxAuditedWarnings
            ? warnings.Take(MaxAuditedWarnings).Select(SanitizeAuditWarning).ToArray()
            : warnings.Select(SanitizeAuditWarning).ToArray();
        auditContext.AdditionalDetails["warnings_truncated"] = warnings.Count > MaxAuditedWarnings;
        auditContext.AdditionalDetails["deprecation_warnings_count"] = result?.DeprecationWarningsCount ?? deprecationWarnings.Count;
        auditContext.AdditionalDetails["deprecation_warnings_truncated"] =
            result?.DeprecationWarningsTruncated ?? deprecationWarnings.Count > MaxAuditedCreatedTables;
        auditContext.AdditionalDetails["legacy_protection_tokens"] = ExtractLegacyProtectionTokens(deprecationWarnings);
    }

    /// <summary>The columns a governance import released go into the audit entry by name (capped), so it shows who made them readable.</summary>
    private static void WriteReleasedColumnsAudit(HttpContext context, DbtGovernanceSyncResult result, bool dryRun)
    {
        if (context.Features.Get<AuditContext>() is { } auditContext)
        {
            auditContext.AdditionalDetails["dry_run"] = dryRun;
            auditContext.AdditionalDetails["released_fields_count"] = result.ReleasedColumnsCount;
            auditContext.AdditionalDetails["released_fields"] = result.ReleasedColumns.Take(MaxAuditedReleasedColumns).Select(static c => $"{c.Table}.{c.Column}").ToArray();
        }
    }

    internal static async Task<IResult> HandleGovernanceAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] IDbtMetadataIngestionService dbtService)
    {
        if (!TryReadDryRun(context, requestContext, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        // The direct governance import writes masking rules, sensitivities, virtual filters and access profiles; the DbtAdmin
        // role alone (manifest / run-results automation) does not authorize it. Global governance administrators only (OD-9).
        if (!requestContext.IsGlobalGovernanceAdmin(context.User))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // Virtual filters and access profiles are saved as the calling user (never as the sync, so the approval workflow
        // applies).
        Autheris.Domain.Security.SecurityPrincipalContext security;
        try
        {
            security = requestContext.GetSecurityContext(context);
        }
        catch (UnauthorizedAccessException)
        {
            // Authenticated without a resolvable SID: refused (403) instead of surfacing as a 500.
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // The actor carries the caller's roles, groups and Data Governance capacity, like every other writer of virtual filters and profiles.
        var actorRoles = new HashSet<string>(security.Roles, StringComparer.OrdinalIgnoreCase);

        var actorGroups = security.GroupResolutionStatus == Autheris.Domain.Identity.GroupResolutionStatus.Complete
            ? security.GroupSids.Select(g => g.Value).ToArray()
            : null;
        var capabilities = context.RequestServices.GetService<Autheris.Application.Common.Interfaces.IGovernanceCapabilities>();
        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(
                security.UserSid, IsSync: false, context.User?.GetUserIdentifiers(), actorRoles, actorGroups,
                IsDataGovernance: capabilities is not null && capabilities.IsGovernance(context.User)),
            IsGatewayAdministrator: Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(context.User),
            IsGovernanceAdmin: requestContext.IsGlobalGovernanceAdmin(context.User));

        var maxManifestBytes = DbtPayloadStreamHelper.ResolveMaxManifestBytes(context);
        var governanceTooLarge = DbtPayloadStreamHelper.FormatTooLargeMessage("Governance file size", maxManifestBytes);
        if (!DbtPayloadStreamHelper.TryOpenPayloadStream(
                context,
                requestContext,
                maxManifestBytes,
                governanceTooLarge,
                out var preparedPayload,
                out var openError))
        {
            return openError!;
        }

        var replace = (context.Request.Query.ContainsKey("replace") &&
                       bool.TryParse(context.Request.Query["replace"], out var rep) && rep) ||
                      string.Equals(context.Request.Query["mode"], "replace", StringComparison.OrdinalIgnoreCase);

        try
        {
            await using var payload = preparedPayload!;
            return await RunBoundedIngestionAsync(context, requestContext, () =>
                requestContext.WithBodyLimitAsync(async () =>
                {
                    try
                    {
                        var result = await dbtService.IngestGovernanceStreamAsync(payload.Stream, caller, dryRun, replace, context.RequestAborted);
                        WriteReleasedColumnsAudit(context, result, dryRun);
                        return result.Success ? Results.Ok(result) : Results.BadRequest(result);
                    }
                    catch (DbtManifestSubtreeTooLargeException ex)
                    {
                        LogFailure(context, ex, ex.ReasonCode);
                        return requestContext.BadRequest(ex.ReasonCode, "A JSON subtree in the governance payload exceeds the maximum allowed size.", context);
                    }
                    catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
                    {
                        LogFailure(context, ex, "BAD_REQUEST");
                        return requestContext.BadRequest("BAD_REQUEST", "Invalid or corrupt gzip request body.", context);
                    }
                    catch (JsonException ex)
                    {
                        LogFailure(context, ex, "INVALID_JSON");
                        return requestContext.BadRequest("INVALID_JSON", "The governance payload is not valid JSON.", context);
                    }
                }, governanceTooLarge));
        }
        catch (OutOfMemoryException ex)
        {
            return HandleInsufficientMemory(context, requestContext, ex, "Insufficient memory to process the dbt governance payload. Retry later or increase gateway memory.");
        }
    }

    /// <summary>Strict <c>dryRun</c> parsing: only one <c>true</c> or <c>false</c> is valid, anything else is a 400 so a typo never applies.</summary>
    private static bool TryReadDryRun(HttpContext context, IModuleRequestContext requestContext, out bool dryRun, out IResult? error)
    {
        dryRun = false;
        error = null;
        var values = context.Request.Query["dryRun"];
        if (values.Count == 0)
        {
            return true;
        }

        if (values.Count == 1 && bool.TryParse(values[0], out dryRun) &&
            (string.Equals(values[0], "true", StringComparison.OrdinalIgnoreCase) || string.Equals(values[0], "false", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        dryRun = false;
        error = requestContext.BadRequest("BAD_REQUEST", "dryRun must be 'true' or 'false'.", context);
        return false;
    }

    internal static async Task<IResult> HandleSyncAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] IDbtMetadataIngestionService dbtService)
    {
        if (!TryReadDryRun(context, requestContext, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        // Review E-7: this endpoint changes global state (metadata, quarantine); a DataOwner role is not enough because
        // it carries no table ownership here. Only global governance administrators or the dedicated DbtAdmin role.
        var isGatewayAdmin = Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(context.User);
        if (!Autheris.Application.Security.ControlPlanePrivileges.MayRunDbtImports(context.User))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var rebindOrphaned = false;
        if (context.Request.Query.TryGetValue("rebindOrphaned", out var rebindRaw) && !string.IsNullOrWhiteSpace(rebindRaw))
        {
            if (!bool.TryParse(rebindRaw.ToString(), out rebindOrphaned))
            {
                return requestContext.BadRequest(
                    "INVALID_QUERY_PARAMETER",
                    "Query parameter 'rebindOrphaned' must be 'true' or 'false'.",
                    context);
            }
        }

        if (!TryParseStrictFlag(context, "updateDisplayNames", out var updateDisplayNames) ||
            !TryParseStrictFlag(context, "deactivateOrphaned", out var deactivateOrphaned) ||
            !TryParseStrictFlag(context, "addColumns", out var addColumns, absent: true))
        {
            return requestContext.BadRequest(
                "INVALID_QUERY",
                "Query parameters 'updateDisplayNames', 'deactivateOrphaned' and 'addColumns' must be 'true' or 'false'.",
                context);
        }

        if (rebindOrphaned && !isGatewayAdmin)
        {
            if (context.Features.Get<AuditContext>() is { } deniedAudit)
            {
                deniedAudit.AdditionalDetails["rebind_orphaned"] = true;
            }

            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // Intended: 'allowLegacyProtectionPrefixes' is deprecated and a no-op, kept so existing pipelines do not break. The deprecated numbered prefixes
        // (1_public .. 4_secret) are always mapped with a deprecation warning; any other malformed token fails closed to Confidential.
        // The privilege gate above runs before the value is parsed, so an unprivileged caller learns nothing from a 400. A non-boolean value is still a 400.
        if (context.Request.Query.TryGetValue("allowLegacyProtectionPrefixes", out var legacyPrefixesRaw) &&
            !string.IsNullOrWhiteSpace(legacyPrefixesRaw) &&
            !bool.TryParse(legacyPrefixesRaw.ToString(), out _))
        {
            return requestContext.BadRequest(
                "INVALID_QUERY_PARAMETER",
                "Query parameter 'allowLegacyProtectionPrefixes' must be 'true' or 'false'.",
                context);
        }

        Autheris.Domain.Security.SecurityPrincipalContext security;
        try
        {
            security = requestContext.GetSecurityContext(context);
        }
        catch (UnauthorizedAccessException)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var maxManifestBytes = DbtPayloadStreamHelper.ResolveMaxManifestBytes(context);
        var manifestTooLarge = DbtPayloadStreamHelper.FormatTooLargeMessage("Manifest size", maxManifestBytes);
        if (!DbtPayloadStreamHelper.TryOpenPayloadStream(
                context,
                requestContext,
                maxManifestBytes,
                manifestTooLarge,
                out var preparedPayload,
                out var openError))
        {
            return openError!;
        }

        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(security.UserSid, IsSync: false, context.User?.GetUserIdentifiers()),
            IsGatewayAdministrator: isGatewayAdmin,
            IsGovernanceAdmin: requestContext.IsGlobalGovernanceAdmin(context.User),
            IsDataOwner: Autheris.Application.Security.ControlPlanePrivileges.HoldsGovernanceAdminRole(context.User),
            RebindOrphaned: rebindOrphaned,
            UpdateDisplayNames: updateDisplayNames,
            DeactivateOrphaned: deactivateOrphaned, AddColumns: addColumns);

        DbtSyncResult? syncResult = null;
        try
        {
            await using var payload = preparedPayload!;
            var response = await RunBoundedIngestionAsync(context, requestContext, () =>
                requestContext.WithBodyLimitAsync(async () =>
                {
                    try
                    {
                        syncResult = await dbtService.IngestManifestStreamAsync(payload.Stream, caller, dryRun, context.RequestAborted);
                        if (dryRun)
                        {
                            var dbtOptions = context.RequestServices?.GetService<Microsoft.Extensions.Options.IOptions<DbtModuleOptions>>()?.Value;
                            syncResult = syncResult with
                            {
                                ManifestBytes = payload.PayloadStream.BytesRead,
                                WireBytes = payload.RawStream.BytesRead,
                                MaxManifestBytes = maxManifestBytes,
                                MaxRelationsPerManifest = syncResult.MaxRelationsPerManifest ?? dbtOptions?.MaxRelationsPerManifest ?? DbtModuleOptions.DefaultMaxRelationsPerManifest,
                                MaxPendingDependsOn = syncResult.MaxPendingDependsOn ?? dbtOptions?.MaxPendingDependsOn ?? DbtModuleOptions.DefaultMaxPendingDependsOn
                            };
                        }

                        return syncResult.Success ? Results.Ok(syncResult) : Results.BadRequest(syncResult);
                    }
                    catch (GatewayForbiddenException ex)
                    {
                        LogFailure(context, ex, "FORBIDDEN");
                        return Results.StatusCode(StatusCodes.Status403Forbidden);
                    }
                    catch (DbtManifestSubtreeTooLargeException ex)
                    {
                        LogFailure(context, ex, ex.ReasonCode);
                        return requestContext.BadRequest(ex.ReasonCode, "A JSON subtree in the dbt manifest exceeds the maximum allowed size.", context);
                    }
                    catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
                    {
                        LogFailure(context, ex, "BAD_REQUEST");
                        return requestContext.BadRequest("BAD_REQUEST", "Invalid or corrupt gzip request body.", context);
                    }
                }, manifestTooLarge));

            if (syncResult?.ParsedModelsCount >= LargeSyncCompactionThreshold)
            {
                ReclaimLargeSyncMemory();
            }

            return response;
        }
        catch (OutOfMemoryException ex)
        {
            return HandleInsufficientMemory(
                context,
                requestContext,
                ex,
                "Insufficient memory to process the dbt manifest. Retry later or increase gateway memory.");
        }
        finally
        {
            WriteSyncAudit(context, syncResult, dryRun, rebindOrphaned, updateDisplayNames, deactivateOrphaned, addColumns);
        }
    }

    /// <summary>
    /// A flag of the sync: without it <paramref name="absent"/> applies; a present value must be exactly one 'true' or 'false' (case-insensitive). An empty,
    /// repeated or other value is invalid, so a typo never silently runs the sync without (or with) the requested change.
    /// </summary>
    private static bool TryParseStrictFlag(HttpContext context, string name, out bool value, bool absent = false)
    {
        value = absent;
        if (!context.Request.Query.TryGetValue(name, out var raw))
        {
            return true;
        }

        return raw.Count == 1 && bool.TryParse(raw[0], out value);
    }

    internal static async Task<IResult> HandleImportSemanticManifestAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] IDbtSemanticManifestIngestionService ingestionService)
    {
        if (!Autheris.Application.Security.ControlPlanePrivileges.MayRunDbtImports(context.User))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // M-1 / A1-3: a caller without catalog standing (no SID) cannot import.
        if (!SemanticCatalogScope.HasStanding(context.User))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        Autheris.Domain.Security.SecurityPrincipalContext security;
        try
        {
            security = requestContext.GetSecurityContext(context);
        }
        catch (UnauthorizedAccessException)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var caller = ProductAuthorityService.ForRestRoute(security.UserSid, Autheris.Application.Security.ControlPlanePrivileges.DataProductRolesOf(security), security);
        if (caller is null)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (!TryParseStrictFlag(context, "dryRun", out var dryRun))
        {
            return requestContext.BadRequest("INVALID_QUERY", "Query parameter 'dryRun' must be 'true' or 'false'.", context);
        }

        var (payload, tooLarge) = await requestContext.TryReadBodyAsync(
            context.Request,
            10 * 1024 * 1024,
            "Semantic manifest payload exceeds maximum allowed size (10 MB).",
            context.RequestAborted);
        if (payload == null)
        {
            return tooLarge!;
        }

        return await RunBoundedIngestionAsync(context, requestContext, async () =>
        {
            try
            {
                var outcome = await ingestionService.ImportAsync(
                    payload,
                    caller,
                    dryRun,
                    context.RequestAborted);
                var manifest = outcome.Manifest;

                // M-5: version, content hash and counts go into the audit entry; never the manifest text.
                if (context.Features.Get<Autheris.Domain.Audit.AuditContext>() is { } auditContext)
                {
                    auditContext.AdditionalDetails["manifest_version"] = manifest.Version;
                    auditContext.AdditionalDetails["content_hash"] = SemanticManifestJson.ComputeHash(SemanticManifestJson.Serialize(manifest));
                    auditContext.AdditionalDetails["models_count"] = manifest.SemanticModels.Count;
                    auditContext.AdditionalDetails["metrics_count"] = manifest.Metrics.Count;
                    auditContext.AdditionalDetails["dry_run"] = outcome.DryRun;
                    auditContext.AdditionalDetails["removed_models_count"] = outcome.RemovedModelsCount;
                }

                return Results.Ok(new
                {
                    success = true,
                    dryRun = outcome.DryRun,
                    modelsCount = manifest.SemanticModels.Count,
                    metricsCount = manifest.Metrics.Count,
                    diagnostics = manifest.ImportDiagnostics ?? [],
                    metricViewDiagnostics = manifest.MetricViewDiagnostics ?? [],
                    baseTables = outcome.BaseTables,
                    removedModels = outcome.RemovedModels,
                    removedModelsCount = outcome.RemovedModelsCount
                });
            }
            catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
            {
                throw;
            }
            catch (GatewayForbiddenException ex)
            {
                LogFailure(context, ex, "FORBIDDEN");
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }
            // Intended: only an invalid manifest or invalid JSON is a client error (400). Cancellation is rethrown and any other failure is reported as 503,
            // so an infrastructure fault is never presented as bad input.
            catch (SemanticManifestInvalidException ex)
            {
                LogFailure(context, ex, "DBT_MANIFEST_INVALID");
                var (findings, total) = SemanticManifestFindings.From(ex);
                return requestContext.Problem(
                    StatusCodes.Status400BadRequest,
                    "DBT_MANIFEST_INVALID",
                    "The semantic manifest is invalid.",
                    context,
                    new Dictionary<string, object?>
                    {
                        ["errors"] = findings,
                        ["errorCount"] = total,
                        ["errorsTruncated"] = total > findings.Length
                    });
            }
            catch (JsonException ex)
            {
                LogFailure(context, ex, "DBT_MANIFEST_INVALID");
                return requestContext.Problem(
                    StatusCodes.Status400BadRequest,
                    "DBT_MANIFEST_INVALID",
                    "The semantic manifest payload is not valid JSON.",
                    context,
                    new Dictionary<string, object?>
                    {
                        ["errors"] = new[] { SemanticManifestFindings.FromJson(ex) },
                        ["errorCount"] = 1,
                        ["errorsTruncated"] = false
                    });
            }
            catch (SemanticManifestPartialException ex)
            {
                LogFailure(context, ex, "DBT_MANIFEST_PARTIAL");
                return requestContext.Problem(
                    StatusCodes.Status500InternalServerError,
                    "DBT_MANIFEST_PARTIAL",
                    "The semantic manifest was stored but its catalog tables were not fully updated; import it again.",
                    context);
            }
            catch (OutOfMemoryException ex)
            {
                return HandleInsufficientMemory(
                    context,
                    requestContext,
                    ex,
                    "Insufficient memory to process the semantic manifest. Retry later or increase gateway memory.");
            }
            catch (Exception ex)
            {
                LogFailure(context, ex, "DBT_SEMANTIC_IMPORT_FAILED");
                return requestContext.ServiceUnavailable(
                    "The semantic manifest could not be stored because a backend dependency is unavailable; retry later.",
                    context);
            }
        });
    }
}
