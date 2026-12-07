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
    private static readonly GatewayRoleEvaluator RoleEvaluator = new GatewayRoleEvaluator();

    public static void MapEndpoints(IModuleEndpointRegistrar endpoints, long maxManifestBytes = DbtModuleOptions.DefaultMaxManifestBytes)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var validatedMaxManifestBytes = DbtModuleOptions.ValidateLimit(maxManifestBytes);
        var app = endpoints.MapGroup("/modules/dbt");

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

        app.MapGet("/proposals", async (
            [FromServices] IModuleRequestContext requestContext,
            [FromServices] IDbtMetadataIngestionService dbtService,
            HttpContext context) =>
        {
            // Review E-7: dbt state is global and carries no table ownership; a plain DataOwner role may not read it.
            var isPrivileged = requestContext.IsGlobalGovernanceAdmin(context.User);
            if (!isPrivileged)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            TableIdentifier? table = null;
            if (context.Request.Query.TryGetValue("database", out var db) &&
                context.Request.Query.TryGetValue("schema", out var schema) &&
                context.Request.Query.TryGetValue("table", out var tableName))
            {
                table = new TableIdentifier(db!, schema!, tableName!);
            }

            var proposals = await dbtService.GetPendingProposalsAsync(table, context.RequestAborted);
            return Results.Ok(proposals);
        }).WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        app.MapPost("/proposals/{id:guid}/approve", async (
            [FromServices] IModuleRequestContext requestContext,
            Guid id,
            [FromServices] IDbtMetadataIngestionService dbtService,
            HttpContext context) =>
        {
            // SEC M-11: dbt proposals carry no tenant and change global masking metadata ->
            // canonical ClusterAdmin only (OD-9) may decide.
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

            try
            {
                var approved = await dbtService.ApproveProposalAsync(id, user, context.RequestAborted);
                return Results.Ok(approved);
            }
            catch (KeyNotFoundException)
            {
                return requestContext.NotFound("The proposal was not found.", context);
            }
            catch (InvalidOperationException ex)
            {
                // R-EXT-1: not pending, not applicable (RLS) or blocked by the ratchet; the status is unchanged.
                LogFailure(context, ex, "DBT_PROPOSAL_CONFLICT");
                return requestContext.Problem(StatusCodes.Status409Conflict, "DBT_PROPOSAL_CONFLICT", "The proposal cannot be approved in its current state.", context);
            }
        }).WithModuleAudit(AuditLevel.Full, AuditEventTypes.ConsentApproved);

        app.MapPost("/proposals/{id:guid}/reject", async (
            [FromServices] IModuleRequestContext requestContext,
            Guid id,
            [FromServices] IDbtMetadataIngestionService dbtService,
            HttpContext context) =>
        {
            // SEC M-11: dbt proposals carry no tenant and change global masking metadata ->
            // canonical ClusterAdmin only (OD-9) may decide.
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

            try
            {
                var rejected = await dbtService.RejectProposalAsync(id, user, context.RequestAborted);
                return Results.Ok(rejected);
            }
            catch (KeyNotFoundException)
            {
                return requestContext.NotFound("The proposal was not found.", context);
            }
            catch (InvalidOperationException ex)
            {
                LogFailure(context, ex, "DBT_PROPOSAL_CONFLICT");
                return requestContext.Problem(StatusCodes.Status409Conflict, "DBT_PROPOSAL_CONFLICT", "The proposal cannot be rejected in its current state.", context);
            }
        }).WithModuleAudit(AuditLevel.Full, AuditEventTypes.ConsentDenied);

        app.MapPost("/validate-contract", HandleValidateContractAsync)
          .WithModuleRequestBodyLimit(validatedMaxManifestBytes) // SEC M-01: explicit large-body exception to the global Kestrel limit
          .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        // dbt Health & Circuit Breaker Endpoints (F-DBT-1)
        app.MapPost("/run-results", async (
            [FromServices] IModuleRequestContext requestContext,
            HttpContext context,
            [FromServices] IDbtHealthCircuitBreaker circuitBreaker) =>
        {
            // Review E-7: this endpoint changes global state (metadata, quarantine); a DataOwner role is not enough because
            // it carries no table ownership here. Only global governance administrators or the dedicated DbtAdmin role.
            var isPrivileged = requestContext.IsGlobalGovernanceAdmin(context.User) ||
                               context.User.IsInRole("DbtAdmin");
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
                var tenant = requestContext.GetRequestTenant(context);
                var report = await circuitBreaker.RecordRunResultsAsync(context.Request.Body, tenant, context.RequestAborted);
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

        app.MapGet("/metrics", HandleListDbtMetricsAsync)
          .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

    }

    private const int MaxAuditedCreatedTables = 100;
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
        // Intended: the concurrency cap is process-wide, not per tenant. A busy gateway answers 429 instead of queueing manifests in memory.
        // That one tenant can use the whole cap is an accepted limitation.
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
        bool deactivateOrphaned = false)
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
        auditContext.AdditionalDetails["skipped_relations_total"] = result?.SkippedRelationsTotal ?? 0;
        auditContext.AdditionalDetails["removed_relations_count"] = result?.RemovedRelationsCount ?? 0;
        auditContext.AdditionalDetails["rebind_orphaned"] = rebindOrphaned;
        auditContext.AdditionalDetails["rebound_count"] = result?.ReboundCount ?? 0;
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

    internal static async Task<IResult> HandleGovernanceAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] IDbtMetadataIngestionService dbtService)
    {
        // The direct governance import writes masking rules, sensitivities, virtual filters and access profiles; the DbtAdmin
        // role alone (manifest / run-results automation) does not authorize it. Canonical ClusterAdmin only (OD-9).
        if (!requestContext.IsGlobalGovernanceAdmin(context.User))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // Virtual filters and access profiles are saved as the calling user (never as the sync, so the approval workflow
        // applies) in the server-resolved request tenant; only a canonical ClusterAdmin may import into another tenant.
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

        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(security.UserSid, IsSync: false, context.User?.GetUserIdentifiers()),
            requestContext.GetRequestTenant(context),
            requestContext.IsCanonicalClusterAdmin(context.User),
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

        var dryRun = context.Request.Query.ContainsKey("dryRun") &&
                     bool.TryParse(context.Request.Query["dryRun"], out var dr) && dr;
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

    internal static async Task<IResult> HandleValidateContractAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] IDbtContractValidator validator)
    {
        // Review E-7 / SG-13: dbt state is global and carries no table ownership; only canonical ClusterAdmin (OD-9) or DbtAdmin.
        var isPrivileged = requestContext.IsGlobalGovernanceAdmin(context.User) ||
                           context.User.IsInRole("DbtAdmin");
        if (!isPrivileged)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var maxManifestBytes = DbtPayloadStreamHelper.ResolveMaxManifestBytes(context);
        var manifestTooLarge = DbtPayloadStreamHelper.FormatTooLargeMessage("Manifest size", maxManifestBytes);
        var limitError = requestContext.TryApplyBodyLimit(context.Request, maxManifestBytes, manifestTooLarge);
        if (limitError != null)
        {
            return limitError;
        }

        try
        {
            return await RunBoundedIngestionAsync(context, requestContext, () =>
                requestContext.WithBodyLimitAsync(async () =>
                {
                    try
                    {
                        var result = await validator.ValidateContractsStreamAsync(context.Request.Body, context.RequestAborted);
                        return result.IsCompatible ? Results.Ok(result) : Results.UnprocessableEntity(result);
                    }
                    catch (DbtManifestSubtreeTooLargeException ex)
                    {
                        LogFailure(context, ex, ex.ReasonCode);
                        return requestContext.BadRequest(ex.ReasonCode, "A JSON subtree in the dbt manifest exceeds the maximum allowed size.", context);
                    }
                }, manifestTooLarge));
        }
        catch (OutOfMemoryException ex)
        {
            return HandleInsufficientMemory(context, requestContext, ex, "Insufficient memory to validate dbt manifest contracts. Retry later or increase gateway memory.");
        }
    }

    internal static async Task<IResult> HandleSyncAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] IDbtMetadataIngestionService dbtService)
    {
        // Review E-7: this endpoint changes global state (metadata, quarantine); a DataOwner role is not enough because
        // it carries no table ownership here. Only global governance administrators or the dedicated DbtAdmin role.
        var isCanonicalClusterAdmin = requestContext.IsCanonicalClusterAdmin(context.User);
        var isPrivileged = RoleEvaluator.HasRole(context.User, GatewayRole.GovernanceAdmin) ||
                           isCanonicalClusterAdmin ||
                           context.User.IsInRole("DbtAdmin");
        if (!isPrivileged)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var dryRun = context.Request.Query.ContainsKey("dryRun") &&
                     bool.TryParse(context.Request.Query["dryRun"], out var dr) && dr;

        var rebindOrphaned = false;
        if (context.Request.Query.TryGetValue("rebindOrphaned", out var rebindRaw) &&
            !string.IsNullOrWhiteSpace(rebindRaw))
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
            !TryParseStrictFlag(context, "deactivateOrphaned", out var deactivateOrphaned))
        {
            return requestContext.BadRequest(
                "INVALID_QUERY",
                "Query parameters 'updateDisplayNames' and 'deactivateOrphaned' must be 'true' or 'false'.",
                context);
        }

        if (rebindOrphaned && !isCanonicalClusterAdmin)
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
            requestContext.GetRequestTenant(context),
            isCanonicalClusterAdmin,
            requestContext.IsGlobalGovernanceAdmin(context.User),
            RoleEvaluator.HasRole(context.User, GatewayRole.GovernanceAdmin),
            RebindOrphaned: rebindOrphaned,
            UpdateDisplayNames: updateDisplayNames,
            DeactivateOrphaned: deactivateOrphaned);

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
            WriteSyncAudit(context, syncResult, dryRun, rebindOrphaned, updateDisplayNames, deactivateOrphaned);
        }
    }

    /// <summary>
    /// An opt-in flag of the sync: absent is false; a present value must be exactly one 'true' or 'false' (case-insensitive). An empty,
    /// repeated or other value is invalid, so a typo never silently runs the sync without (or with) the requested change.
    /// </summary>
    private static bool TryParseStrictFlag(HttpContext context, string name, out bool value)
    {
        value = false;
        if (!context.Request.Query.TryGetValue(name, out var raw))
        {
            return true;
        }

        return raw.Count == 1 && bool.TryParse(raw[0], out value);
    }

    internal static async Task<IResult> HandleImportSemanticManifestAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] IDbtSemanticManifestIngestionService ingestionService,
        [FromServices] SemanticTenancy semanticTenancy)
    {
        var isPrivileged = RoleEvaluator.HasRole(context.User, GatewayRole.GovernanceAdmin) ||
                           requestContext.IsCanonicalClusterAdmin(context.User) ||
                           context.User.IsInRole("DbtAdmin");
        if (!isPrivileged)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // M-1 / A1-3: the import tenant is the server-resolved request tenant only (never a body or query value). A caller without
        // catalog standing (no SID in either mode, no tenant claim in Multi) cannot import; the catalog additionally rejects the
        // legacy tenant id in Multi.
        if (semanticTenancy.ResolveCallerTenant(context.User) is null)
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

        var tenantId = requestContext.GetRequestTenant(context);
        var caller = ProductAuthorityService.ForRestRoute(
            security.UserSid,
            tenantId,
            security.HasRole(GatewayRole.DataProductAdmin),
            security.HasRole(GatewayRole.DataProductSync),
            security.HasRole(GatewayRole.SecurityAuditor),
            security);
        if (caller is null)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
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
                var manifest = await ingestionService.ParseAndIngestAsync(
                    payload,
                    tenantId,
                    caller,
                    context.RequestAborted);

                // M-5: version, content hash and counts go into the audit entry; never the manifest text.
                if (context.Features.Get<Autheris.Domain.Audit.AuditContext>() is { } auditContext)
                {
                    auditContext.AdditionalDetails["manifest_version"] = manifest.Version;
                    auditContext.AdditionalDetails["content_hash"] = SemanticManifestJson.ComputeHash(SemanticManifestJson.Serialize(manifest));
                    auditContext.AdditionalDetails["models_count"] = manifest.SemanticModels.Count;
                    auditContext.AdditionalDetails["metrics_count"] = manifest.Metrics.Count;
                }

                return Results.Ok(new
                {
                    success = true,
                    modelsCount = manifest.SemanticModels.Count,
                    metricsCount = manifest.Metrics.Count,
                    diagnostics = manifest.ImportDiagnostics ?? [],
                    metricViewDiagnostics = manifest.MetricViewDiagnostics ?? []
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
                return requestContext.BadRequest("DBT_MANIFEST_INVALID", "The semantic manifest is invalid.", context);
            }
            catch (JsonException ex)
            {
                LogFailure(context, ex, "DBT_MANIFEST_INVALID");
                return requestContext.BadRequest("DBT_MANIFEST_INVALID", "The semantic manifest payload is not valid JSON.", context);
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

    internal static async Task<IResult> HandleListDbtMetricsAsync(
        HttpContext context,
        IModuleRequestContext requestContext,
        [FromServices] ISemanticCatalogService semanticCatalog,
        [FromServices] SemanticTenancy semanticTenancy)
    {
        var dataset = context.Request.Query["dataset"].ToString();
        var tenant = semanticTenancy.ResolveCallerTenant(context.User);
        IReadOnlyList<DbtMetric> metrics = tenant is null
            ? []
            : await semanticCatalog.ListMetricsAsync(
                string.IsNullOrWhiteSpace(dataset) ? null : dataset,
                requestContext.GetRequestTenant(context),
                context.RequestAborted);
        return Results.Ok(SemanticMetricCatalogProjection.Project(metrics, context.User));
    }
}
