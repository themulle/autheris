namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// Git synchronisation routes. Plan (apply with <c>?dryRun=true</c>) and apply are callable only by the <c>DataProductSync</c> identity;
/// the webhook is anonymous and authenticated by its signature.
/// </summary>
public static partial class ProductEndpoints
{
    private const int MaxSyncBodyBytes = 4 * 1024 * 1024;

    private static void MapSyncRoutes(IEndpointRouteBuilder app, RouteGroupBuilder group)
    {
        group.MapPost("sync/apply", (HttpContext context, ProductSyncService service, [FromServices] HttpApiSyncService? httpApiSync) =>
                SyncAsync(context, service, httpApiSync))
            .RequireAuthorization(GatewayPolicies.ProductSync)
            .WithRequestBodyLimit(MaxSyncBodyBytes)
            .WithIdempotencyKey()
            .WithAudit(AuditLevel.Full, AuditEventTypes.ProductSyncApplied);
        app.MapPost("/api/v1/products/sync/webhook", (HttpContext context, ProductSyncWebhookService service) => WebhookAsync(context, service))
            .AllowAnonymous()
            .WithRequestBodyLimit(ProductSyncWebhookService.MaxBodyBytes)
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.ProductSyncWebhookReceived);

        // Former route with the domain segment: an alias that answers 404 unless the segment names the legacy domain id.
        app.MapPost("/api/v1/products/sync/webhook/{domain}", (string domain, HttpContext context, ProductSyncWebhookService service) =>
                LegacyWebhookAsync(domain, context, service))
            .AllowAnonymous()
            .WithRequestBodyLimit(ProductSyncWebhookService.MaxBodyBytes)
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.ProductSyncWebhookReceived);
    }

    internal sealed record SyncFileBody(string? Path, string? Content, bool Symlink = false);

    internal sealed record SyncBody(
        string? Commit,
        List<SyncFileBody>? Files,
        string? Kind = null,
        bool AllowEmpty = false,
        string? Repository = null,
        List<string>? Retire = null,
        string? PlanHash = null,
        string? ExpectedPlanHash = null,
        bool RemoveAll = false,
        string? Domain = null,
        string? ExpectedPreviousCommit = null,
        DateTimeOffset? CommitTimestamp = null,
        List<string>? ParentCommits = null);

    internal static async Task<IResult> SyncAsync(
        HttpContext context,
        ProductSyncService? service,
        HttpApiSyncService? httpApiSync = null)
    {
        if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        var apply = !dryRun;
        DryRunQuery.MarkAudit(context, dryRun);
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!security.HasRole(GatewayRole.DataProductSync))
        {
            return ApiProblems.Forbidden(ProductErrorCodes.CreationNotAuthorized, "Only the synchronisation identity may call the synchronisation endpoints.", context);
        }

        if (apply && context.User.IsReadOnly())
        {
            return ApiProblems.Forbidden(ProductErrorCodes.CreationNotAuthorized, "A read-only token cannot apply a synchronisation.", context);
        }

        var caller = new ProductCaller(security.UserSid, false, ViaSyncPath: true, PrincipalContext: security);
        var httpApiCaller = HttpApiSyncCallerOf(security, context);

        return await MapErrorsAsync(async () =>
        {
            var body = await ReadAsync<SyncBody>(context).ConfigureAwait(false);
            await using var syncLock = apply
                ? await GitSyncTenantLock.Shared.AcquireAsync(context.RequestAborted).ConfigureAwait(false)
                : null;
            var commit = body.Commit ?? string.Empty;
            var allFiles = body.Files ?? [];
            var explicitHttpApis = string.Equals(body.Kind, "http_apis", StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(body.Kind, "apis", StringComparison.OrdinalIgnoreCase);
            var explicitProducts = string.Equals(body.Kind, "products", StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(body.Kind, "data_products", StringComparison.OrdinalIgnoreCase);
            var explicitMixed = string.Equals(body.Kind, "mixed", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(body.Kind) && !explicitHttpApis && !explicitProducts && !explicitMixed)
            {
                throw new ArgumentException("Unsupported sync kind.");
            }

            if (!string.IsNullOrWhiteSpace(body.PlanHash) &&
                !string.IsNullOrWhiteSpace(body.ExpectedPlanHash) &&
                !string.Equals(body.PlanHash.Trim(), body.ExpectedPlanHash.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("planHash and expectedPlanHash must match when both are provided.");
            }

            var resolvedPlanHash = body.PlanHash ?? body.ExpectedPlanHash;
            var retireTargets = body.Retire;

            var apiFiles = new List<HttpApiSyncFile>();
            var productFiles = new List<ProductSyncFile>();
            foreach (var f in allFiles)
            {
                if (explicitHttpApis || (!explicitProducts && HttpApiSyncService.IsHttpApiSyncFile(f.Path)))
                {
                    apiFiles.Add(new HttpApiSyncFile(f.Path ?? string.Empty, f.Content ?? string.Empty, f.Symlink));
                }
                else
                {
                    productFiles.Add(new ProductSyncFile(f.Path ?? string.Empty, f.Content ?? string.Empty, f.Symlink));
                }
            }

            var apiPlanRequest = new HttpApiSyncRequest(
                httpApiCaller,
                commit,
                apiFiles,
                AllowEmpty: body.AllowEmpty,
                Repository: body.Repository,
                Retire: retireTargets,
                Domain: body.Domain,
                ExpectedPreviousCommit: body.ExpectedPreviousCommit,
                CommitTimestamp: body.CommitTimestamp,
                ParentCommits: body.ParentCommits);

            var productPlanRequest = new ProductSyncRequest(
                caller,
                commit,
                productFiles,
                AllowEmpty: body.AllowEmpty,
                Repository: body.Repository,
                Retire: retireTargets,
                RemoveAll: body.RemoveAll,
                ExpectedPreviousCommit: body.ExpectedPreviousCommit,
                CommitTimestamp: body.CommitTimestamp,
                ParentCommits: body.ParentCommits);

            // Empty-file explicit retire without kind: probe both services read-only to route to whichever side matches.
            if (!explicitHttpApis &&
                !explicitProducts &&
                !explicitMixed &&
                apiFiles.Count == 0 &&
                productFiles.Count == 0 &&
                retireTargets is { Count: > 0 } &&
                service is not null &&
                httpApiSync is not null)
            {
                var probedProductPlan = await service.PlanAsync(productPlanRequest, context.RequestAborted).ConfigureAwait(false);
                var probedApiPlan = await httpApiSync.PlanAsync(apiPlanRequest, context.RequestAborted).ConfigureAwait(false);

                if (probedApiPlan.Items.Count > 0 && probedProductPlan.Items.Count == 0)
                {
                    return await ExecuteHttpApiSyncAsync(httpApiSync, apiPlanRequest, apply, resolvedPlanHash, context).ConfigureAwait(false);
                }

                if (probedProductPlan.Items.Count > 0 && probedApiPlan.Items.Count > 0)
                {
                    return await ExecuteMixedSyncAsync(service, httpApiSync, productPlanRequest, apiPlanRequest, apply, resolvedPlanHash, context).ConfigureAwait(false);
                }

                return await ExecuteProductSyncAsync(service, productPlanRequest, apply, resolvedPlanHash, context).ConfigureAwait(false);
            }

            // Pure HTTP/REST API sync (explicit kind, all submitted files are HTTP API artifacts, or only httpApiSync is provided).
            if (explicitHttpApis ||
                explicitMixed == false && explicitProducts == false &&
                ((apiFiles.Count > 0 && productFiles.Count == 0) || (service is null && httpApiSync is not null)))
            {
                if (httpApiSync is null)
                {
                    return ApiProblems.ServiceUnavailable(detail: "HTTP API synchronisation service is unavailable.", httpContext: context);
                }

                return await ExecuteHttpApiSyncAsync(httpApiSync, apiPlanRequest, apply, resolvedPlanHash, context).ConfigureAwait(false);
            }

            if (service is null)
            {
                return ApiProblems.ServiceUnavailable(detail: "Product synchronisation service is unavailable.", httpContext: context);
            }

            // Mixed commit (both data products and HTTP/REST APIs, or explicit kind: mixed): plan both before applying either.
            if (explicitMixed || apiFiles.Count > 0)
            {
                if (httpApiSync is null)
                {
                    return ApiProblems.ServiceUnavailable(detail: "HTTP API synchronisation service is unavailable.", httpContext: context);
                }

                return await ExecuteMixedSyncAsync(service, httpApiSync, productPlanRequest, apiPlanRequest, apply, resolvedPlanHash, context).ConfigureAwait(false);
            }

            return await ExecuteProductSyncAsync(service, productPlanRequest, apply, resolvedPlanHash, context).ConfigureAwait(false);
        }, context).ConfigureAwait(false);
    }

    /// <summary>#1940: the security context travels with the caller so declared governance can check the governance role of the sync identity.</summary>
    private static HttpApiSyncCaller HttpApiSyncCallerOf(SecurityPrincipalContext security, HttpContext context) =>
        new(security.UserSid, ViaSyncPath: true)
        {
            Security = security.Principal is null ? security with { Principal = context.User } : security
        };

    private static async Task<IResult> ExecuteHttpApiSyncAsync(
        HttpApiSyncService httpApiSync,
        HttpApiSyncRequest planRequest,
        bool apply,
        string? resolvedPlanHash,
        HttpContext context)
    {
        var result = apply
            ? await httpApiSync.ApplyAsync(
                planRequest with { PlanHash = resolvedPlanHash, RequirePlanHash = true },
                context.RequestAborted).ConfigureAwait(false)
            : await httpApiSync.PlanAsync(planRequest, context.RequestAborted).ConfigureAwait(false);
        return Results.Ok(HttpApiSyncView(result));
    }

    private static async Task<IResult> ExecuteProductSyncAsync(
        ProductSyncService service,
        ProductSyncRequest planRequest,
        bool apply,
        string? resolvedPlanHash,
        HttpContext context)
    {
        var result = apply
            ? await service.ApplyAsync(
                planRequest with { PlanHash = resolvedPlanHash, RequirePlanHash = true },
                context.RequestAborted).ConfigureAwait(false)
            : await service.PlanAsync(planRequest, context.RequestAborted).ConfigureAwait(false);
        return Results.Ok(ProductSyncView(result));
    }

    private static async Task<IResult> ExecuteMixedSyncAsync(
        ProductSyncService service,
        HttpApiSyncService httpApiSync,
        ProductSyncRequest productPlanRequest,
        HttpApiSyncRequest apiPlanRequest,
        bool apply,
        string? resolvedPlanHash,
        HttpContext context)
    {
        var productPlan = await service.PlanAsync(productPlanRequest, context.RequestAborted).ConfigureAwait(false);
        var apiPlan = await httpApiSync.PlanAsync(apiPlanRequest, context.RequestAborted).ConfigureAwait(false);
        var combinedPlanHash = ComputeCombinedPlanHash(productPlan.PlanHash ?? string.Empty, apiPlan.PlanHash ?? string.Empty);

        if (!apply)
        {
            return Results.Ok(MixedSyncView(productPlan, apiPlan, combinedPlanHash));
        }

        if (string.IsNullOrWhiteSpace(resolvedPlanHash))
        {
            await service.ApplyAsync(
                productPlanRequest with { PlanHash = null, RequirePlanHash = true },
                context.RequestAborted).ConfigureAwait(false);
        }

        if (!FixedTimeHexEquals(resolvedPlanHash, combinedPlanHash))
        {
            const string mismatchHash = "0000000000000000000000000000000000000000000000000000000000000000";
            var forcedMismatch = string.Equals(mismatchHash, productPlan.PlanHash, StringComparison.OrdinalIgnoreCase)
                ? "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                : mismatchHash;
            await service.ApplyAsync(
                productPlanRequest with { PlanHash = forcedMismatch, RequirePlanHash = true },
                context.RequestAborted).ConfigureAwait(false);
        }

        var apiOutcome = await httpApiSync.ApplyWithRollbackAsync(
            apiPlanRequest with { PlanHash = apiPlan.PlanHash, RequirePlanHash = true },
            context.RequestAborted).ConfigureAwait(false);

        ProductSyncResult productResult;
        try
        {
            productResult = await service.ApplyAsync(
                productPlanRequest with { PlanHash = productPlan.PlanHash, RequirePlanHash = true },
                context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception)
        {
            var compensation = await httpApiSync.CompensateMixedApplyAsync(
                apiOutcome,
                apiPlanRequest,
                CancellationToken.None).ConfigureAwait(false);

            if (compensation.FailedCount > 0)
            {
                return BuildMixedPartialApplyResult(
                    apiOutcome.Result.Commit,
                    combinedPlanHash,
                    compensation);
            }

            throw;
        }

        return Results.Ok(MixedSyncView(productResult, apiOutcome.Result, combinedPlanHash));
    }

    private static IResult BuildHttpApiPartialApplyResult(HttpApiSyncCompensationOutcome compensation) =>
        Results.Json(
            new
            {
                code = Autheris.Application.Catalog.Sync.HttpApiSyncPartialApplyException.StableCode,
                partialApply = true,
                applied = false,
                compensationFailedCount = compensation.FailedCount,
                committed = compensation.CommittedItems.Select(SerializeHttpApiSyncItem),
                rolledBack = compensation.RolledBackItems.Select(SerializeHttpApiSyncItem)
            },
            statusCode: StatusCodes.Status500InternalServerError);

    private static IResult BuildMixedPartialApplyResult(
        string commit,
        string combinedPlanHash,
        HttpApiSyncCompensationOutcome compensation) =>
        Results.Json(
            new
            {
                code = "MIXED_SYNC_PARTIAL_APPLY",
                partialApply = true,
                applied = false,
                commit,
                planHash = combinedPlanHash,
                httpApis = new
                {
                    side = "http_apis",
                    applied = true,
                    partiallyCommitted = true,
                    compensationFailedCount = compensation.FailedCount,
                    committed = compensation.CommittedItems.Select(SerializeHttpApiSyncItem),
                    rolledBack = compensation.RolledBackItems.Select(SerializeHttpApiSyncItem)
                },
                products = new
                {
                    side = "products",
                    applied = false,
                    rolledBack = true
                }
            },
            statusCode: StatusCodes.Status500InternalServerError);

    private static string ComputeCombinedPlanHash(string productPlanHash, string apiPlanHash) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"mixed:{productPlanHash}:{apiPlanHash}")));

    private static bool FixedTimeHexEquals(string? candidateHex, string expectedHexLower)
    {
        if (string.IsNullOrWhiteSpace(candidateHex))
        {
            return false;
        }

        var trimmed = candidateHex.Trim();
        if (trimmed.Length != expectedHexLower.Length)
        {
            return false;
        }

        Span<byte> a = stackalloc byte[32];
        Span<byte> b = stackalloc byte[32];
        try
        {
            if (Convert.FromHexString(trimmed, a, out _, out var writtenA) != System.Buffers.OperationStatus.Done ||
                Convert.FromHexString(expectedHexLower, b, out _, out var writtenB) != System.Buffers.OperationStatus.Done ||
                writtenA != 32 ||
                writtenB != 32)
            {
                return false;
            }

            return CryptographicOperations.FixedTimeEquals(a, b);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static object ProductSyncView(ProductSyncResult result) => new
    {
        commit = result.Commit,
        applied = result.Applied,
        planHash = result.PlanHash,
        created = result.Count(ProductSyncAction.Create),
        changed = result.Count(ProductSyncAction.Change),
        unchanged = result.Count(ProductSyncAction.Unchanged),
        retired = result.Count(ProductSyncAction.Retire),
        drift = result.Count(ProductSyncAction.Drift),
        warnings = result.Warnings ?? Array.Empty<string>(),
        items = result.Items.Select(static i => new { schema = i.Schema, name = i.Name, action = i.Action.ToWire(), reason = i.Reason })
    };

    private static object MixedSyncView(ProductSyncResult productResult, HttpApiSyncResult apiResult, string combinedPlanHash) => new
    {
        commit = productResult.Commit,
        applied = productResult.Applied,
        planHash = combinedPlanHash,
        created = productResult.Count(ProductSyncAction.Create),
        changed = productResult.Count(ProductSyncAction.Change),
        unchanged = productResult.Count(ProductSyncAction.Unchanged),
        retired = productResult.Count(ProductSyncAction.Retire),
        drift = productResult.Count(ProductSyncAction.Drift),
        warnings = productResult.Warnings ?? Array.Empty<string>(),
        items = productResult.Items.Select(static i => new { schema = i.Schema, name = i.Name, action = i.Action.ToWire(), reason = i.Reason }),
        httpApis = HttpApiSyncView(apiResult)
    };

    private static object HttpApiSyncView(HttpApiSyncResult result) => new
    {
        commit = result.Commit,
        applied = result.Applied,
        planHash = result.PlanHash,
        created = result.Count(HttpApiSyncAction.Create),
        updated = result.Count(HttpApiSyncAction.Update),
        unchanged = result.Count(HttpApiSyncAction.Unchanged),
        deactivated = result.Count(HttpApiSyncAction.Deactivate),
        drift = result.Count(HttpApiSyncAction.Drift),
        warnings = result.Warnings,
        items = result.Items.Select(SerializeHttpApiSyncItem),
        governance = result.Governance?.Select(static g => new
        {
            domain = g.Domain,
            schema = g.Schema,
            name = g.Name,
            kind = g.Kind,
            action = g.Action,
            target = g.Target,
            value = g.Value
        })
    };

    private static object SerializeHttpApiSyncItem(HttpApiSyncItem item) => new
    {
        domain = item.Domain,
        schema = item.Schema,
        name = item.Name,
        sourceName = item.SourceName,
        action = item.Action.ToWire(),
        reason = item.Reason
    };

    /// <summary>The former webhook route: 404 unless <paramref name="domain"/> is the legacy domain id of the deployment.</summary>
    internal static Task<IResult> LegacyWebhookAsync(string domain, HttpContext context, ProductSyncWebhookService service)
    {
        var identity = context.RequestServices?.GetService(typeof(IGovernanceDomainIdentity)) as IGovernanceDomainIdentity
            ?? DefaultGovernanceDomainIdentity.Instance;
        if (!string.Equals(domain, identity.LegacyDomainId, StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(ApiProblems.NotFound(detail: "The requested resource was not found.", httpContext: context));
        }

        return WebhookAsync(context, service);
    }

    internal static async Task<IResult> WebhookAsync(HttpContext context, ProductSyncWebhookService service)
    {
        byte[] body;
        try
        {
            body = await context.Request.ReadBodyAsBytesAsync(ProductSyncWebhookService.MaxBodyBytes, context.RequestAborted).ConfigureAwait(false);
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return ApiProblems.PayloadTooLarge("The webhook body is too large.", context);
        }

        if (!TryReadWebhookDelivery(context.Request.Headers, out var delivery))
        {
            return WebhookEndpoints.SignatureRejected();
        }

        var status = await service.HandleAsync(body, delivery, context.RequestAborted).ConfigureAwait(false);
        return status switch
        {
            ProductSyncWebhookStatus.Accepted => Results.Json(new { status = ApiStatusValues.Accepted, message = "Delivery accepted" }, statusCode: StatusCodes.Status202Accepted),
            ProductSyncWebhookStatus.Duplicate => ApiProblems.Conflict("PRODUCT_SYNC_REPLAY", "The delivery was already processed.", context),
            ProductSyncWebhookStatus.BadRequest => ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The webhook body is invalid.", context),
            ProductSyncWebhookStatus.TooLarge => ApiProblems.PayloadTooLarge("The webhook body is too large.", context),
            ProductSyncWebhookStatus.Unavailable => ApiProblems.ServiceUnavailable(detail: "The webhook replay store is unavailable.", httpContext: context),
            _ => WebhookEndpoints.SignatureRejected()
        };
    }

    internal static bool TryReadWebhookDelivery(IHeaderDictionary headers, out ProductSyncWebhookDelivery delivery)
    {
        var hasAutheris = TryReadHeaderTuple(
            headers,
            "X-Autheris-Timestamp",
            "X-Autheris-Delivery",
            "X-Autheris-Signature-256",
            out var autherisTuple,
            out var autherisPresent);
        var hasWebhook = TryReadHeaderTuple(
            headers,
            "X-Webhook-Timestamp",
            "X-Webhook-Delivery",
            "X-Webhook-Signature-256",
            out var webhookTuple,
            out var webhookPresent);

        if (!hasAutheris || !hasWebhook || (autherisPresent && webhookPresent))
        {
            delivery = default!;
            return false;
        }

        delivery = webhookPresent ? webhookTuple : autherisTuple;
        return true;
    }

    private static bool TryReadHeaderTuple(
        IHeaderDictionary headers,
        string timestampHeader,
        string deliveryHeader,
        string signatureHeader,
        out ProductSyncWebhookDelivery delivery,
        out bool anyPresent)
    {
        var ts = headers[timestampHeader];
        var id = headers[deliveryHeader];
        var sig = headers[signatureHeader];
        anyPresent = ts.Count > 0 || id.Count > 0 || sig.Count > 0;

        if (ts.Count > 1 || id.Count > 1 || sig.Count > 1)
        {
            delivery = default!;
            return false;
        }

        delivery = new ProductSyncWebhookDelivery(ts.ToString(), id.ToString(), sig.ToString());
        return true;
    }
}
