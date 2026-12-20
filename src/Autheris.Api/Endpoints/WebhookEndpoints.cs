namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using System;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Security;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public static class WebhookEndpoints
{
    public static IEndpointRouteBuilder MapWebhookEndpoints(this IEndpointRouteBuilder app, GatewayOptions gatewayOptions)
    {
        // dbt Cloud signs the body with HMAC-SHA256; it cannot send a bearer token, so the route is anonymous and the
        // signature is verified here, in core, before any module code runs. Without the dbt module the route answers 404.
        app.MapPost("/api/v1/webhooks/dbt-cloud", HandleDbtCloudWebhookAsync)
           .AllowAnonymous()
           .WithRequestBodyLimit(DbtCloudWebhookMaxBytes)
           .WithAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        return app;
    }

    private const int DbtCloudWebhookMaxBytes = 2 * 1024 * 1024;
    private const int Sha256HexLength = 64;

    internal static async Task<IResult> HandleDbtCloudWebhookAsync(HttpContext context, CancellationToken ct = default)
    {
        // Step 1: the module decides presence; an absent module answers 404 before any header, body or option is read.
        if (context.RequestServices.GetService<IServiceProviderIsService>()?.IsService(typeof(IDbtCloudWebhookHandler)) != true)
        {
            return Results.NotFound();
        }

        // Step 2: signature header, in a fixed order. Missing and invalid signatures share one fixed 401 body.
        var (signatureHeader, allowPrefix) = SelectDbtCloudSignatureHeader(context.Request.Headers);
        if (string.IsNullOrWhiteSpace(signatureHeader))
        {
            return SignatureRejected();
        }

        // Step 3: bounded read (2 MB cap for an unauthenticated webhook).
        var (payload, tooLarge) = await EndpointSecurity.TryReadBodyAsync(
            context.Request,
            DbtCloudWebhookMaxBytes,
            "Webhook payload exceeds maximum allowed size (2 MB).",
            ct);
        if (payload == null)
        {
            return tooLarge!;
        }

        // Step 4: the shared verifier (constant-time HMAC against the configured secret only, then the replay store).
        var options = context.RequestServices.GetRequiredService<IOptions<GatewayOptions>>().Value;
        var bypass = IsBypassActive(context, options.IsDbtCloudWebhookSignatureBypassed);
        var logger = context.RequestServices.GetService<ILoggerFactory>()?.CreateLogger(typeof(WebhookEndpoints).FullName!);
        if (bypass)
        {
            logger?.LogWarning("Dbt webhook signature validation is bypassed by dangerous configuration.");
        }

        var delivery = new InboundWebhookDelivery(signatureHeader, allowPrefix);
        var verification = await VerifyAsync(context, DbtCloudProfile, payload, delivery, options.Dbt.WebhookSecret, bypass, ct);
        switch (verification.Outcome)
        {
            case InboundWebhookOutcome.Unauthorized:
                logger?.LogWarning("Unauthorized dbt Cloud webhook call: invalid HMAC signature.");
                return SignatureRejected();
            case InboundWebhookOutcome.Unavailable:
                return Results.Json(
                    new DbtWebhookProcessingResult(false, "Webhook deduplication unavailable.", StoreUnavailable: true),
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            case InboundWebhookOutcome.Duplicate:
                return Results.Ok(new DbtWebhookProcessingResult(true, "Duplicate delivery skipped."));
            case InboundWebhookOutcome.TooLarge:
                return ApiProblems.PayloadTooLarge("Webhook payload exceeds maximum allowed size (2 MB).", context);
        }

        // Step 5: only a verified payload reaches the module; the handler is resolved here, never earlier. The replay key was taken by the
        // verifier; a delivery the handler did not process (failure answer or exception) releases it, so dbt Cloud's retry is processed
        // instead of being acknowledged as a duplicate (#2011 L-3).
        var handler = context.RequestServices.GetRequiredService<IDbtCloudWebhookHandler>();
        DbtWebhookProcessingResult result;
        try
        {
            result = await handler.HandleVerifiedAsync(payload, ct);
        }
        catch
        {
            await ReleaseReplayAsync(context, DbtCloudProfile, payload, delivery, logger);
            throw;
        }

        if (!result.Success)
        {
            await ReleaseReplayAsync(context, DbtCloudProfile, payload, delivery, logger);
            var statusCode = result.StoreUnavailable
                ? StatusCodes.Status503ServiceUnavailable
                : StatusCodes.Status401Unauthorized;
            return Results.Json(result, statusCode: statusCode);
        }

        return Results.Ok(result);
    }

    private static (string? Value, bool AllowPrefix) SelectDbtCloudSignatureHeader(IHeaderDictionary headers)
    {
        if (headers.TryGetValue("X-Dbt-Signature", out var dbtSig) && !string.IsNullOrWhiteSpace(dbtSig))
        {
            return (dbtSig.ToString(), true);
        }

        if (headers.TryGetValue("X-Hub-Signature-256", out var hubSig) && !string.IsNullOrWhiteSpace(hubSig))
        {
            return (hubSig.ToString(), true);
        }

        // dbt Cloud sends the bare hex digest in Authorization. Anything with a scheme (Bearer, Basic, ...) is not a signature.
        var authorization = headers.Authorization.ToString();
        return IsBareSha256Hex(authorization) ? (authorization, false) : (null, false);
    }

    private static bool IsBareSha256Hex(string value)
    {
        if (value.Length != Sha256HexLength)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// A per-webhook signature bypass flag acts only in the Development host environment (startup also fails outside Development while one
    /// is set). A missing host environment counts as not Development.
    /// </summary>
    internal static bool IsBypassActive(HttpContext context, bool flag) =>
        flag && context.RequestServices?.GetService<IHostEnvironment>()?.IsDevelopment() == true;

    /// <summary>
    /// The one 401 answer of every inbound webhook: a missing, malformed or wrong signature, a missing delivery header and a stale timestamp are
    /// indistinguishable to the caller.
    /// </summary>
    internal static IResult SignatureRejected() =>
        ApiProblems.Indistinguishable(StatusCodes.Status401Unauthorized, ApiErrorCodes.WebhookSignatureOrFormatInvalid, "Invalid or missing HMAC signature.");

    /// <summary>Runs the shared verifier with the replay store and clock of the request services.</summary>
    internal static ValueTask<InboundWebhookVerification> VerifyAsync(
        HttpContext context,
        InboundWebhookProfile profile,
        string payload,
        InboundWebhookDelivery delivery,
        string? secret,
        bool bypass,
        CancellationToken ct)
    {
        var verifier = new InboundWebhookVerifier(
            context.RequestServices?.GetService<IDistributedClusterStateProvider>(),
            context.RequestServices?.GetService<TimeProvider>());
        var secretBytes = string.IsNullOrWhiteSpace(secret) ? [] : Encoding.UTF8.GetBytes(secret);
        return verifier.VerifyAsync(profile, Encoding.UTF8.GetBytes(payload), delivery, secretBytes, bypass, ct);
    }

    /// <summary>
    /// Releases the replay key of a verified delivery the handler did not process. Never throws: a failed release only means the provider's
    /// retry is answered as a duplicate until the replay window ends, which is logged.
    /// </summary>
    internal static async Task ReleaseReplayAsync(
        HttpContext context, InboundWebhookProfile profile, string payload, InboundWebhookDelivery delivery, ILogger? logger)
    {
        var verifier = new InboundWebhookVerifier(
            context.RequestServices?.GetService<IDistributedClusterStateProvider>(),
            context.RequestServices?.GetService<TimeProvider>());
        bool released;
        try
        {
            released = await verifier.ReleaseReplayAsync(profile, Encoding.UTF8.GetBytes(payload), delivery, CancellationToken.None);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            released = false;
        }

        if (!released)
        {
            logger?.LogWarning("The replay key of an unprocessed {Webhook} webhook delivery could not be released.", profile.Name);
        }
    }

    internal static readonly InboundWebhookProfile DbtCloudProfile = new()
    {
        Name = "dbt-cloud",
        MaxBodyBytes = DbtCloudWebhookMaxBytes,
        HonoursSignatureBypass = true
    };
}
