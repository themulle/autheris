namespace Autheris.Api.Endpoints;

using System;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Plugins;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

/// <summary>The kind of a secret reference written through <c>PUT /api/v1/catalog/secrets</c>.</summary>
public enum SecretRefKind
{
    /// <summary>Not writable through the secrets route (refused with 400).</summary>
    Unsupported,

    /// <summary>#1935: server-managed plugin secret <c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>.</summary>
    PluginStore
}

/// <summary>
/// #1935: <c>PUT /api/v1/catalog/secrets</c>, the one write route for server-managed secrets. It creates a secret (no <c>If-Match</c>,
/// <c>409</c> when it exists) or replaces it (<c>If-Match: "&lt;etag&gt;"</c>, <c>412</c> when stale or missing); <c>?dryRun=true</c> runs
/// the same checks, answers <c>exists</c> and <c>etag</c> and neither writes nor audits. Values are write-only (1 byte .. 16 KiB UTF-8): no
/// answer, log or audit record carries a value. Every write is audited (<see cref="AuditEventTypes.SecretWritten"/>, fail closed) before it
/// happens.
/// </summary>
/// <remarks>
/// The route requires an authenticated caller; the decision who may write is taken per reference kind (<see cref="RequiredPolicy"/>), so
/// #1936 can add datasource secrets with owner-scoped authorization on the same route. In #1935 only <see cref="SecretRefKind.PluginStore"/>
/// references are accepted (policy <c>GovernanceAdmin</c>); every other reference is refused before any authorization or store access.
/// </remarks>
public static class SecretEndpoints
{
    internal const int MaxSecretBytes = 16 * 1024;
    private const string SecretRefMessage =
        "The secretRef is not writable through this route; supported: server-managed plugin secrets (datasource:{domain}:_pluginstore:{sourceName}:{key}).";

    private const string SecretStoreUnavailable = "Datasource secret storage is unavailable.";

    /// <summary>Maps <c>PUT /secrets</c> on the catalog route group (<c>/api/v1/catalog</c>).</summary>
    internal static RouteGroupBuilder MapSecretRoutes(this RouteGroupBuilder group)
    {
        // authenticated only at the route: the write privilege is decided per reference kind in the handler (RequiredPolicy).
        group.MapPut("/secrets", PutSecretHandler)
            .WithRequestBodyLimit(64 * 1024)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.SecretWritten);
        return group;
    }

    /// <summary>The kind of <paramref name="secretRef"/> and its canonical form; <see cref="SecretRefKind.Unsupported"/> for every other reference.</summary>
    public static SecretRefKind Classify(string? secretRef, out string canonical) =>
        PluginTableConfiguration.IsStoredPluginRef(secretRef, out canonical) ? SecretRefKind.PluginStore : SecretRefKind.Unsupported;

    /// <summary>The authorization policy a caller must satisfy to write a reference of <paramref name="kind"/>; null when none may.</summary>
    public static string? RequiredPolicy(SecretRefKind kind) => kind switch
    {
        SecretRefKind.PluginStore => GatewayPolicies.GovernanceAdmin,
        _ => null
    };

    /// <summary>The audit/response name of a reference kind.</summary>
    public static string KindName(SecretRefKind kind) => kind switch
    {
        SecretRefKind.PluginStore => "pluginStore",
        _ => "unsupported"
    };

    internal static async Task<IResult> PutSecretHandler(
        SecretWriteRequest? request,
        IPluginSecretStore store,
        IAuthorizationService authorization,
        Autheris.Application.Audit.IAuditWriter auditWriter,
        IOptions<GatewayOptions> gatewayOptions,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!DryRunQuery.TryRead(httpContext, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        DryRunQuery.MarkAudit(httpContext, dryRun);
        if (request is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The request body is required.", httpContext);
        }

        if (!TryResolveSecretRef(request.SecretRef, gatewayOptions.Value, httpContext, out var kind, out var canonical, out var invalid))
        {
            return invalid!;
        }

        // per-kind write privilege (fail closed: a kind without a policy is never writable).
        var policy = RequiredPolicy(kind);
        if (policy is null || !(await authorization.AuthorizeAsync(httpContext.User, policy).ConfigureAwait(false)).Succeeded)
        {
            return ApiProblems.Forbidden(httpContext: httpContext);
        }

        var value = request.Value is null ? [] : Encoding.UTF8.GetBytes(request.Value);
        if (value.Length == 0 || value.Length > MaxSecretBytes)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The value must be between 1 byte and 16 KiB (UTF-8).", httpContext);
        }

        if (!TryReadIfMatch(httpContext, out var expectedETag))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "If-Match must be a single entity tag.", httpContext);
        }

        var action = expectedETag is null ? "create" : "replace";
        try
        {
            if (!store.IsAvailable)
            {
                return ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, SecretStoreUnavailable, httpContext);
            }

            var current = store.Describe(canonical);
            if (PreconditionProblem(current, expectedETag, httpContext) is { } precondition)
            {
                return precondition;
            }

            if (dryRun)
            {
                if (current.ETag is not null)
                {
                    httpContext.Response.Headers.ETag = Quote(current.ETag);
                }

                return Results.Ok(new { secretRef = canonical, kind = KindName(kind), action, dryRun, exists = current.Exists, etag = current.ETag, status = "VALID" });
            }

            // fail closed: the write happens only after its audit record is stored; the record names the reference, never the value.
            await auditWriter.RecordRequiredAsync(SecretAudit(httpContext, canonical, kind, action, "ALLOW"), ct).ConfigureAwait(false);
            var result = store.Write(canonical, value, expectedETag);
            if (result.Status != PluginSecretWriteStatus.Written)
            {
                await auditWriter.RecordBestEffortAsync(SecretAudit(httpContext, canonical, kind, action, "DENY"), CancellationToken.None).ConfigureAwait(false);
                return result.Status == PluginSecretWriteStatus.AlreadyExists
                    ? ApiProblems.Conflict(ApiErrorCodes.Conflict, "The secret exists; replace it with If-Match.", httpContext)
                    : ApiProblems.Problem(StatusCodes.Status412PreconditionFailed, ApiErrorCodes.PreconditionFailed, "The secret changed or does not exist.", httpContext);
            }

            httpContext.Response.Headers.ETag = Quote(result.ETag!);
            return Results.Ok(new { secretRef = canonical, kind = KindName(kind), action, dryRun, etag = result.ETag, status = ApiStatusValues.Saved });
        }
        catch (InvalidOperationException)
        {
            return ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, SecretStoreUnavailable, httpContext);
        }
        finally
        {
            Array.Clear(value);
        }
    }

    private static IResult? PreconditionProblem(PluginSecretMetadata current, string? expectedETag, HttpContext httpContext)
    {
        if (expectedETag is null && current.Exists)
        {
            return ApiProblems.Conflict(ApiErrorCodes.Conflict, "The secret exists; replace it with If-Match.", httpContext);
        }

        if (expectedETag is not null && (!current.Exists || !string.Equals(current.ETag, expectedETag, StringComparison.Ordinal)))
        {
            return ApiProblems.Problem(StatusCodes.Status412PreconditionFailed, ApiErrorCodes.PreconditionFailed, "The secret changed or does not exist.", httpContext);
        }

        return null;
    }

    private static bool TryResolveSecretRef(
        string? secretRef,
        GatewayOptions options,
        HttpContext httpContext,
        out SecretRefKind kind,
        out string canonical,
        out IResult? invalid)
    {
        invalid = null;
        kind = Classify(secretRef, out canonical);
        if (kind == SecretRefKind.Unsupported)
        {
            invalid = ApiProblems.BadRequest(ApiErrorCodes.BadRequest, SecretRefMessage, httpContext);
            return false;
        }

        // the reference's domain must pass the data-source allowlist like every catalog definition (same answer as "not configured").
        var domain = canonical.Split(':')[1];
        if (!DataSourceAllowlistGuard.IsAllowed(options, domain))
        {
            invalid = ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The specified dataSource is not configured.", httpContext);
            return false;
        }

        return true;
    }

    private static bool TryReadIfMatch(HttpContext httpContext, out string? expectedETag)
    {
        expectedETag = null;
        var header = httpContext.Request.Headers.IfMatch;
        if (header.Count == 0)
        {
            return true;
        }

        if (header.Count != 1 || string.IsNullOrWhiteSpace(header[0]))
        {
            return false;
        }

        var raw = header[0]!.Trim();
        if (raw.StartsWith("W/", StringComparison.Ordinal) || raw == "*" || raw.Contains(',', StringComparison.Ordinal))
        {
            return false;
        }

        expectedETag = raw.Trim('"');
        return expectedETag.Length is > 0 and <= 128;
    }

    private static string Quote(string etag) => "\"" + etag + "\"";

    private static AuditLogEntry SecretAudit(HttpContext httpContext, string secretRef, SecretRefKind kind, string action, string decision) => new()
    {
        EventType = AuditEventTypes.SecretWritten,
        ActorSid = httpContext.User.GetUserSid()?.Value ?? httpContext.User.Identity?.Name ?? "system-admin",
        TargetTable = secretRef,
        Decision = decision,
        TraceId = httpContext.TraceIdentifier,
        DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { secretRef, refKind = KindName(kind), action })
    };
}

/// <summary>#1935: body of <c>PUT /api/v1/catalog/secrets</c>. <c>Value</c> is UTF-8 text of at most 16 KiB; it is never returned.</summary>
public sealed record SecretWriteRequest(string SecretRef, string Value)
{
    /// <summary>Never prints the value.</summary>
    public override string ToString() => $"SecretWriteRequest {{ SecretRef = {SecretRef} }}";
}
