namespace Autheris.Api.Endpoints;

using System;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Plugins;
using Autheris.Application.Security;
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

/// <summary>The kind (owner path) of a secret reference written through <c>PUT /api/v1/catalog/secrets</c>.</summary>
public enum SecretRefKind
{
    /// <summary>Not writable through the secrets route (refused with 400).</summary>
    Unsupported,

    /// <summary>#1935: server-managed plugin secret <c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>.</summary>
    PluginStore,

    /// <summary>#1936: secret of a datasource registration (<c>datasource:{domain}:{name}:...</c> and every other client-chosen stored reference).</summary>
    Registration,

    /// <summary>#1936: secret of an OpenAPI ingestion (<c>datasource:{domain}:apikey|bearer|oauth2:{id}</c>).</summary>
    OpenApiIngestion,

    /// <summary>#1936: secret of an access-planning registration (<c>datasource:{domain}:{name}:auth_secret</c>).</summary>
    AccessPlanning
}

/// <summary>
/// #1935, #1936: <c>PUT /api/v1/catalog/secrets</c>, the one write route for server-managed secrets. It creates a plugin secret (no
/// <c>If-Match</c>, <c>409</c> when it exists), replaces any stored secret (<c>If-Match: "&lt;etag&gt;"</c>, <c>412</c> when stale or
/// missing) or restores the retained previous value (<c>"rollback": true</c> with <c>If-Match</c>); <c>?dryRun=true</c> runs the same checks,
/// answers <c>exists</c> and <c>etag</c> and neither writes nor audits. Values are write-only (1 byte .. 16 KiB UTF-8): no answer, log, audit
/// record or invalidation message carries a value. Every write is audited (<see cref="AuditEventTypes.SecretWritten"/>, fail closed) before it
/// happens, and a replacement is announced to every replica (<see cref="ISecretChangeNotifier"/>).
/// </summary>
/// <remarks>
/// The route requires an authenticated caller; who may write is decided per reference kind, the owner path of the reference: the policy of
/// the original write (<see cref="RequiredPolicy"/>) or, for datasource secrets, membership in the owner group of the governance domain named
/// like the reference's domain. Datasource secrets are created by their registration paths only; this route replaces them.
/// </remarks>
public static partial class SecretEndpoints
{
    internal const int MaxSecretBytes = 16 * 1024;
    private const string SecretRefMessage =
        "The secretRef is not writable through this route; supported: stored datasource secrets (datasource:{domain}:...) and server-managed plugin secrets (datasource:{domain}:_pluginstore:{sourceName}:{key}).";

    private const string SecretStoreUnavailable = "Datasource secret storage is unavailable.";
    private const string ExistsMessage = "The secret exists; replace it with If-Match.";
    private const string StaleMessage = "The secret changed or does not exist.";

    [GeneratedRegex(@"^datasource:[a-z0-9_-]{1,64}:(apikey|bearer|oauth2):[0-9a-f]{32}(-client-secret)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex OpenApiRefRegex();

    [GeneratedRegex(@"^datasource:[a-z0-9_-]{1,64}:[^:]+:auth_secret(-client-secret)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex AccessPlanningRefRegex();

    /// <summary>Maps <c>PUT /secrets</c> on the catalog route group (<c>/api/v1/catalog</c>).</summary>
    internal static RouteGroupBuilder MapSecretRoutes(this RouteGroupBuilder group)
    {
        // authenticated only at the route: the write privilege is decided per reference kind in the handler (owner path).
        group.MapPut("/secrets", PutSecretHandler)
            .WithRequestBodyLimit(64 * 1024)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.SecretWritten);
        return group;
    }

    /// <summary>The kind of <paramref name="secretRef"/> and its canonical form; <see cref="SecretRefKind.Unsupported"/> for every other reference.</summary>
    public static SecretRefKind Classify(string? secretRef, out string canonical)
    {
        if (PluginTableConfiguration.IsStoredPluginRef(secretRef, out canonical))
        {
            return SecretRefKind.PluginStore;
        }

        if (!DatasourceSecretRefPolicy.TryCanonicalize(secretRef, out canonical) ||
            !DatasourceSecretRefPolicy.IsStoredRef(canonical) ||
            DatasourceSecretRefPolicy.IsPluginStoreRef(canonical))
        {
            canonical = string.Empty;
            return SecretRefKind.Unsupported;
        }

        return OpenApiRefRegex().IsMatch(canonical) ? SecretRefKind.OpenApiIngestion
            : AccessPlanningRefRegex().IsMatch(canonical) ? SecretRefKind.AccessPlanning
            : SecretRefKind.Registration;
    }

    /// <summary>The authorization policy of the original write of a reference of <paramref name="kind"/>; null when none may write it.</summary>
    public static string? RequiredPolicy(SecretRefKind kind) => kind switch
    {
        SecretRefKind.PluginStore or SecretRefKind.Registration or SecretRefKind.AccessPlanning => GatewayPolicies.GovernanceAdmin,
        SecretRefKind.OpenApiIngestion => GatewayPolicies.OpenApiPublish,
        _ => null
    };

    /// <summary>#1936: true when the owner of the reference's domain may replace it (datasource secrets; plugin secrets stay admin-only).</summary>
    public static bool DomainOwnerMayWrite(SecretRefKind kind) =>
        kind is SecretRefKind.Registration or SecretRefKind.OpenApiIngestion or SecretRefKind.AccessPlanning;

    /// <summary>The audit/response name of a reference kind.</summary>
    public static string KindName(SecretRefKind kind) => kind switch
    {
        SecretRefKind.PluginStore => "pluginStore",
        SecretRefKind.Registration => "registration",
        SecretRefKind.OpenApiIngestion => "openApiIngestion",
        SecretRefKind.AccessPlanning => "accessPlanning",
        _ => "unsupported"
    };

    internal static async Task<IResult> PutSecretHandler(
        SecretWriteRequest? request,
        IPluginSecretStore pluginStore,
        IManagedSecretStore store,
        IDatasourceSecretOwnerCheck ownerCheck,
        ISecretChangeNotifier changeNotifier,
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

        if (!TryResolveSecretRef(request.SecretRef, gatewayOptions.Value, httpContext, out var kind, out var canonical, out var domain, out var invalid))
        {
            return invalid!;
        }

        // the owner path of the reference (fail closed: a kind without a policy is never writable).
        var authority = await AuthorizeAsync(kind, domain, authorization, ownerCheck, httpContext, ct).ConfigureAwait(false);
        if (authority is null)
        {
            return ApiProblems.Forbidden(httpContext: httpContext);
        }

        var rollback = request.Rollback;
        if (rollback && !string.IsNullOrEmpty(request.Value))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "A rollback carries no value.", httpContext);
        }

        var value = rollback || request.Value is null ? [] : Encoding.UTF8.GetBytes(request.Value);
        try
        {
            if (!rollback && (value.Length == 0 || value.Length > MaxSecretBytes))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The value must be between 1 byte and 16 KiB (UTF-8).", httpContext);
            }

            if (!TryReadIfMatch(httpContext, out var expectedETag))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "If-Match must be a single entity tag.", httpContext);
            }

            if (rollback && expectedETag is null)
            {
                return ApiProblems.Problem(StatusCodes.Status428PreconditionRequired, ApiErrorCodes.PreconditionRequired, "A rollback requires If-Match.", httpContext);
            }

            var action = rollback ? "rollback" : expectedETag is null ? "create" : "replace";
            return await WriteAsync(
                new SecretWrite(kind, canonical, domain, authority, action, value, expectedETag, dryRun),
                pluginStore, store, changeNotifier, auditWriter, httpContext, ct).ConfigureAwait(false);
        }
        finally
        {
            Array.Clear(value);
        }
    }

    private sealed record SecretWrite(
        SecretRefKind Kind, string SecretRef, string Domain, string Authority, string Action, byte[] Value, string? ExpectedETag, bool DryRun);

    private static async Task<IResult> WriteAsync(
        SecretWrite write,
        IPluginSecretStore pluginStore,
        IManagedSecretStore store,
        ISecretChangeNotifier changeNotifier,
        Autheris.Application.Audit.IAuditWriter auditWriter,
        HttpContext httpContext,
        CancellationToken ct)
    {
        try
        {
            if (!store.IsAvailable)
            {
                return ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, SecretStoreUnavailable, httpContext);
            }

            var current = store.Describe(write.SecretRef);
            if (PreconditionProblem(write, current, httpContext) is { } precondition)
            {
                return precondition;
            }

            if (write.DryRun)
            {
                if (current.ETag is not null)
                {
                    httpContext.Response.Headers.ETag = Quote(current.ETag);
                }

                return Results.Ok(new
                {
                    secretRef = write.SecretRef,
                    kind = KindName(write.Kind),
                    action = write.Action,
                    dryRun = true,
                    exists = current.Exists,
                    etag = current.ETag,
                    previousRetainedUntil = current.PreviousRetainedUntil,
                    status = "VALID"
                });
            }

            // fail closed: the write happens only after its audit record is stored; the record names the reference, never the value.
            await auditWriter.RecordRequiredAsync(SecretAudit(httpContext, write, "ALLOW"), ct).ConfigureAwait(false);
            var (written, etag, missingPrevious) = Execute(write, pluginStore, store);
            if (!written)
            {
                await auditWriter.RecordBestEffortAsync(SecretAudit(httpContext, write, "DENY"), CancellationToken.None).ConfigureAwait(false);
                return missingPrevious ? NoPreviousProblem(httpContext)
                    : write.ExpectedETag is null ? ApiProblems.Conflict(ApiErrorCodes.Conflict, ExistsMessage, httpContext)
                    : StaleProblem(httpContext);
            }

            if (write.ExpectedETag is not null)
            {
                // every replica drops the old value and credentials derived from it (best effort; the cache lifetime bounds a lost message).
                await changeNotifier.PublishAsync(write.SecretRef, CancellationToken.None).ConfigureAwait(false);
            }

            httpContext.Response.Headers.ETag = Quote(etag!);
            return Results.Ok(new { secretRef = write.SecretRef, kind = KindName(write.Kind), action = write.Action, dryRun = false, etag, status = ApiStatusValues.Saved });
        }
        catch (InvalidOperationException)
        {
            return ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, SecretStoreUnavailable, httpContext);
        }
    }

    private static (bool Written, string? ETag, bool MissingPrevious) Execute(SecretWrite write, IPluginSecretStore pluginStore, IManagedSecretStore store)
    {
        if (write.ExpectedETag is null)
        {
            var created = pluginStore.Write(write.SecretRef, write.Value, null);
            return (created.Status == PluginSecretWriteStatus.Written, created.ETag, false);
        }

        var result = write.Action == "rollback"
            ? store.Rollback(write.SecretRef, write.ExpectedETag)
            : store.Replace(write.SecretRef, write.Value, write.ExpectedETag);
        return (result.Status == ManagedSecretWriteStatus.Written, result.ETag, result.Status == ManagedSecretWriteStatus.NoPreviousVersion);
    }

    /// <summary>The authority that allows the write (<c>policy</c> or <c>domainOwner</c>), or null when the caller may not write the reference.</summary>
    private static async Task<string?> AuthorizeAsync(
        SecretRefKind kind,
        string domain,
        IAuthorizationService authorization,
        IDatasourceSecretOwnerCheck ownerCheck,
        HttpContext httpContext,
        CancellationToken ct)
    {
        var policy = RequiredPolicy(kind);
        if (policy is null)
        {
            return null;
        }

        if ((await authorization.AuthorizeAsync(httpContext.User, policy).ConfigureAwait(false)).Succeeded)
        {
            return "policy";
        }

        if (!DomainOwnerMayWrite(kind))
        {
            return null;
        }

        Autheris.Domain.Security.SecurityPrincipalContext caller;
        try
        {
            caller = httpContext.GetSecurityContext();
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }

        return await ownerCheck.IsDomainOwnerAsync(caller, domain, ct).ConfigureAwait(false) ? "domainOwner" : null;
    }

    private static IResult? PreconditionProblem(SecretWrite write, ManagedSecretMetadata current, HttpContext httpContext)
    {
        // a stored row must belong to the domain its reference names (a reference is only ever written through its owner path).
        if (current.Exists && !string.Equals(current.Domain, write.Domain, StringComparison.OrdinalIgnoreCase))
        {
            return ApiProblems.Conflict(ApiErrorCodes.Conflict, "The stored secret does not belong to the reference's domain.", httpContext);
        }

        if (write.ExpectedETag is null)
        {
            return current.Exists ? ApiProblems.Conflict(ApiErrorCodes.Conflict, ExistsMessage, httpContext)
                : write.Kind != SecretRefKind.PluginStore
                    ? ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Datasource secrets are created by their registration path; this route replaces them (If-Match).", httpContext)
                    : null;
        }

        if (!current.Exists || !string.Equals(current.ETag, write.ExpectedETag, StringComparison.Ordinal))
        {
            return StaleProblem(httpContext);
        }

        return write.Action == "rollback" && current.PreviousRetainedUntil is null ? NoPreviousProblem(httpContext) : null;
    }

    private static IResult StaleProblem(HttpContext httpContext) =>
        ApiProblems.Problem(StatusCodes.Status412PreconditionFailed, ApiErrorCodes.PreconditionFailed, StaleMessage, httpContext);

    private static IResult NoPreviousProblem(HttpContext httpContext) =>
        ApiProblems.Conflict(ApiErrorCodes.Conflict, "No previous value is retained for this secret.", httpContext);

    private static bool TryResolveSecretRef(
        string? secretRef,
        GatewayOptions options,
        HttpContext httpContext,
        out SecretRefKind kind,
        out string canonical,
        out string domain,
        out IResult? invalid)
    {
        invalid = null;
        domain = string.Empty;
        kind = Classify(secretRef, out canonical);
        if (kind == SecretRefKind.Unsupported || !DatasourceSecretRefPolicy.TryGetDomain(canonical, out domain))
        {
            kind = SecretRefKind.Unsupported;
            invalid = ApiProblems.BadRequest(ApiErrorCodes.BadRequest, SecretRefMessage, httpContext);
            return false;
        }

        // the reference's domain must pass the data-source allowlist like every catalog definition (same answer as "not configured").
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

    private static AuditLogEntry SecretAudit(HttpContext httpContext, SecretWrite write, string decision) => new()
    {
        EventType = AuditEventTypes.SecretWritten,
        ActorSid = httpContext.User.GetUserSid()?.Value ?? httpContext.User.Identity?.Name ?? "system-admin",
        TargetTable = write.SecretRef,
        Decision = decision,
        TraceId = httpContext.TraceIdentifier,
        DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { secretRef = write.SecretRef, refKind = KindName(write.Kind), action = write.Action, authority = write.Authority })
    };
}

/// <summary>
/// #1935, #1936: body of <c>PUT /api/v1/catalog/secrets</c>. <c>Value</c> is UTF-8 text of at most 16 KiB and is never returned;
/// <c>Rollback</c> restores the retained previous value instead (no value).
/// </summary>
public sealed record SecretWriteRequest(string SecretRef, string? Value, bool Rollback = false)
{
    /// <summary>Never prints the value.</summary>
    public override string ToString() => $"SecretWriteRequest {{ SecretRef = {SecretRef}, Rollback = {Rollback} }}";
}
