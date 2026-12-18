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
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

/// <summary>
/// #1935: server-managed plugin secrets (<c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>). <c>PUT /api/v1/catalog/plugin-secrets</c>
/// creates a secret (no <c>If-Match</c>) or replaces it (<c>If-Match: "&lt;etag&gt;"</c>, optimistic concurrency); <c>?dryRun=true</c>
/// validates without writing or auditing and answers whether the secret exists and its current version (ETag). Values are write-only:
/// no response, log or audit record carries a value. Every write is audited fail-closed before it happens.
/// </summary>
public static class PluginSecretEndpoints
{
    internal const int MaxPluginSecretBytes = 16 * 1024;
    private const string PluginSecretRefMessage =
        "The secretRef must be a server-managed plugin secret reference (datasource:{domain}:_pluginstore:{sourceName}:{key}).";

    private const string PluginSecretStoreUnavailable = "Datasource secret storage is unavailable.";

    /// <summary>Maps <c>PUT /plugin-secrets</c> on the catalog route group (<c>/api/v1/catalog</c>).</summary>
    internal static RouteGroupBuilder MapPluginSecretRoutes(this RouteGroupBuilder group)
    {
        group.MapPut("/plugin-secrets", PutPluginSecretHandler)
            .WithRequestBodyLimit(64 * 1024)
            .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
            .WithAudit(AuditLevel.Full, AuditEventTypes.PluginSecretWritten);
        return group;
    }

    internal static async Task<IResult> PutPluginSecretHandler(
        PluginSecretWriteRequest? request,
        IPluginSecretStore store,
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

        if (!TryResolvePluginSecretRef(request.SecretRef, gatewayOptions.Value, httpContext, out var canonical, out var invalid))
        {
            return invalid!;
        }

        var value = request.Value is null ? [] : Encoding.UTF8.GetBytes(request.Value);
        if (value.Length == 0 || value.Length > MaxPluginSecretBytes)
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
                return ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, PluginSecretStoreUnavailable, httpContext);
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

                return Results.Ok(new { secretRef = canonical, action, dryRun, exists = current.Exists, etag = current.ETag, status = "VALID" });
            }

            // fail closed: the write happens only after its audit record is stored; the record names the reference, never the value.
            await auditWriter.RecordRequiredAsync(PluginSecretAudit(httpContext, canonical, action, "ALLOW"), ct).ConfigureAwait(false);
            var result = store.Write(canonical, value, expectedETag);
            if (result.Status != PluginSecretWriteStatus.Written)
            {
                await auditWriter.RecordBestEffortAsync(PluginSecretAudit(httpContext, canonical, action, "DENY"), CancellationToken.None).ConfigureAwait(false);
                return result.Status == PluginSecretWriteStatus.AlreadyExists
                    ? ApiProblems.Conflict(ApiErrorCodes.Conflict, "The plugin secret exists; replace it with If-Match.", httpContext)
                    : ApiProblems.Problem(StatusCodes.Status412PreconditionFailed, ApiErrorCodes.PreconditionFailed, "The plugin secret changed or does not exist.", httpContext);
            }

            httpContext.Response.Headers.ETag = Quote(result.ETag!);
            return Results.Ok(new { secretRef = canonical, action, dryRun, etag = result.ETag, status = ApiStatusValues.Saved });
        }
        catch (InvalidOperationException)
        {
            return ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, PluginSecretStoreUnavailable, httpContext);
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
            return ApiProblems.Conflict(ApiErrorCodes.Conflict, "The plugin secret exists; replace it with If-Match.", httpContext);
        }

        if (expectedETag is not null && (!current.Exists || !string.Equals(current.ETag, expectedETag, StringComparison.Ordinal)))
        {
            return ApiProblems.Problem(StatusCodes.Status412PreconditionFailed, ApiErrorCodes.PreconditionFailed, "The plugin secret changed or does not exist.", httpContext);
        }

        return null;
    }

    private static bool TryResolvePluginSecretRef(
        string? secretRef,
        GatewayOptions options,
        HttpContext httpContext,
        out string canonical,
        out IResult? invalid)
    {
        invalid = null;
        if (!PluginTableConfiguration.IsStoredPluginRef(secretRef, out canonical))
        {
            invalid = ApiProblems.BadRequest(ApiErrorCodes.BadRequest, PluginSecretRefMessage, httpContext);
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

    private static AuditLogEntry PluginSecretAudit(HttpContext httpContext, string secretRef, string action, string decision) => new()
    {
        EventType = AuditEventTypes.PluginSecretWritten,
        ActorSid = httpContext.User.GetUserSid()?.Value ?? httpContext.User.Identity?.Name ?? "system-admin",
        TargetTable = secretRef,
        Decision = decision,
        TraceId = httpContext.TraceIdentifier,
        DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { secretRef, action })
    };
}

/// <summary>#1935: body of <c>PUT /api/v1/catalog/plugin-secrets</c>. <c>Value</c> is UTF-8 text of at most 16 KiB; it is never returned.</summary>
public sealed record PluginSecretWriteRequest(string SecretRef, string Value)
{
    /// <summary>Never prints the value.</summary>
    public override string ToString() => $"PluginSecretWriteRequest {{ SecretRef = {SecretRef} }}";
}
