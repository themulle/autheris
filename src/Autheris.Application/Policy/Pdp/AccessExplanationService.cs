namespace Autheris.Application.Policy.Pdp;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy.Explain;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed record ExplainSubjectRef(string? Sid, string? Upn);

public sealed record ExplainRequest(
    ExplainSubjectRef? Subject,
    [property: JsonPropertyName("object")] string? ObjectName,
    AccessOperation? Operation,
    AccessTransport? Transport = null,
    IReadOnlyList<string>? Columns = null);

public enum ExplainOutcome
{
    Ok,
    BadRequest,
    Forbidden,
    NotFound,
    TraceUnavailable
}

public sealed record ExplainResult(ExplainOutcome Outcome, AccessExplanation? Explanation = null);

public interface IAccessExplanationService
{
    Task<ExplainResult> ExplainAsync(SecurityPrincipalContext caller, ExplainRequest request, CancellationToken ct = default);
}

/// <summary>Builds the context of another subject for an explain call; null = not resolvable (the call is rejected, fail closed).</summary>
public interface IExplainSubjectResolver
{
    ValueTask<SecurityPrincipalContext?> ResolveAsync(string? sid, string? upn, TenantId tenant, CancellationToken ct);
}

/// <summary>
/// Default resolver: a SID is accepted, but without a verified token the group set is unknown, so the context stays
/// <c>Degraded</c> (the decision point then denies and the explanation says so). A UPN cannot be resolved without a directory.
/// </summary>
public sealed class DegradedExplainSubjectResolver : IExplainSubjectResolver
{
    public ValueTask<SecurityPrincipalContext?> ResolveAsync(string? sid, string? upn, TenantId tenant, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sid))
        {
            return ValueTask.FromResult<SecurityPrincipalContext?>(null);
        }

        return ValueTask.FromResult<SecurityPrincipalContext?>(new SecurityPrincipalContext
        {
            UserSid = new Sid(sid),
            TenantId = tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "explain"
        });
    }
}

/// <summary>
/// Explain. The decision always comes from <see cref="IAccessDecisionPoint"/>
/// (no second decision logic). Roles only gate this control-plane read, they never grant data access.
/// </summary>
public sealed class AccessExplanationService(
    IAccessDecisionPoint decisionPoint,
    ITableMetadataRepository tables,
    ICatalogVisibilityService visibility,
    IContainerOwnership owners,
    IExplainSubjectResolver subjectResolver,
    IAuditWriter audit,
    TimeProvider? timeProvider = null,
    IDecisionTraceBuilder? traceBuilder = null,
    IDecisionTraceAudienceResolver? audienceResolver = null,
    ILogger<AccessExplanationService>? logger = null) : IAccessExplanationService
{
    private const int MaxSubjectLength = 256;
    private static readonly Regex SubjectIdFormat = new(@"^[A-Za-z0-9._:@\-]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<ExplainResult> ExplainAsync(SecurityPrincipalContext caller, ExplainRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(request);

        var (outcome, explanation, subjectSid) = await ExplainCoreAsync(caller, request, ct).ConfigureAwait(false);
        await AuditAsync(AuditEventTypes.AuthzExplain, caller, request.ObjectName, subjectSid, outcome, explanation?.Allowed, ct).ConfigureAwait(false);
        return new ExplainResult(outcome, outcome == ExplainOutcome.Ok ? explanation : null);
    }

    private async Task<(ExplainOutcome, AccessExplanation?, string?)> ExplainCoreAsync(SecurityPrincipalContext caller, ExplainRequest request, CancellationToken ct)
    {
        var sidText = request.Subject?.Sid?.Trim();
        var upnText = request.Subject?.Upn?.Trim();
        if ((string.IsNullOrEmpty(sidText) && string.IsNullOrEmpty(upnText))
            || request.Operation is not { } operation || !Enum.IsDefined(operation)
            || (request.Transport is { } transport && !Enum.IsDefined(transport))
            || !IsValidSubjectId(sidText) || (upnText?.Length > MaxSubjectLength))
        {
            return (ExplainOutcome.BadRequest, null, string.IsNullOrEmpty(sidText) || sidText.Length > MaxSubjectLength ? null : sidText);
        }

        var (lookup, visibleMetadata, rawMetadata) = await FindObjectAsync(caller, request.ObjectName, ct).ConfigureAwait(false);
        if (lookup != ExplainOutcome.Ok)
        {
            return (lookup, null, sidText);
        }

        try
        {
            var tenant = caller.TenantId;
            var isSelf = IsSelf(caller, sidText, upnText);
            if (!isSelf && !await IsPrivilegedAsync(caller, rawMetadata!.Identifier, ct).ConfigureAwait(false))
            {
                return (ExplainOutcome.Forbidden, null, sidText);
            }

            var targetMetadata = isSelf ? visibleMetadata! : rawMetadata!;
            var subject = isSelf ? caller : await subjectResolver.ResolveAsync(sidText, upnText, tenant, ct).ConfigureAwait(false);
            if (subject is null)
            {
                return (ExplainOutcome.BadRequest, null, sidText);
            }

            var explanation = await decisionPoint.ExplainAsync(
                new AccessRequest(subject, targetMetadata, operation, request.Transport ?? AccessTransport.Rest, request.Columns, Trace: true),
                ct).ConfigureAwait(false);
            var resolved = subject.GroupResolutionStatus == Autheris.Domain.Identity.GroupResolutionStatus.Complete;
            var isNonPrivilegedSelf = isSelf
                && !caller.HasRole(GatewayRole.GovernanceAdmin)
                && !caller.HasRole(GatewayRole.SecurityAuditor);

            if (isNonPrivilegedSelf)
            {
                explanation = explanation with
                {
                    Trace = explanation.Trace.Select(r => r with { SourceId = null }).ToList(),
                    Grants = [],
                    SubjectResolved = resolved
                };
            }
            else
            {
                explanation = explanation with { SubjectResolved = resolved };
            }

            if (explanation.Allowed)
            {
                var decisionTrace = await BuildDecisionTraceAsync(caller, subject, targetMetadata, request, explanation, ct).ConfigureAwait(false);
                if (decisionTrace is null)
                {
                    return (ExplainOutcome.TraceUnavailable, null, subject.UserSid.Value);
                }

                explanation = explanation with { DecisionTrace = decisionTrace };
            }

            return (ExplainOutcome.Ok, explanation, subject.UserSid.Value);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Any resolution error denies: the caller learns nothing beyond "not found".
            return (ExplainOutcome.NotFound, null, sidText);
        }
    }

    /// <summary>The audience-filtered trace of an allowed explanation; null when it cannot be produced (the whole explain then fails closed).</summary>
    private async Task<IReadOnlyList<DecisionTraceEntry>?> BuildDecisionTraceAsync(
        SecurityPrincipalContext caller,
        SecurityPrincipalContext subject,
        TableMetadata target,
        ExplainRequest request,
        AccessExplanation explanation,
        CancellationToken ct)
    {
        if (traceBuilder is null || explanation.SourceDecision is not { } decision)
        {
            return null;
        }

        try
        {
            var audience = audienceResolver is null
                ? DecisionTraceAudience.Self
                : await audienceResolver.ResolveAsync(caller, target.Identifier, DecisionTraceAudiences.RestrictedScopeHeld(caller, decision), ct).ConfigureAwait(false);
            return await traceBuilder.BuildAsync(
                new DecisionTraceContext(subject, target, request.Operation!.Value, request.Transport ?? AccessTransport.Rest, decision, audience),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Only the mechanism and the exception type are logged: nothing about the caller, the object or the exception message.
            logger?.LogWarning(
                "Decision trace unavailable (mechanism {Mechanism}, {ExceptionType}).",
                (ex as DecisionTraceUnavailableException)?.Mechanism, ex.GetType().Name);
            return null;
        }
    }

    /// <summary>Uniform NotFound for unknown, foreign-tenant, hidden or unresolvable objects (no existence oracle).</summary>
    private async Task<(ExplainOutcome Outcome, TableMetadata? VisibleMetadata, TableMetadata? RawMetadata)> FindObjectAsync(SecurityPrincipalContext caller, string? objectName, CancellationToken ct)
    {
        if (!DatasetId.TryParse(objectName, out var id))
        {
            return (ExplainOutcome.BadRequest, null, null);
        }

        if (caller.ResolvedTenant is not { Value: not null } tenant)
        {
            return (ExplainOutcome.NotFound, null, null);
        }

        var (found, visible, raw) = await VisibleObjectResolver.ResolveAsync(tables, visibility, caller, tenant, id, ct).ConfigureAwait(false);
        return found ? (ExplainOutcome.Ok, visible, raw) : (ExplainOutcome.NotFound, null, null);
    }

    private static bool IsValidSubjectId(string? sid)
        => string.IsNullOrEmpty(sid) || (sid.Length <= MaxSubjectLength && SubjectIdFormat.IsMatch(sid));

    private static bool IsSelf(SecurityPrincipalContext caller, string? sid, string? upn)
    {
        var sidMatches = string.IsNullOrEmpty(sid) || caller.UserSid.Equals(new Sid(sid));
        var callerUpn = caller.Principal?.FindFirst(ClaimTypes.Upn)?.Value ?? caller.Principal?.FindFirst("upn")?.Value;
        var upnMatches = string.IsNullOrEmpty(upn) || (callerUpn is not null && string.Equals(upn, callerUpn, StringComparison.OrdinalIgnoreCase));
        return sidMatches && upnMatches;
    }

    private async Task<bool> IsPrivilegedAsync(SecurityPrincipalContext caller, TableIdentifier table, CancellationToken ct)
        => caller.HasRole(GatewayRole.GovernanceAdmin)
           || caller.HasRole(GatewayRole.SecurityAuditor)
           || await owners.IsAuthorizedApproverForTableInTenantAsync(table, caller.UserSid, caller.TenantId, ct).ConfigureAwait(false);

    private Task AuditAsync(string eventType, SecurityPrincipalContext caller, string? objectName, string? subjectSid, ExplainOutcome outcome, bool? allowed, CancellationToken ct)
    {
        // Never contains predicate values or requested column data: only ids, the qualified object name and the outcome.
        var details = JsonSerializer.Serialize(new { subject = subjectSid, outcome = outcome.ToString(), allowed });
        return audit.RecordAsync(new AuditLogEntry
        {
            TenantId = caller.ResolvedTenant ?? default,
            OccurredAt = _time.GetUtcNow(),
            EventType = eventType,
            ActorSid = caller.UserSid,
            TargetTable = DatasetId.TryParse(objectName, out var id) ? DatasetId.Format(id) : string.Empty,
            Decision = outcome == ExplainOutcome.Ok && allowed != false ? "ALLOW" : "DENY",
            DetailsJson = details
        }, ct);
    }
}
