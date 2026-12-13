namespace Autheris.Application.ConsentRequests;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Stable governed error codes emitted by the consent decision pipeline and external decision guard.
/// </summary>
public static class ConsentDecisionErrorCodes
{
    public const string RequestNotFound = "CONSENT_REQUEST_NOT_FOUND";
    public const string PreconditionFailed = "PRECONDITION_FAILED";
    public const string WorkflowModeMismatch = "WORKFLOW_MODE_MISMATCH";
    public const string ApproverUnresolved = "APPROVER_UNRESOLVED";
    public const string SelfApprovalForbidden = "SELF_APPROVAL_FORBIDDEN";
    public const string ValidityExceedsRequested = "VALIDITY_EXCEEDS_REQUESTED";
    public const string ValidityExceedsMaximum = "VALIDITY_EXCEEDS_MAXIMUM";
    public const string RequestValidityElapsed = "REQUEST_VALIDITY_ELAPSED";
    public const string FourEyesSameApprover = "FOUR_EYES_SAME_APPROVER";
    public const string FourEyesPlanMismatch = "FOUR_EYES_PLAN_MISMATCH";
    public const string RequestNotDecidable = "CONSENT_REQUEST_NOT_DECIDABLE";
    public const string ExternalSystemNotAuthorized = "EXTERNAL_SYSTEM_NOT_AUTHORIZED";
    public const string DecisionNotPermitted = "DECISION_NOT_PERMITTED";
    public const string RerouteNotAllowed = "REROUTE_NOT_ALLOWED";
    public const string GrantNotFound = "GRANT_NOT_FOUND";
    public const string DecisionExceedsRequest = "DECISION_EXCEEDS_REQUEST";

    /// <summary>A workflow system cannot become an observer while a route or a pending request references it (issue #1161).</summary>
    public const string ExternalSystemRoleConflict = "EXTERNAL_SYSTEM_ROLE_CONFLICT";

    /// <summary>An observer system never decides, withdraws, renews, self-grants or revokes (issue #1161).</summary>
    public const string ObserverNotPermitted = "OBSERVER_NOT_PERMITTED";
}

public enum ConsentDecisionKind
{
    Approve,
    Reject
}

public sealed class ConsentDecisionException(string errorCode, string message, int statusCode = 400)
    : Exception(message)
{
    public string ErrorCode { get; } = errorCode;
    public int StatusCode { get; } = statusCode;
}

/// <summary>
/// Reads workflow routes and registered external workflow systems.
/// </summary>
public interface IConsentWorkflowConfigRepository
{
    Task<ConsentWorkflowRoute?> ResolveWorkflowRouteAsync(
        TableIdentifier table,
        CancellationToken ct = default);

    Task<ExternalWorkflowSystem?> GetExternalWorkflowSystemAsync(
        Guid systemId,
        CancellationToken ct = default);

    Task<ExternalWorkflowSystem?> GetExternalWorkflowSystemByClientIdAsync(
        string clientId,
        CancellationToken ct = default)
        => Task.FromResult<ExternalWorkflowSystem?>(null);

    /// <summary>
    /// Replaces the stored protected webhook secret only while it still equals <paramref name="expected"/> (compare-and-set; used to
    /// re-wrap legacy protected values, the row version is left unchanged). <c>false</c> when the row changed or the store cannot persist it.
    /// </summary>
    Task<bool> ReplaceExternalWorkflowSecretAsync(
        Guid systemId,
        string expected,
        string replacement,
        CancellationToken ct = default)
        => Task.FromResult(false);
}
