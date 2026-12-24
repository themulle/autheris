using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Governance.Requests;

/// <summary>Resolves the workflow route of a new request and applies the limits of the route (maximum duration, resolvable approver).</summary>
internal static class WorkflowRouteSelector
{
    /// <summary>
    /// The route that directs a new request: the same resolution as the external decision uses (domain, then global; removed or unknown
    /// scope kinds are inert). Requests without a table target fall back to the global route. A route to an external system that is
    /// disabled, unknown or not a workflow system is an internal route.
    /// </summary>
    public static async Task<ConsentWorkflowRouteResolution> ResolveAsync(
        IConsentWorkflowRouter? router, IConsentWorkflowConfigRepository? config, TableIdentifier table, CancellationToken ct)
    {
        var route = router is not null && table.TableName is not null
            ? await router.ResolveForTableAsync(table, ct).ConfigureAwait(false)
            : await ResolveGlobalAsync(config, ct).ConfigureAwait(false);
        if (route is not { Mode: ConsentWorkflowMode.External, ExternalSystemId: { } systemId })
        {
            return route with { Mode = ConsentWorkflowMode.Internal, ExternalSystemId = null };
        }

        var system = config is null
            ? null
            : await config.GetExternalWorkflowSystemAsync(systemId, ct).ConfigureAwait(false);
        return system is { IsActiveWorkflow: true }
            ? route
            : route with { Mode = ConsentWorkflowMode.Internal, ExternalSystemId = null };
    }

    /// <summary>Refuses a submission whose requested validity runs longer than the maximum duration of its workflow route.</summary>
    public static void EnsureWithinMaximum(ConsentWorkflowRouteResolution route, DateTimeOffset validFrom, DateTimeOffset validTo)
    {
        if (WorkflowRouteDuration.Exceeds(route, validFrom, validTo))
        {
            throw new ConsentRequestException(
                ConsentDecisionErrorCodes.ValidityExceedsMaximum,
                $"The validity exceeds the maximum of {route.MaxDurationDays} days of the workflow route.");
        }
    }

    /// <summary>
    /// A route that requires a resolvable approver refuses a submission for which no eligible decider is named
    /// (no owner group and neither Data Governance nor IT administrators); only an explicitly configured route imposes the check.
    /// </summary>
    public static async Task EnsureResolvableApproverAsync(
        ApproverResolver approverResolver, ConsentWorkflowRouteResolution route, ConsentRequestKind kind, ConsentRequest draft, CancellationToken ct)
    {
        if (route is not { Mode: ConsentWorkflowMode.Internal, RequireResolvableApprover: true, MatchedScopeKind: not null })
        {
            return;
        }

        var target = draft.ContainerId is { } containerId && draft.ContainerKind is { } containerKind
            ? PermissionTarget.ForContainer(containerKind, containerId)
            : PermissionTarget.ForTable(draft.TableIdentifier);
        var set = await approverResolver.ResolveAsync(kind, target, draft.RequesterSid, draft.RequestedGranteeRef, ct).ConfigureAwait(false);
        if (!set.HasEligibleDecider)
        {
            throw new ConsentRequestException(
                "NO_RESOLVABLE_APPROVER", "The workflow route requires an approver, and no eligible approver can be determined for this target.");
        }
    }

    private static async Task<ConsentWorkflowRouteResolution> ResolveGlobalAsync(IConsentWorkflowConfigRepository? config, CancellationToken ct)
    {
        var internalRoute = new ConsentWorkflowRouteResolution(
            ConsentWorkflowMode.Internal, null, ConsentWorkflowRouter.FallbackMaxDurationDays,
            ConsentWorkflowRouter.FallbackRequestTimeoutDays, true, MatchedScopeKind: null);
        if (config is null)
        {
            return internalRoute;
        }

        ConsentWorkflowRoute? global;
        if (config is IConsentWorkflowAdminRepository adminRepository)
        {
            // Removed or unknown route scopes are inert: only the global route may direct a new request.
            global = (await adminRepository.ListWorkflowRoutesAsync(ct).ConfigureAwait(false))
                .FirstOrDefault(r => r.ScopeKind == WorkflowRouteScopeKind.Global);
        }
        else
        {
            global = await config.ResolveWorkflowRouteAsync(default, ct).ConfigureAwait(false);
            global = global is { ScopeKind: WorkflowRouteScopeKind.Global } ? global : null;
        }

        if (global is null)
        {
            return internalRoute;
        }

        return new ConsentWorkflowRouteResolution(
            global.Mode,
            global.Mode == ConsentWorkflowMode.External ? global.ExternalSystemId : null,
            global.MaxDurationDays > 0 ? global.MaxDurationDays : ConsentWorkflowRouter.FallbackMaxDurationDays,
            global.RequestTimeoutDays > 0 ? global.RequestTimeoutDays : ConsentWorkflowRouter.FallbackRequestTimeoutDays,
            global.RequireResolvableApprover,
            global.ScopeKind);
    }
}
