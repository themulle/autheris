using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Notifications;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

namespace Autheris.Application.Governance.Requests;

public sealed partial class PermissionRequestEngine
{
    public async Task<PermissionSubmitResult> SubmitBundleAsync(
        ClaimsPrincipal caller,
        TenantId tenantId,
        IReadOnlyList<PermissionRequestSubmission> items,
        SecurityPrincipalContext? callerContext = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(items);
        if (items.Count == 0)
        {
            throw new ConsentRequestException("VALIDATION_ERROR", "Bundle must contain at least one request item.");
        }

        ConsentSubmissionGuards.EnsureSelfServiceEnabled(_gatewayOptions);
        var validTenant = ValidateTenant(tenantId);
        var callerCtx = ValidateAuthenticatedCaller(caller, callerContext, validTenant);
        var policy = await GetTenantPolicyAsync(validTenant, ct).ConfigureAwait(false);
        var maxBundle = policy?.MaxBundleItems ?? 50;
        if (items.Count > maxBundle)
        {
            throw new ConsentRequestException("BUNDLE_LIMIT_EXCEEDED", $"Bundle exceeds maximum of {maxBundle} items.");
        }

        var maxPending = policy?.MaxPendingRequestsPerRequester ?? 100;
        var existingPending = await _approvalRepository.CountPendingRequestsForRequesterAsync(validTenant, callerCtx.UserSid, ct).ConfigureAwait(false);
        if (existingPending + items.Count > maxPending)
        {
            throw new ConsentRequestException("PENDING_REQUEST_LIMIT_EXCEEDED", $"Pending requests per requester cannot exceed {maxPending}.");
        }

        var bundleId = Guid.NewGuid();
        var prepared = new List<PreparedPermissionSubmission>(items.Count);
        var preparedDrafts = new List<ConsentRequest>(items.Count);

        // Pre-validate and prepare every item before persisting any request so a failing item leaves zero orphan requests.
        foreach (var item in items)
        {
            var normalizedItem = item with
            {
                Caller = caller,
                TenantId = validTenant,
                BundleId = bundleId,
                CallerContext = callerCtx
            };
            var next = await PrepareSubmissionAsync(
                normalizedItem,
                enforcePendingCap: false,
                bundleIdOverride: bundleId,
                preloadedPolicy: policy,
                intraBundlePending: preparedDrafts,
                ct).ConfigureAwait(false);
            EnsureGrantsAllowedByPolicy(next.PolicyRequest);
            prepared.Add(next);
            preparedDrafts.Add(next.Draft);
        }

        var created = new List<ConsentRequest>(prepared.Count);
        try
        {
            foreach (var item in prepared)
            {
                var saved = await _approvalRepository.CreateConsentRequestAsync(item.Draft, ct).ConfigureAwait(false);
                created.Add(saved);
            }

            for (var i = 0; i < created.Count; i++)
            {
                var auditEntry = BuildSubmissionAuditEntry(created[i], prepared[i]);
                await _auditWriter.RecordRequiredAsync(auditEntry, ct).ConfigureAwait(false);
            }

            for (var i = 0; i < created.Count; i++)
            {
                await AppendRequestEventAsync(
                    ConsentEventTypes.RequestCreated,
                    created[i],
                    ConsentEventPayloads.ForRequest(created[i], prepared[i].CreatedAt),
                    transaction: null,
                    ct).ConfigureAwait(false);
            }
        }
        catch
        {
            await CompensateCreatedBundleRequestsAsync(created).ConfigureAwait(false);
            throw;
        }

        for (var i = 0; i < created.Count; i++)
        {
            var saved = created[i];
            var prep = prepared[i];
            _logger?.LogInformation(
                "Created permission request {RequestId} of kind {RequestKind} in tenant {TenantId}.",
                saved.Id,
                saved.RequestKind,
                validTenant.Value);

            if (_notificationDispatcher is not null)
            {
                await _notificationDispatcher.DispatchAsync(
                    new GovernanceNotificationMessage(
                        AuditEventTypes.PermissionRequested,
                        validTenant.Value,
                        string.Empty,
                        saved.RequestedGranteeRef,
                        $"Permission request {saved.Id:D} ({saved.RequestKind}) submitted.",
                        prep.CreatedAt,
                        ObjectName: FormatTargetObject(saved),
                        Justification: prep.NormalizedJustification),
                    ct).ConfigureAwait(false);
            }
        }

        return new PermissionSubmitResult(created[0], created, bundleId);
    }

    private async Task CompensateCreatedBundleRequestsAsync(List<ConsentRequest> created)
    {
        for (var i = created.Count - 1; i >= 0; i--)
        {
            try
            {
                await _approvalRepository.DeleteConsentRequestAsync(created[i].TenantId, created[i].Id, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Continue compensating remaining bundle items; preserve original failure.
            }
        }
    }
}
