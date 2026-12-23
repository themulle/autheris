using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

namespace Autheris.Application.Governance.Requests;

/// <summary>
/// Materializes approved <see cref="ConsentRequestKind.ProfileAssignment"/> requests into individual signed grants.
/// Profile assignments require Data Governance or Data Owner capacity and a finite expiration date.
/// </summary>
public sealed class ProfileAssignmentApplier(
    IAccessProfileRepository profileRepository,
    IProfileGrantMaterializer materializer,
    IProfileAssignmentStore? assignmentStore = null) : IGrantEffectApplier
{
    private readonly IAccessProfileRepository _profileRepository = profileRepository ?? throw new ArgumentNullException(nameof(profileRepository));
    private readonly IProfileGrantMaterializer _materializer = materializer ?? throw new ArgumentNullException(nameof(materializer));
    private readonly IProfileAssignmentStore? _assignmentStore = assignmentStore;

    public ConsentRequestKind RequestKind => ConsentRequestKind.ProfileAssignment;

    public async Task<IReadOnlyList<GrantRef>> ApplyAsync(
        IGovernanceTransaction transaction,
        ApprovedPermission approved,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(approved);

        if (approved.SelfGrant || approved.Capacity is ApproverCapacity.ItAdmin or ApproverCapacity.SelfGrant)
        {
            throw new ConsentDecisionException("FORBIDDEN", "IT administrators cannot approve profile assignment grants.", 403);
        }

        if (approved.ValidTo <= approved.ValidFrom || approved.ValidTo >= DateTimeOffset.MaxValue)
        {
            throw new ConsentDecisionException(GrantErrorCodes.EndDateRequired, "Profile assignment grants require a finite expiration date.", 422);
        }

        var req = approved.Request;
        if (ProfileAssignmentSnapshots.Parse(req).ExtendingConsentId is { } extendingConsentId)
        {
            return await ExtendPatternCoverageAsync(transaction, approved, extendingConsentId, ct).ConfigureAwait(false);
        }

        if (!req.ProfileId.HasValue || req.ProfileId.Value == Guid.Empty)
        {
            throw new ConsentDecisionException("VALIDATION_ERROR", "Profile assignment requests require a valid profileId.", 422);
        }

        if (string.IsNullOrWhiteSpace(req.RequestedGranteeRef))
        {
            throw new ConsentDecisionException("VALIDATION_ERROR", "Grant target grantee reference is missing.", 422);
        }

        var profile = await _profileRepository.GetProfileAsync(req.ProfileId.Value.ToString("D"), ct).ConfigureAwait(false)
            ?? throw new ConsentDecisionException("NOT_FOUND", $"Access profile '{req.ProfileId.Value:D}' was not found.", 404);

        return await _materializer.MaterializeProfileAsync(transaction, approved, profile, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// A system-initiated pattern coverage request extends the approving owners of the existing pattern grant with the
    /// owners of the newly matched object (with a new signed grant record) instead of creating another profile grant.
    /// </summary>
    private async Task<IReadOnlyList<GrantRef>> ExtendPatternCoverageAsync(
        IGovernanceTransaction transaction,
        ApprovedPermission approved,
        Guid extendingConsentId,
        CancellationToken ct)
    {
        if (_assignmentStore is null)
        {
            throw new ConsentDecisionException("SERVICE_UNAVAILABLE", "Pattern coverage extension is not available.", 503);
        }

        var req = approved.Request;
        if (req.RequesterSid != ProfileAssignmentMaintenanceService.PatternCoverageRequester)
        {
            // Only the pattern coverage monitor creates extension requests; a caller-made request never extends a grant.
            throw new ConsentDecisionException("VALIDATION_ERROR", "Only system pattern coverage requests can extend a pattern grant.", 422);
        }

        var existing = await _assignmentStore.GetConsentByIdInTransactionAsync(transaction.Transaction, extendingConsentId, ct).ConfigureAwait(false);
        if (existing is null ||
            !existing.IsPatternGrant ||
            existing.ProfileAssignmentId is null ||
            existing.IsRevoked ||
            existing.ValidTo <= approved.DecidedAt ||
            existing.GranteeSid is not { } grantee ||
            !string.Equals(grantee.Value, req.RequestedGranteeRef, StringComparison.OrdinalIgnoreCase))
        {
            throw new ConsentDecisionException("CONFLICT", "The pattern grant this request extends is no longer active.", 409);
        }

        var owners = (await _assignmentStore.GetAssignmentItemsAsync(transaction.Transaction, req.Id, ct).ConfigureAwait(false))
            .Where(i => !string.IsNullOrWhiteSpace(i.OwnerSid))
            .Select(i => i.OwnerSid)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (owners.Count == 0)
        {
            throw new ConsentDecisionException("VALIDATION_ERROR", "Pattern coverage request names no owners to add.", 422);
        }

        var extended = await _materializer.ExtendApprovingOwnersAsync(
            transaction.Transaction, existing, req.Id, owners, approved.DecidedBy, approved.DecidedAt, ct).ConfigureAwait(false);

        // New approving owners can make the pattern grant apply to more tables (issue #1044).
        await _assignmentStore.IncrementTableEpochInTransactionAsync(transaction.Transaction, existing.TableIdentifier, ct).ConfigureAwait(false);

        return
        [
            new GrantRef(
                extended.Id,
                PermissionGrantKind.Data,
                Table: null,
                ValidFrom: extended.ValidFrom,
                ValidTo: extended.ValidTo,
                GrantRecordSeq: extended.GrantRecordSeq)
        ];
    }
}
