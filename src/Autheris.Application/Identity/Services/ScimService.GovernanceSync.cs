namespace Autheris.Application.Identity.Services;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Identity.Validators;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;

public sealed partial class ScimService
{
    private async Task<PrivilegedGroupClassification?> PreparePrivilegedGroupAuditAsync(
        string realmId,
        string groupId,
        string? groupObjectSid,
        string? previousGroupObjectSid,
        IReadOnlyList<ScimMembershipAuditItem> changes,
        string operation,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (_privilegedGroupAuditor is null)
        {
            return null;
        }

        var classification = await _privilegedGroupAuditor.ClassifyGroupAsync(
realmId, groupId, groupObjectSid, previousGroupObjectSid, ct).ConfigureAwait(false);
        if (!classification.IsPrivileged)
        {
            return classification;
        }

        await _privilegedGroupAuditor.AuditBeforeMutationAsync(
realmId, groupId, groupObjectSid ?? previousGroupObjectSid, changes, classification, operation, now, ct).ConfigureAwait(false);
        return classification;
    }

    private async Task CompleteGroupChangeNotificationsAsync(
        string realmId,
        string groupId,
        string operation,
        PrivilegedGroupClassification? classification,
        DateTimeOffset now,
        CancellationToken ct)
    {
        await NotifyIdentityGovernanceChangeAsync(realmId, subjectKey: null, groupId: groupId, now, ct).ConfigureAwait(false);

        if (_privilegedGroupAuditor is not null && classification is { IsPrivileged: true })
        {
            await _privilegedGroupAuditor.DispatchNotificationAsync(
realmId, groupId, operation, classification, now, ct).ConfigureAwait(false);
        }
    }

    private Task NotifyIdentityGovernanceChangeAsync(
        string realmId,
        string? subjectKey,
        string? groupId,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (_governanceChangeNotifier is null)
        {
            return Task.CompletedTask;
        }

        return _governanceChangeNotifier.NotifyAsync(
            GovernanceChangeEvent.ForIdentity(realmId, now, subjectKey: subjectKey, groupId: groupId),
            ct);
    }

    private static void ValidateNoSelfNesting(string groupId, IReadOnlyList<ScimGroupMember>? members)
    {
        if (members is null)
        {
            return;
        }

        foreach (var member in members)
        {
            if (ScimRequestValidator.NormalizeMemberType(member.Type) == ScimMemberTypes.Group
                && string.Equals(member.Value, groupId, StringComparison.Ordinal))
            {
                throw new ValidationException("A group cannot be nested as a member of itself.");
            }
        }
    }
}
