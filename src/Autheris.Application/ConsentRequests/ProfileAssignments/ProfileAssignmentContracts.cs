namespace Autheris.Application.ConsentRequests.ProfileAssignments;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed record ProfileAssignmentSnapshotItem(
    int ItemNo,
    string Target,
    bool IsPattern,
    string? DataSource,
    IReadOnlyList<WriteRule> WriteRules);

public sealed record ProfileAssignmentRequestContext(
    Guid ProfileId,
    string ProfileName,
    MaskingPolicyMode MaskingMode,
    IReadOnlyList<GrantRowScopeEntry> RowScope,
    IReadOnlyList<ProfileAssignmentSnapshotItem> Items,
    bool IncludesFutureObjects = false,
    Guid? ExtendingConsentId = null,
    int? ExtendingItemNo = null,
    string? ProfileFingerprint = null);

public sealed record ProfileAssignmentItemRow(
    Guid RequestId,
    int ItemNo,
    string ObjectRef,
    string OwnerSid,
    string OwnerDecision,
    string? DecidedBy = null,
    DateTimeOffset? DecidedAt = null);

public interface IProfileAssignmentTransaction : IAsyncDisposable
{
    DbTransaction Transaction { get; }
    Task CommitAsync(CancellationToken ct = default);
    Task RollbackAsync(CancellationToken ct = default);
}

/// <summary>A consent revoked by a profile-assignment revocation, with its table for event routing.</summary>
public readonly record struct RevokedProfileGrant(Guid ConsentId, TableIdentifier Table);

public interface IProfileAssignmentStore
{
    Task<IProfileAssignmentTransaction> BeginTransactionAsync(CancellationToken ct = default);

    Task UpsertAssignmentItemsAsync(
        DbTransaction? transaction,
        IReadOnlyList<ProfileAssignmentItemRow> items,
        CancellationToken ct = default);

    Task<IReadOnlyList<ProfileAssignmentItemRow>> GetAssignmentItemsAsync(
        DbTransaction? transaction,
        Guid requestId,
        CancellationToken ct = default);

    Task<int> DecideAssignmentItemsAsync(
        DbTransaction transaction,
        Guid requestId,
        IReadOnlyCollection<string> targetOwnerSids,
        string decision,
        string decidedBy,
        DateTimeOffset decidedAt,
        bool decideAllPending,
        CancellationToken ct = default);

    Task<IReadOnlyList<Consent>> GetConsentsByProfileAssignmentAsync(
        DbTransaction? transaction,
        Guid profileAssignmentId,
        CancellationToken ct = default);

    Task<Consent?> GetConsentByIdInTransactionAsync(
        DbTransaction transaction,
        Guid consentId,
        CancellationToken ct = default);

    /// <summary>Returns true only when the conditional update matched an active consent.</summary>
    Task<bool> MarkConsentRevokedInTransactionAsync(
        DbTransaction transaction,
        Guid consentId,
        Sid actorSid,
        string reason,
        DateTimeOffset now,
        CancellationToken ct = default);

    /// <summary>
    /// Appends one grant.revoked event per revoked grant inside the revoke transaction, after all its other writes.
    /// An empty list is a no-op.
    /// </summary>
    Task AppendGrantRevokedEventsInTransactionAsync(
        DbTransaction transaction,
        IReadOnlyList<RevokedProfileGrant> revokedGrants,
        DateTimeOffset occurredAt,
        CancellationToken ct = default);

    Task AddApprovingOwnersInTransactionAsync(
        DbTransaction transaction,
        Consent consent,
        IReadOnlyCollection<string> ownerSids,
        CancellationToken ct = default);

    /// <summary>
    /// Advances the table epoch (or, for a pattern grant, the catalog version) inside <paramref name="transaction"/>. A store with a domain
    /// governance epoch advances it in the same transaction, so other replicas observe the change from the database even when the
    /// post-commit invalidation never runs.
    /// </summary>
    Task IncrementTableEpochInTransactionAsync(
        DbTransaction transaction,
        TableIdentifier table,
        CancellationToken ct = default);

    Task RecordAuditInTransactionAsync(
        DbTransaction transaction,
        AuditLogEntry entry,
        CancellationToken ct = default);

    Task ApplyRequestStepAndStatusInTransactionAsync(
        DbTransaction transaction,
        ConsentRequest req,
        string? newStatus,
        Sid approverSid,
        string stepDecision,
        string? reason,
        DateTimeOffset decidedAt,
        CancellationToken ct = default);

    Task InvalidateTablesAfterCommitAsync(
        IReadOnlyCollection<TableIdentifier> tables,
        CancellationToken ct = default);
}

public interface IProfileAssignmentMaintenanceService
{
    Task HandlePatternNewOwnerAsync(
        Consent patternConsent,
        TableMetadata newTable,
        IReadOnlyCollection<string> ownerSids,
        DateTimeOffset now,
        CancellationToken ct = default);

    Task<int> RevokeAssignmentAsync(
        Guid profileAssignmentId,
        Sid actorSid,
        string reason,
        CancellationToken ct = default);
}

public interface IProfileGrantMaterializer
{
    Task<IReadOnlyList<GrantRef>> MaterializeProfileAsync(
        IGovernanceTransaction transaction,
        ApprovedPermission approved,
        AccessProfile profile,
        CancellationToken ct = default);

    Task<Consent> ExtendApprovingOwnersAsync(
        DbTransaction transaction,
        Consent existingPatternConsent,
        Guid requestId,
        IReadOnlyCollection<string> newApprovingOwners,
        Sid decidedBy,
        DateTimeOffset decidedAt,
        CancellationToken ct = default);

    Task<int> RevokeAssignmentAsync(
        Guid profileAssignmentId,
        Sid actorSid,
        string reason,
        CancellationToken ct = default);
}

/// <summary>Reads the snapshot stored in the context of a profile assignment request.</summary>
public static class ProfileAssignmentSnapshots
{
    /// <summary>A stable fingerprint of what assigning the profile grants: masking mode, target tables, row scope and write rules.</summary>
    public static string Fingerprint(AccessProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var content = JsonSerializer.Serialize(new
        {
            profile.MaskingMode,
            Targets = profile.TargetTables.Select(t => t.Trim().ToUpperInvariant()).OrderBy(t => t, StringComparer.Ordinal).ToArray(),
            profile.RowScope,
            profile.WriteRules
        });
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(content)));
    }

    /// <summary>The fingerprint of the profile content that was current when the request was submitted; null for a request without one.</summary>
    public static string? ReadFingerprint(ConsentRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.ContextJson))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<ProfileAssignmentRequestContext>(req.ContextJson)?.ProfileFingerprint;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static ProfileAssignmentRequestContext Parse(ConsentRequest req)
    {
        if (!string.IsNullOrWhiteSpace(req.ContextJson))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<ProfileAssignmentRequestContext>(req.ContextJson);
                if (parsed is { Items.Count: > 0 })
                {
                    return parsed;
                }
            }
            catch (JsonException)
            {
            }
        }

        var fallbackTarget = req.TableIdentifier.ToString();
        return new ProfileAssignmentRequestContext(
            req.ProfileId ?? req.Id,
            "AccessProfile",
            MaskingPolicyMode.Default,
            [],
            [new ProfileAssignmentSnapshotItem(0, fallbackTarget, fallbackTarget.Contains('*', StringComparison.Ordinal), req.TableIdentifier.Domain, req.RequestedWriteRules ?? [])]);
    }
}
