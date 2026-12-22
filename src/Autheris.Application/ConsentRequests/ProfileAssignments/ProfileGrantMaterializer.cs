namespace Autheris.Application.ConsentRequests.ProfileAssignments;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;

/// <summary>
/// The single component that turns an approved access profile into individual signed grants (<see cref="ConsentGrantSource.AccessProfile"/>),
/// extends pattern approving-owner sets, and revokes all grants of an assignment atomically.
/// </summary>
public sealed class ProfileGrantMaterializer(
    IGrantWriter grantWriter,
    IProfileAssignmentStore store,
    ITableMetadataRepository metadataRepository,
    IConsentExtrasWriter extrasWriter,
    TimeProvider? timeProvider = null) : IProfileGrantMaterializer
{
    private readonly IGrantWriter _grantWriter = grantWriter ?? throw new ArgumentNullException(nameof(grantWriter));
    private readonly IProfileAssignmentStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly ITableMetadataRepository _metadata = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
    private readonly IConsentExtrasWriter _extrasWriter = extrasWriter ?? throw new ArgumentNullException(nameof(extrasWriter));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    /// <summary>
    /// Turns an approved profile assignment into one signed grant per profile target. Every grant carries everything the profile
    /// restricts: the row scope, the column levels of the masking mode and the write rules of its table. The grant, its ledger
    /// record and these rules are written inside <paramref name="transaction"/>.
    /// </summary>
    public async Task<IReadOnlyList<GrantRef>> MaterializeProfileAsync(
        IGovernanceTransaction transaction,
        ApprovedPermission approved,
        AccessProfile profile,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(approved);
        ArgumentNullException.ThrowIfNull(profile);

        var req = approved.Request;
        var targets = ProfileGrantDefinition.Targets(profile);
        if (targets.Count == 0)
        {
            throw new ConsentDecisionException("VALIDATION_ERROR", "Access profile contains no target tables or patterns.", 422);
        }

        var granteeSid = new Sid(req.RequestedGranteeRef);
        var created = new List<GrantRef>(targets.Count);
        foreach (var (itemNo, rawTarget, isPattern) in targets)
        {
            Guid tableId = Guid.Empty;
            TableIdentifier tableIdentifier = default;
            string? objectPattern = null;
            string? dataSource = null;
            TableMetadata? matched = null;
            if (isPattern)
            {
                var spec = ObjectPatternSpec.Parse(rawTarget);
                objectPattern = spec.NormalizedPattern;
                dataSource = spec.DataSource;
            }
            else
            {
                if (!TableIdentifier.TryParse(rawTarget, out var parsedTable))
                {
                    throw new ConsentDecisionException("VALIDATION_ERROR", $"Profile target table '{rawTarget}' is invalid.", 422);
                }

                matched = await _metadata.GetTableMetadataAsync(parsedTable, ct).ConfigureAwait(false);
                if (!CatalogTargetEligibility.IsEligibleTarget(matched))
                {
                    throw new ConsentDecisionException("NOT_FOUND", $"Profile target table '{rawTarget}' was not found.", 404);
                }

                tableId = matched!.Table.Id;
                tableIdentifier = matched.Identifier;
            }

            var consentId = Guid.NewGuid();
            var consent = new Consent
            {
                Id = consentId,
                TableId = tableId,
                TableIdentifier = tableIdentifier,
                ObjectPattern = objectPattern,
                DataSource = dataSource,
                ColumnSetMode = isPattern ? ColumnSetMode.AllNonHidden : ColumnSetMode.Explicit,
                ConsentRequestId = req.Id,
                ProfileAssignmentId = req.Id,
                ProfileItemNo = itemNo,
                Effect = ConsentEffect.Allow,
                GranteeType = req.RequestedGranteeType,
                GranteeSid = granteeSid,
                CreatedBySid = approved.DecidedBy,
                ValidFrom = approved.ValidFrom,
                ValidTo = approved.ValidTo,
                GrantSource = ConsentGrantSource.AccessProfile,
                GrantKind = PermissionGrantKind.Data,
                ApproverCapacity = approved.Capacity,
                SelfGrant = false,
                ColumnRules = ProfileGrantDefinition.ColumnRules(profile, rawTarget, consentId, matched),
                RowScope = ProfileGrantDefinition.RowScope(profile),
                WriteRules = ProfileGrantDefinition.WriteRules(profile, isPattern, tableIdentifier)
            };

            var objectId = isPattern ? objectPattern! : tableIdentifier.ToString();
            var scopeJson = JsonSerializer.Serialize(new
            {
                grantKind = PermissionGrantKind.Data.ToSqlString(),
                profileId = profile.ProfileId,
                itemNo,
                capacity = approved.Capacity.ToSqlString(),
                target = rawTarget,
                maskingMode = ProfileGrantDefinition.EnforcedMaskingMode(profile).ToString()
            });
            var decisionJson = JsonSerializer.Serialize(new
            {
                approver = approved.DecidedBy.Value,
                capacity = approved.Capacity.ToSqlString(),
                profileId = profile.ProfileId
            });

            var input = new GrantRecordInput(
                scopeJson,
                req.RequesterSid.Value,
                decisionJson,
                approved.DecidedAt,
                ObjectId: objectId,
                GranteeType: req.RequestedGranteeType.ToString(),
                GranteeRef: granteeSid.Value,
                RequestId: req.Id,
                GrantSource: ConsentGrantSource.AccessProfile,
                ProfileAssignmentId: req.Id,
                ValidFrom: approved.ValidFrom,
                ValidUntil: approved.ValidTo,
                RecordType: GrantRecordType.Issued);

            var signed = await _grantWriter.InsertAndGrantAsync(transaction.Transaction, consent, input, ct).ConfigureAwait(false);

            // A pattern grant has no table: the store advances the catalog version instead of a table epoch (issue #1044).
            await _store.IncrementTableEpochInTransactionAsync(transaction.Transaction, tableIdentifier, ct).ConfigureAwait(false);

            if (consent.ColumnRules.Count > 0 || consent.RowScope.Count > 0 || consent.WriteRules.Count > 0)
            {
                // The consent row alone holds none of these; they are written in the same transaction as the grant.
                await _extrasWriter.PersistDataGrantExtrasAsync(transaction, consent, ct).ConfigureAwait(false);
            }

            created.Add(new GrantRef(
                consent.Id,
                PermissionGrantKind.Data,
                Table: isPattern ? null : tableIdentifier,
                ValidFrom: consent.ValidFrom,
                ValidTo: consent.ValidTo,
                GrantRecordSeq: signed.Seq));
        }

        return created;
    }

    public async Task<Consent> ExtendApprovingOwnersAsync(
        DbTransaction transaction,
        Consent existingPatternConsent,
        Guid requestId,
        IReadOnlyCollection<string> newApprovingOwners,
        Sid decidedBy,
        DateTimeOffset decidedAt,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(existingPatternConsent);

        var distinctNew = (newApprovingOwners ?? [])
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .Where(s => !existingPatternConsent.ApprovingOwners.Contains(s, StringComparer.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (distinctNew.Count > 0)
        {
            await _store.AddApprovingOwnersInTransactionAsync(transaction, existingPatternConsent, distinctNew, ct).ConfigureAwait(false);
        }

        var mergedOwners = existingPatternConsent.ApprovingOwners
            .Concat(distinctNew)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var updated = new Consent
        {
            Id = existingPatternConsent.Id,
            TableId = existingPatternConsent.TableId,
            TableIdentifier = existingPatternConsent.TableIdentifier,
            ObjectPattern = existingPatternConsent.ObjectPattern,
            DataSource = existingPatternConsent.DataSource,
            ColumnSetMode = existingPatternConsent.ColumnSetMode,
            WorkflowMode = existingPatternConsent.WorkflowMode,
            ProfileItemNo = existingPatternConsent.ProfileItemNo,
            ConsentRequestId = existingPatternConsent.ConsentRequestId,
            Effect = existingPatternConsent.Effect,
            GranteeType = existingPatternConsent.GranteeType,
            GranteeSid = existingPatternConsent.GranteeSid,
            CreatedBySid = decidedBy,
            ValidFrom = existingPatternConsent.ValidFrom,
            ValidTo = existingPatternConsent.ValidTo,
            Description = existingPatternConsent.Description,
            GrantSource = existingPatternConsent.GrantSource,
            ProfileAssignmentId = existingPatternConsent.ProfileAssignmentId,
            ColumnRules = existingPatternConsent.ColumnRules,
            RowFilters = existingPatternConsent.RowFilters,
            RowScope = existingPatternConsent.RowScope,
            WriteRules = existingPatternConsent.WriteRules,
            ApprovingOwners = mergedOwners
        };

        var objectId = existingPatternConsent.ObjectPattern ?? existingPatternConsent.TableIdentifier.ToString();
        var input = new GrantRecordInput(
            JsonSerializer.Serialize(new
            {
                profileAssignmentId = existingPatternConsent.ProfileAssignmentId,
                itemNo = existingPatternConsent.ProfileItemNo,
                target = objectId,
                extendedOwners = distinctNew
            }),
            existingPatternConsent.GranteeSid?.Value ?? decidedBy.Value,
            JsonSerializer.Serialize(new
            {
                Action = "PatternApprovingOwnerExtended",
                RequestId = requestId,
                DecidedBy = decidedBy.Value,
                AddedApprovingOwners = distinctNew
            }),
            decidedAt,
            ObjectId: objectId,
            GranteeType: existingPatternConsent.GranteeType.ToString(),
            GranteeRef: existingPatternConsent.GranteeSid?.Value ?? decidedBy.Value,
            RequestId: requestId,
            GrantSource: ConsentGrantSource.AccessProfile,
            ProfileAssignmentId: existingPatternConsent.ProfileAssignmentId,
            ValidFrom: existingPatternConsent.ValidFrom,
            ValidUntil: existingPatternConsent.ValidTo,
            RecordType: GrantRecordType.Issued);

        var record = await _grantWriter.GrantAsync(transaction, updated, input, ct).ConfigureAwait(false);
        await _store.RecordAuditInTransactionAsync(transaction, new AuditLogEntry
        {
            OccurredAt = decidedAt,
            EventType = AuditEventTypes.ConsentGranted,
            ActorSid = decidedBy,
            TargetTable = objectId,
            Decision = "ALLOW",
            TraceId = Guid.NewGuid().ToString("N"),
            DetailsJson = JsonSerializer.Serialize(new
            {
                ConsentId = existingPatternConsent.Id,
                ProfileAssignmentId = existingPatternConsent.ProfileAssignmentId,
                RequestId = requestId,
                GrantRecordSeq = record.Seq,
                AddedApprovingOwners = distinctNew
            })
        }, ct).ConfigureAwait(false);

        return updated;
    }

    public async Task<int> RevokeAssignmentAsync(
        Guid profileAssignmentId,
        Sid actorSid,
        string reason,
        CancellationToken ct = default)
    {

        var now = _time.GetUtcNow();
        var normalizedReason = string.IsNullOrWhiteSpace(reason) ? "PROFILE_ASSIGNMENT_REVOKED" : reason.Trim();
        var invalidatedTables = new HashSet<TableIdentifier>();
        var revokedCount = 0;
        var revokedGrants = new List<RevokedProfileGrant>();

        await using var tx = await _store.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var activeConsents = await _store.GetConsentsByProfileAssignmentAsync(tx.Transaction, profileAssignmentId, ct)
                .ConfigureAwait(false);
            foreach (var consent in activeConsents)
            {
                if (consent.IsRevoked)
                {
                    continue;
                }

                // A consent revoked concurrently no longer matches the conditional update: no ledger, epoch, audit or event for it.
                if (!await _store.MarkConsentRevokedInTransactionAsync(tx.Transaction, consent.Id, actorSid, normalizedReason, now, ct)
                        .ConfigureAwait(false))
                {
                    continue;
                }

                var objectId = consent.IsPatternGrant ? consent.ObjectPattern! : consent.TableIdentifier.ToString();
                var revokeInput = new GrantRecordInput(
                    "{}",
                    actorSid.Value,
                    JsonSerializer.Serialize(new { Action = "ProfileAssignmentRevoke", ProfileAssignmentId = profileAssignmentId, Reason = normalizedReason }),
                    now,
                    ObjectId: objectId,
                    GranteeType: consent.GranteeType.ToString(),
                    GranteeRef: consent.GranteeSid?.Value ?? consent.Id.ToString("D"),
                    RequestId: consent.ConsentRequestId,
                    GrantSource: consent.GrantSource,
                    ProfileAssignmentId: profileAssignmentId,
                    ValidFrom: consent.ValidFrom,
                    ValidUntil: consent.ValidTo,
                    RecordType: GrantRecordType.Revoked);

                await _grantWriter.RevokeAsync(tx.Transaction, consent, revokeInput, ct).ConfigureAwait(false);
                // Pattern consents included: the store advances the catalog version for them (issue #1044).
                await _store.IncrementTableEpochInTransactionAsync(tx.Transaction, consent.TableIdentifier, ct).ConfigureAwait(false);
                invalidatedTables.Add(consent.TableIdentifier);

                await _store.RecordAuditInTransactionAsync(tx.Transaction, new AuditLogEntry
                {
                    OccurredAt = now,
                    EventType = AuditEventTypes.ConsentRevoked,
                    ActorSid = actorSid,
                    TargetTable = objectId,
                    Decision = "REVOKED",
                    TraceId = Guid.NewGuid().ToString("N"),
                    DetailsJson = JsonSerializer.Serialize(new
                    {
                        ConsentId = consent.Id,
                        ProfileAssignmentId = profileAssignmentId,
                        Reason = normalizedReason,
                        RevokedAt = now
                    })
                }, ct).ConfigureAwait(false);

                revokedGrants.Add(new RevokedProfileGrant(consent.Id, consent.TableIdentifier));
                revokedCount++;
            }

            // The event lock is the last lock of the transaction; a failed append rolls everything back.
            if (revokedGrants.Count > 0)
            {
                await _store.AppendGrantRevokedEventsInTransactionAsync(tx.Transaction, revokedGrants, now, ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            throw;
        }

        if (invalidatedTables.Count > 0)
        {
            await _store.InvalidateTablesAfterCommitAsync(invalidatedTables.ToList(), ct).ConfigureAwait(false);
        }

        return revokedCount;
    }

}
