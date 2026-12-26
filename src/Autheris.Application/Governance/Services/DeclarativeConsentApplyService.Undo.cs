namespace Autheris.Application.Governance.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Grants;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class DeclarativeConsentApplyService
{
    /// <inheritdoc />
    public async Task<int> UndoAsync(DeclarativeApplyResult applied, ClaimsPrincipal caller, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(applied);
        ArgumentNullException.ThrowIfNull(caller);

        AuthorizeCaller(caller, out var actorSid);
        var authority = ConsentRevocationAuthority.FromPrincipal(caller).RequiringActiveConsents();
        var restoredIds = new HashSet<Guid>();
        var failed = 0;
        foreach (var createdId in applied.CreatedConsentIds ?? [])
        {
            try
            {
                var created = await consentRepository.GetConsentByIdAsync(createdId, ct).ConfigureAwait(false);
                if (created is null or { IsRevoked: true })
                {
                    // Somebody else ended the applied consent since: that decision stands, and the older one is not brought back.
                    continue;
                }

                var now = TimeProvider.System.GetUtcNow();
                var restored = new List<Consent>();
                var audit = new List<AuditLogEntry>();
                // Two policies of one manifest can have replaced the same consent; it comes back once.
                var replacedIds = (applied.ReplacedConsentIds?.GetValueOrDefault(createdId) ?? []).Where(id => !restoredIds.Contains(id)).ToList();
                foreach (var replacedId in replacedIds)
                {
                    var replaced = await consentRepository.GetConsentByIdAsync(replacedId, ct).ConfigureAwait(false)
                        ?? throw new InvalidOperationException("A replaced consent was not found.");
                    if (replaced.ValidTo > now)
                    {
                        GrantPolicyViolationException.ThrowIfDenied(_grantPolicy.Evaluate(new GrantRequest(
                            replaced.GranteeType,
                            replaced.GranteeSid?.Value ?? string.Empty,
                            replaced.GrantSource == ConsentGrantSource.Declarative ? GrantKind.ManifestPolicy : GrantKind.Consent,
                            replaced.ValidTo,
                            now,
                            Requester: actorSid.Value,
                            Justification: "Restored: the declaring commit was not applied completely.",
                            Effect: replaced.Effect,
                            Capacity: replaced.ApproverCapacity,
                            SelfGrant: replaced.SelfGrant)));
                        await ConsentDescriptionLoader.LoadAsync(consentRepository, [replaced], ct).ConfigureAwait(false);
                        var copy = RestoredCopy(replaced);
                        restored.Add(copy);
                        audit.Add(RestoredAuditEntry(copy, replaced, createdId, actorSid, now));
                    }
                }

                await consentRepository.ReplaceConsentsAsync(
                    [createdId], restored, actorSid, "Undone: the declaring commit was not applied completely.", authority, audit, ct).ConfigureAwait(false);
                restoredIds.UnionWith(replacedIds);
            }
            catch (ConsentAlreadyRevokedException)
            {
                // Ended by somebody else since the read above: as there, that decision stands.
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failed++;
            }
        }

        return failed;
    }

    /// <summary>Names the consent and the request a restored consent goes back to; the row itself cannot carry the request again.</summary>
    private static AuditLogEntry RestoredAuditEntry(Consent restored, Consent replaced, Guid undoneId, Sid actor, DateTimeOffset now) => new()
    {
        Id = Guid.NewGuid(),
        OccurredAt = now,
        EventType = "GITOPS_CONSENT_APPLY",
        ActorSid = actor,
        TargetTable = replaced.TableIdentifier.ToString(),
        Decision = "RESTORED",
        DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
        {
            Reason = "Undone: the declaring commit was not applied completely.",
            ConsentId = restored.Id,
            RestoredFromConsentId = replaced.Id,
            replaced.ConsentRequestId,
            UndoneConsentId = undoneId
        })
    };

    /// <summary>
    /// The content of a replaced consent under new ids: the revoked row and its ledger record stay as history. The link to its request is not
    /// repeated, because a request is activated once per renewal generation; everything that decides access is.
    /// </summary>
    private static Consent RestoredCopy(Consent source)
    {
        var id = Guid.NewGuid();
        return new Consent
        {
            Id = id,
            TableId = source.TableId,
            TableIdentifier = source.TableIdentifier,
            ObjectPattern = source.ObjectPattern,
            DataSource = source.DataSource,
            ColumnSetMode = source.ColumnSetMode,
            WorkflowMode = source.WorkflowMode,
            ProfileItemNo = source.ProfileItemNo,
            Effect = source.Effect,
            GranteeType = source.GranteeType,
            GranteeSid = source.GranteeSid,
            CreatedBySid = source.CreatedBySid,
            ValidFrom = source.ValidFrom,
            ValidTo = source.ValidTo,
            RenewalCount = source.RenewalCount,
            GrantSource = source.GrantSource,
            GrantKind = source.GrantKind,
            ApproverCapacity = source.ApproverCapacity,
            SelfGrant = source.SelfGrant,
            TargetColumns = source.TargetColumns,
            ProfileAssignmentId = source.ProfileAssignmentId,
            ExpiryNoticeStage = source.ExpiryNoticeStage,
            Description = source.Description,
            ApprovingOwners = source.ApprovingOwners,
            RowScope = source.RowScope,
            WriteRules = [.. source.WriteRules.Select(static r => r with { Id = Guid.NewGuid() })],
            ColumnRules =
            [
                .. source.ColumnRules.Select(r => new ConsentColumnRule
                {
                    ConsentId = id, TableColumnId = r.TableColumnId, ColumnName = r.ColumnName, AccessLevel = r.AccessLevel, ApplicableScopes = r.ApplicableScopes, Origin = r.Origin
                })
            ],
            RowFilters =
            [
                .. source.RowFilters.Select(f => new ConsentRowFilter
                {
                    ConsentId = id, FilterGroup = f.FilterGroup, TableColumnId = f.TableColumnId, ColumnName = f.ColumnName, Operator = f.Operator, ValueType = f.ValueType,
                    ValueJson = f.ValueJson, ValueSource = f.ValueSource, UserAttribute = f.UserAttribute, FilterType = f.FilterType
                })
            ]
        };
    }
}
