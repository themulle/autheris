using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Tests.Unit.Governance;

/// <summary>In-memory consent store with a transactional <see cref="ReplaceConsentsAsync"/> (all-or-nothing) and fault injection.</summary>
internal sealed class FakeConsentRepository : IConsentRepository, IConsentDescriptionRepository
{
    private readonly List<Consent> _consents = [];

    public bool FailReplace { get; set; }
    public int ReplaceCalls { get; private set; }
    public int DirectCreateCalls { get; private set; }
    public int DirectRevokeCalls { get; private set; }
    public int DescriptionUpdateCount { get; private set; }
    public int DescriptionLoadCalls { get; private set; }
    public int LastCreateCount { get; private set; }
    public int LastRevokeCount { get; private set; }

    public List<AuditLogEntry> ReplaceAuditEntries { get; } = [];

    public IReadOnlyList<Consent> Active(DateTimeOffset at) => _consents.Where(c => c.IsActive(at, IndividualGrantLimits.Unbounded)).ToList();

    /// <summary>The fake stores no paged consents: every page read is empty (the owner grant reconcile reads its pages through it).</summary>
    public Task<Autheris.Application.Governance.Paging.ConsentPage> GetConsentPageAsync(Autheris.Application.Governance.Paging.ConsentPageQuery query, CancellationToken ct = default) =>
        Task.FromResult(new Autheris.Application.Governance.Paging.ConsentPage([], null));

    public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, Autheris.Domain.Security.ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) =>
        ReplaceConsentsAsync(revokeConsentIds, create, actor, reason, authority, auditEntries, null, null, null, ct);

    public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, Autheris.Domain.Security.ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries, IReadOnlySet<Guid>? prunedConsentIds, string? pruneReason = null, CancellationToken ct = default) =>
        ReplaceConsentsAsync(revokeConsentIds, create, actor, reason, authority, auditEntries, null, prunedConsentIds, pruneReason, ct);

    // The fake keeps descriptions on the stored instances, so the opt-in load only counts the call.
    public Task LoadDescriptionsAsync(IReadOnlyCollection<Consent> consents, CancellationToken ct = default)
    {
        DescriptionLoadCalls++;
        return Task.CompletedTask;
    }

    public Task<bool> UpdateConsentDescriptionWithAuditAsync(Guid consentId, string? description, AuditLogEntry audit, CancellationToken ct = default) =>
        throw new NotImplementedException();

    public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, Autheris.Domain.Security.ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries, IReadOnlyList<ConsentDescriptionUpdate>? descriptionUpdates, CancellationToken ct) =>
        ReplaceConsentsAsync(revokeConsentIds, create, actor, reason, authority, auditEntries, descriptionUpdates, null, null, ct);

    public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, Autheris.Domain.Security.ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries, IReadOnlyList<ConsentDescriptionUpdate>? descriptionUpdates, IReadOnlySet<Guid>? prunedConsentIds, string? pruneReason = null, CancellationToken ct = default)
    {
        ReplaceCalls++;
        LastCreateCount = create.Count;
        var allRevokes = prunedConsentIds is { Count: > 0 }
            ? revokeConsentIds.Concat(prunedConsentIds).Distinct().ToList()
            : revokeConsentIds.Distinct().ToList();
        LastRevokeCount = allRevokes.Count;
        if (FailReplace)
        {
            throw new InvalidOperationException("injected fault");
        }

        if (prunedConsentIds is { Count: > 0 })
        {
            foreach (var id in prunedConsentIds)
            {
                var existing = _consents.FirstOrDefault(c => c.Id == id);
                if (existing is not null && !existing.IsRevoked && existing.GrantSource != ConsentGrantSource.Declarative)
                {
                    throw new InvalidOperationException($"Consent '{id}' is not declarative and cannot be pruned.");
                }
            }
        }

        foreach (var id in allRevokes)
        {
            var i = _consents.FindIndex(c => c.Id == id);
            if (i >= 0)
            {
                var effectiveReason = prunedConsentIds?.Contains(id) == true ? (pruneReason ?? "PRUNED_BY_MANIFEST") : reason;
                _consents[i] = Clone(_consents[i], revoked: true, revokeReason: effectiveReason);
            }
        }

        foreach (var u in descriptionUpdates ?? [])
        {
            var existing = _consents.FirstOrDefault(c => c.Id == u.ConsentId && !c.IsRevoked);
            if (existing is not null) existing.Description = u.Description;
        }

        ReplaceAuditEntries.AddRange(auditEntries ?? []);
        DescriptionUpdateCount += descriptionUpdates?.Count ?? 0;
        _consents.AddRange(create);
        return Task.CompletedTask;
    }

    private static Consent Clone(Consent c, bool revoked, DateTimeOffset? validTo = null, int renewalCountDelta = 0, string? revokeReason = null) => new()
    {
        Id = c.Id, TableId = c.TableId, TableIdentifier = c.TableIdentifier, Effect = c.Effect,
        GranteeType = c.GranteeType, GranteeSid = c.GranteeSid, ValidFrom = c.ValidFrom, ValidTo = validTo ?? c.ValidTo,
        IsRevoked = revoked, RevokeReason = revokeReason ?? c.RevokeReason, RenewalCount = c.RenewalCount + renewalCountDelta,
        GrantSource = c.GrantSource, GrantRecordSeq = c.GrantRecordSeq, ProfileAssignmentId = c.ProfileAssignmentId, ExpiryNoticeStage = c.ExpiryNoticeStage,
        ColumnRules = c.ColumnRules, RowFilters = c.RowFilters, Description = c.Description,
        ObjectPattern = c.ObjectPattern, DataSource = c.DataSource, ColumnSetMode = c.ColumnSetMode,
        GrantKind = c.GrantKind, TargetColumns = c.TargetColumns
    };

    public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default)
    {
        var set = subjects.Select(s => s.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // Like GovernanceRepository, the read also returns the subjects' pattern grants of the whole domain (data source) of the table.
        IReadOnlyList<Consent> r = _consents.Where(c => c.IsActive(atTime, IndividualGrantLimits.Unbounded)
            && (c.TableIdentifier.Equals(table) || (c.IsPatternGrant && string.Equals(c.DataSource, table.Domain, StringComparison.OrdinalIgnoreCase)))
            && c.GranteeSid is { } g && set.Contains(g.Value) && (true)).ToList();
        return Task.FromResult(r);
    }

    public void Remove(Guid id) => _consents.RemoveAll(c => c.Id == id);

    public int UnmaskReadCount { get; private set; }
    public Exception? UnmaskReadFailure { get; set; }

    public Task<IReadOnlyList<Consent>> GetActiveUnmaskGrantsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default)
    {
        UnmaskReadCount++;
        if (UnmaskReadFailure is { } failure)
        {
            return Task.FromException<IReadOnlyList<Consent>>(failure);
        }

        var set = subjects.Select(s => s.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<Consent> r = _consents.Where(c => c.GrantKind == PermissionGrantKind.Unmask && c.IsActive(atTime, IndividualGrantLimits.Unbounded)
            && c.TableIdentifier.Equals(table)
            && c.GranteeSid is { } g && set.Contains(g.Value)).ToList();
        return Task.FromResult(r);
    }

    public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default)
    {
        var at = atTime ?? DateTimeOffset.UtcNow;
        var sids = subjects.Select(s => s.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<Consent> r = _consents.Where(c => c.IsActive(at, IndividualGrantLimits.Unbounded) && (true)
            && c.GranteeSid is { } g && sids.Contains(g.Value)).ToList();
        return Task.FromResult(r);
    }

    public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default)
    {
        DirectCreateCalls++;
        _consents.Add(consent);
        return Task.FromResult(consent);
    }

    public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) =>
        Task.FromResult(_consents.FirstOrDefault(c => c.Id == consentId));

    public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, Autheris.Domain.Security.ConsentRevocationAuthority authority, CancellationToken ct = default)
    {
        DirectRevokeCalls++;
        var i = _consents.FindIndex(c => c.Id == consentId);
        if (i >= 0) _consents[i] = Clone(_consents[i], revoked: true);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Consent>>(_consents.Where(c => !c.IsRevoked && c.ValidTo <= threshold).ToList());

    public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Consent>>([]);

    public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) =>
        Task.FromResult(false);

    public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
}
