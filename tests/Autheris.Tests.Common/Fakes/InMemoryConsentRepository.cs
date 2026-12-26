using Autheris.Domain.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

namespace Autheris.Tests.Common.Fakes;

/// <summary>
/// Passive in-memory consent store. Seed with <see cref="Add"/>. Subject reads follow the SQL repository: consents
/// granted to one of the subjects that are active at the read time (plus not-yet-valid Deny consents, fail closed),
/// restricted to the tenant when one is passed. Replacements are simulated; other writes and request-driven operations throw.
/// </summary>
public sealed class InMemoryConsentRepository : IConsentRepository
{
    /// <summary>The individual grant limits the read-time clamp of this fake applies (none by default).</summary>
    public IIndividualGrantLimits GrantLimits { get; init; } = IndividualGrantLimits.Unbounded;

    private readonly object _gate = new();
    private readonly List<Consent> _consents = [];

    public InMemoryConsentRepository(params Consent[] seed)
    {
        foreach (var c in seed) { Add(c); }
    }

    public InMemoryConsentRepository Add(Consent consent)
    {
        ArgumentNullException.ThrowIfNull(consent);
        lock (_gate) { _consents.Add(consent); }
        return this;
    }

    private List<Consent> Snapshot()
    {
        lock (_gate) { return [.. _consents]; }
    }

    private bool IsSubjectConsent(Consent c, HashSet<Sid> sids, DateTimeOffset at) =>
        c.GranteeSid is { } g && sids.Contains(g) && (true) &&
        (c.IsActive(at, GrantLimits) || (c.Effect == ConsentEffect.Deny && c.ValidFrom > at));

    public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default)
    {
        return GetActiveConsentsForSubjectsCore(subjects, table, atTime);
    }

    private Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsCore(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime)
    {
        var sids = subjects.ToHashSet();
        return Task.FromResult<IReadOnlyList<Consent>>(Snapshot()
            .Where(c => (c.IsPatternGrant || c.TableIdentifier == table) && IsSubjectConsent(c, sids, atTime))
            .ToList());
    }

    public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default)
    {
        return GetAllActiveConsentsForSubjectsCore(subjects, atTime);
    }

    private Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsCore(IEnumerable<Sid> subjects, DateTimeOffset? atTime)
    {
        var sids = subjects.ToHashSet();
        var at = atTime ?? DateTimeOffset.UtcNow;
        return Task.FromResult<IReadOnlyList<Consent>>(Snapshot().Where(c => IsSubjectConsent(c, sids, at)).ToList());
    }

    public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default)
        => Task.FromResult(Snapshot().FirstOrDefault(c => c.Id == consentId));

    public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default)
        => throw Unsupported();

    public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default)
        => throw Unsupported();

    public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default) => throw Unsupported();

    public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default)
        => throw Unsupported();

    public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default)
        => throw Unsupported();

    /// <summary>One page with every active consent; only an unfiltered query is supported.</summary>
    public Task<Autheris.Application.Governance.Paging.ConsentPage> GetConsentPageAsync(Autheris.Application.Governance.Paging.ConsentPageQuery query, CancellationToken ct = default)
        => query.Table is not null || query.Grantee is not null || query.Grantees is not null || query.DomainId is not null
            ? throw Unsupported()
            : Task.FromResult(new Autheris.Application.Governance.Paging.ConsentPage(Snapshot().Where(c => c.IsActive(DateTimeOffset.UtcNow, GrantLimits)).ToList(), null));

    /// <summary>Thrown by the next replacements; nothing is written then.</summary>
    public Exception? FailReplace { get; set; }

    /// <summary>Runs before the next replacements take effect, for a change by somebody else in between.</summary>
    public Action? BeforeReplace { get; set; }

    /// <summary>The audit entries written with the replacements.</summary>
    public List<AuditLogEntry> AuditEntries { get; } = [];

    /// <summary>Revokes and creates as one step, as the SQL repository does in one transaction (without its authority checks).</summary>
    public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default)
    {
        if (FailReplace is { } failure)
        {
            return Task.FromException(failure);
        }

        BeforeReplace?.Invoke();
        lock (_gate)
        {
            foreach (var consent in create)
            {
                consent.Validate();
            }

            if (authority.RequiresActiveConsents && _consents.Exists(c => c.IsRevoked && revokeConsentIds.Contains(c.Id)))
            {
                return Task.FromException(new ConsentAlreadyRevokedException());
            }

            AuditEntries.AddRange(auditEntries ?? []);

            for (var i = 0; i < _consents.Count; i++)
            {
                if (revokeConsentIds.Contains(_consents[i].Id))
                {
                    _consents[i] = Revoked(_consents[i]);
                }
            }

            _consents.AddRange(create);
        }

        return Task.CompletedTask;
    }

    private static Consent Revoked(Consent consent)
    {
        var copy = (Consent)typeof(object).GetMethod(nameof(MemberwiseClone), System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.Invoke(consent, null)!;
        typeof(Consent).GetProperty(nameof(Consent.IsRevoked))!.SetValue(copy, true);
        return copy;
    }

    private static NotSupportedException Unsupported() =>
        new($"{nameof(InMemoryConsentRepository)} only simulates subject reads, lookup by id and replacements.");

    public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
}
