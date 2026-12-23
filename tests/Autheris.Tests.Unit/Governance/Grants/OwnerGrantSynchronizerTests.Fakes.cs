using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

namespace Autheris.Tests.Unit.Governance.Grants;

public sealed partial class OwnerGrantSynchronizerTests
{
    private sealed class FakeOwnerConsentRepository(TimeProvider time) : IConsentRepository
    {
        private readonly List<Consent> _consents = [];

        /// <summary>The next N revokes throw, simulating a consent store outage.</summary>
        public int FailNextRevokes;

        /// <summary>The next N creates throw, simulating a consent store outage.</summary>
        public int FailNextCreates;

        /// <summary>Runs after a consent is stored: a concurrent request in the same window.</summary>
        public Action<Consent>? AfterCreate { get; set; }

        public IReadOnlyList<Consent> All => _consents;
        public IReadOnlyList<Consent> Active => _consents.Where(c => !c.IsRevoked).ToList();

        public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default)
        {
            if (FailNextCreates > 0)
            {
                FailNextCreates--;
                throw new InvalidOperationException("consent store down");
            }

            CreateCalls++;
            _consents.Add(consent);
            AfterCreate?.Invoke(consent);
            return Task.FromResult(consent);
        }

        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(
            IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default)
        {
            var set = subjects.ToHashSet();
            var list = _consents
                .Where(c => c.GrantKind == PermissionGrantKind.Data
                            && c.TableIdentifier == table
                            && c.GranteeSid is { } g && set.Contains(g)
                            && (c.IsActive(atTime, IndividualGrantLimits.Unbounded) || (c.Effect == ConsentEffect.Deny && c.ValidFrom > atTime)))
                .ToList();
            return Task.FromResult<IReadOnlyList<Consent>>(list);
        }

        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(
            IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default)
        {
            var set = subjects.ToHashSet();
            var at = atTime ?? time.GetUtcNow();
            var list = _consents
                .Where(c => c.GranteeSid is { } g && set.Contains(g) && c.IsActive(at, IndividualGrantLimits.Unbounded))
                .ToList();
            return Task.FromResult<IReadOnlyList<Consent>>(list);
        }

        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) =>
            Task.FromResult(_consents.FirstOrDefault(c => c.Id == consentId));

        public Task<bool> RevokeSystemConsentByIdAsync(
Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default)
        {
            if (FailNextRevokes > 0)
            {
                FailNextRevokes--;
                throw new InvalidOperationException("consent store down");
            }

            if (FailRevokesAfter is { } budget)
            {
                if (budget <= 0)
                {
                    throw new InvalidOperationException("consent store down");
                }

                FailRevokesAfter = budget - 1;
            }

            var idx = _consents.FindIndex(c => c.Id == consentId && !c.IsRevoked);
            if (idx < 0 || RevokeReturnsFalse)
            {
                return Task.FromResult(false);
            }

            var current = _consents[idx];
            _consents[idx] = new Consent
            {
                Id = current.Id,
                TableId = current.TableId,
                TableIdentifier = current.TableIdentifier,
                Effect = current.Effect,
                GranteeType = current.GranteeType,
                GranteeSid = current.GranteeSid,
                CreatedBySid = current.CreatedBySid,
                ValidFrom = current.ValidFrom,
                ValidTo = current.ValidTo,
                IsRevoked = true,
                RevokedBySid = revokedBySid,
                RevokedAt = time.GetUtcNow(),
                RevokeReason = reason,
                GrantSource = current.GrantSource,
                GrantKind = current.GrantKind,
                ColumnSetMode = current.ColumnSetMode,
                ColumnRules = current.ColumnRules,
                Description = current.Description
            };
            return Task.FromResult(true);
        }

        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) =>
            RevokeSystemConsentByIdAsync(consentId, revokedBySid, reason, ct: ct);

        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);

        public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);

        public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) =>
            Task.FromResult(false);

        /// <summary>The next N consent page queries throw, simulating a consent store outage.</summary>
        public int FailNextPages;

        /// <summary>When set, every page reports this id as next page cursor (endless paging).</summary>
        public Guid? ForceNextAfterId;

        /// <summary>Number of page queries answered.</summary>
        public int PageCalls;

        /// <summary>Number of consents created through <see cref="CreateConsentAsync"/> (seeded ones excluded).</summary>
        public int CreateCalls;

        /// <summary>When set, revokes report that nothing was revoked (already revoked concurrently).</summary>
        public bool RevokeReturnsFalse;

        /// <summary>When set, revokes throw after this many successful ones.</summary>
        public int? FailRevokesAfter;

        public void Seed(Consent consent) => _consents.Add(consent);

        public Task<ConsentPage> GetConsentPageAsync(ConsentPageQuery query, CancellationToken ct = default)
        {
            PageCalls++;
            if (FailNextPages > 0)
            {
                FailNextPages--;
                throw new InvalidOperationException("consent store down");
            }

            var rows = _consents
                .Where(c => (query.Table is not { } t || c.TableIdentifier == t)
                            && (query.GranteeType is not { } gt || c.GranteeType == gt)
                            && (query.GrantKind is not { } gk || c.GrantKind == gk)
                            && (query.IncludeInactive || !c.IsRevoked)
                            && (query.AfterId is not { } after || c.Id.CompareTo(after) > 0))
                .OrderBy(c => c.Id)
                .ToList();
            var items = rows.Take(query.EffectivePageSize).ToList();
            var next = ForceNextAfterId ?? (rows.Count > items.Count ? items[^1].Id : (Guid?)null);
            return Task.FromResult(new ConsentPage(items, next));
        }

        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
