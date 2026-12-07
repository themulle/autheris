namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Answers from the table's configuration, independent of any caller, whether some reader of the table sees only part of its rows.
/// A denied read decision carries no row state, so the import-sample preview for callers without access is gated on this answer instead.
/// </summary>
public interface ITableRowRestrictionProbe
{
    /// <summary>
    /// True when the table has a row-level restriction configured (a Virtual Filter or hard row policy profile covering it, an allow grant
    /// with row filters or a row scope, or an access profile with a row scope that targets it), or when that cannot be determined.
    /// </summary>
    ValueTask<bool> IsRowRestrictedOrUndeterminedAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default);
}

/// <summary>
/// Default <see cref="ITableRowRestrictionProbe"/>. Fails closed: a missing source, a load failure or a grant listing larger than the scan
/// budget all answer "restricted". Results are memoized per instance (the registration is scoped, so per request).
/// </summary>
public sealed class TableRowRestrictionProbe : ITableRowRestrictionProbe
{
    /// <summary>Upper bound of grant pages read for one table; a longer listing counts as undetermined.</summary>
    internal const int MaxConsentPages = 20;

    private readonly IVirtualFilterSnapshotProvider? _snapshots;
    private readonly IConsentRepository? _consents;
    private readonly IAccessProfileRepository? _accessProfiles;
    private readonly TimeProvider _time;
    private readonly Lock _memoLock = new();
    private readonly Dictionary<(TenantId, TableIdentifier), bool> _memo = [];

    public TableRowRestrictionProbe(
        IVirtualFilterSnapshotProvider? snapshots,
        IConsentRepository? consents,
        IAccessProfileRepository? accessProfiles = null,
        TimeProvider? time = null)
    {
        _snapshots = snapshots;
        _consents = consents;
        _accessProfiles = accessProfiles;
        _time = time ?? TimeProvider.System;
    }

    public async ValueTask<bool> IsRowRestrictedOrUndeterminedAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default)
    {
        lock (_memoLock)
        {
            if (_memo.TryGetValue((tenant, table), out var cached))
            {
                return cached;
            }
        }

        bool restricted;
        try
        {
            restricted = await EvaluateAsync(tenant, table, ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            restricted = true;
        }

        lock (_memoLock)
        {
            _memo[(tenant, table)] = restricted;
        }

        return restricted;
    }

    private async ValueTask<bool> EvaluateAsync(TenantId tenant, TableIdentifier table, CancellationToken ct)
    {
        if (_snapshots is null || _consents is null)
        {
            return true;
        }

        var snapshot = await _snapshots.GetAsync(ct).ConfigureAwait(false);
        if (HasVirtualFilterProfile(snapshot, tenant, table))
        {
            return true;
        }

        if (_accessProfiles is not null)
        {
            foreach (var profile in await _accessProfiles.GetAllProfilesAsync(tenant, ct).ConfigureAwait(false))
            {
                if (profile.RowScope.Count > 0 && profile.MatchesTable(table))
                {
                    return true;
                }
            }
        }

        var now = _time.GetUtcNow();
        foreach (var consent in await _consents.GetActivePatternConsentsAsync(tenant, now, ct).ConfigureAwait(false))
        {
            if (HasRowRestriction(consent) &&
                (!ObjectPatternMatcher.TryParse(consent.ObjectPattern, out var matcher, out _) || matcher!.Matches(table)))
            {
                return true;
            }
        }

        Guid? after = null;
        for (int page = 0; page < MaxConsentPages; page++)
        {
            var result = await _consents.GetConsentPageAsync(
                new ConsentPageQuery(tenant, table, AfterId: after, PageSize: ConsentPageQuery.MaxPageSize),
                ct).ConfigureAwait(false);
            foreach (var consent in result.Items)
            {
                if (HasRowRestriction(consent))
                {
                    return true;
                }
            }

            if (result.NextAfterId is not { } next)
            {
                return false;
            }

            after = next;
        }

        return true;
    }

    /// <summary>Any profile of the tenant whose scope or binding target covers the table (mandatory Virtual Filters and hard row policies).</summary>
    private static bool HasVirtualFilterProfile(VirtualFilterSnapshot snapshot, TenantId tenant, TableIdentifier table)
    {
        foreach (var profile in snapshot.Profiles)
        {
            if (profile.TenantId != tenant || profile.Status != FilterApprovalStatus.Active || profile.PendingDeletion)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(profile.Scope) && VirtualFilterBindingApplicability.MatchesProfileScope(profile.Scope, table))
            {
                return true;
            }

            foreach (var binding in profile.Bindings)
            {
                if (binding.MatchesTarget(table))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// An allow grant whose holders read a subset of the rows. Row-dependent column levels and row filter parameters only arise from such
    /// grants, so they are covered here.
    /// </summary>
    private static bool HasRowRestriction(Consent consent) =>
        consent.Effect == ConsentEffect.Allow && (consent.RowFilters.Count > 0 || consent.RowScope.Count > 0);
}
