namespace Autheris.Application.Governance.Provisioning;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

/// <summary>
/// Process-wide state of the reconciler that outlives one cycle: when each data source was last checked for drift and which foreign
/// privileges are currently reported (so a standing finding is audited once, and again after it disappeared and came back).
/// </summary>
public sealed class UcProvisioningState
{
    public ConcurrentDictionary<string, DateTimeOffset> LastDriftCheck { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Reported foreign findings per data source and securable.</summary>
    public ConcurrentDictionary<string, HashSet<string>> ReportedForeign { get; } = new(StringComparer.Ordinal);

    /// <summary>Ledger privileges of data sources without a provisioning section that were already audited.</summary>
    public ConcurrentDictionary<string, byte> ReportedOrphans { get; } = new(StringComparer.Ordinal);
}

/// <summary>
/// Which managed tables of one data source may have foreign privileges removed in one drift check (built by the reconciler before
/// the first removal). <see cref="None"/> allows nothing.
/// </summary>
internal sealed class UcRevertGuard(string dataSource, IReadOnlySet<string> blocked, IReadOnlyList<Consent> allowPatterns, bool enabled = true)
{
    public static UcRevertGuard None { get; } = new(string.Empty, new HashSet<string>(StringComparer.Ordinal), [], enabled: false);

    /// <summary>Whether foreign privileges on the table <paramref name="fullName"/> (normalized <c>catalog.schema.table</c>) may be removed.</summary>
    public bool Allows(string fullName)
    {
        if (!enabled || blocked.Contains(fullName))
        {
            return false;
        }

        var parts = fullName.Split('.');
        if (parts.Length != 3)
        {
            return false;
        }

        // A pattern that cannot be parsed counts as matching (fail closed).
        return !allowPatterns.Any(c =>
            !ObjectPatternSpec.TryParse(c.ObjectPattern, out var spec, out _) || spec!.Matches(dataSource, parts[1], parts[2]));
    }
}

public sealed partial class UcProvisioningReconciler
{
    /// <summary>How often the managed securables of one data source are read back for drift.</summary>
    public static readonly TimeSpan DriftCheckInterval = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Reads every table and schema with an applied privilege back from Unity Catalog. A missing Autheris privilege that is still
    /// wanted under the same principal name is re-applied through the normal add-and-read path (audited as drift, then as applied).
    /// A direct privilege that neither Autheris (on any data source), a wanted consent, a provisioning principal nor a query principal
    /// accounts for is foreign: it is reported once while it stands. With <see cref="DatabricksDriftMode.Revert"/> a foreign privilege on
    /// a table is also removed when <see cref="UcRevertGuard"/> allows it; schemas are never reverted. Securables whose principals are
    /// being renamed or could not be planned are skipped. Returns the status of the re-applied privileges.
    /// </summary>
    private async Task<Dictionary<UcPrivilegeKey, (UcKeyStatus Status, string? ErrorCode)>> CheckDriftAsync(
        string dataSource, DatabricksDataSourceOptions db, TenantId tenant, UcDesiredState desired, DateTimeOffset now, CancellationToken ct)
    {
        var revert = db.Provisioning?.DriftMode == DatabricksDriftMode.Revert;
        UcRevertGuard? guard = null;
        HashSet<string>? lenient = null;
        var repaired = new Dictionary<UcPrivilegeKey, (UcKeyStatus, string?)>();
        if (_state.LastDriftCheck.TryGetValue(dataSource, out var last) && now - last < DriftCheckInterval)
        {
            return repaired;
        }

        _state.LastDriftCheck[dataSource] = now;
        var ledger = await store.ListLedgerAsync(dataSource, ct).ConfigureAwait(false);
        var accounted = await AccountedPrincipalsAsync(desired, ct).ConfigureAwait(false);
        foreach (var securable in ledger.Where(row => row.State == UcLedgerState.Applied).GroupBy(row => (row.SecurableType, row.FullName)))
        {
            var rows = ledger.Where(row => row.SecurableType == securable.Key.SecurableType && row.FullName == securable.Key.FullName).ToList();
            var unsettled = rows.Any(row => desired.ProtectedExternalIds.Contains(row.PrincipalExternalId) ||
                                            (desired.Privileges.TryGetValue(row.Key, out var w) && !string.Equals(w.Principal, row.Principal, StringComparison.Ordinal)));
            IReadOnlyList<UcPrivilegeAssignment> actual;
            try
            {
                actual = await client.GetPermissionsAsync(dataSource, securable.Key.SecurableType, securable.Key.FullName, ct).ConfigureAwait(false);
            }
            catch (UcProvisioningException ex)
            {
                UcProvisioningMetrics.Count("drift", "failed");
                logger.LogWarning("Drift check of a securable on {DataSource} failed ({Code}).", dataSource, ex.Code);
                continue;
            }

            await RepairMissingAsync(dataSource, tenant, desired, securable.ToList(), actual, rows, repaired, now, ct).ConfigureAwait(false);
            if (unsettled)
            {
                continue;
            }

            var foreign = ForeignPrivileges(securable.Key.SecurableType, securable.Key.FullName, actual, accounted);
            await ReportForeignAsync(dataSource, tenant, securable.Key.SecurableType, securable.Key.FullName, foreign, ct).ConfigureAwait(false);
            if (!revert || securable.Key.SecurableType != UcSecurableType.Table)
            {
                continue;
            }

            // Removal is stricter than reporting: a pair that matches an accounted one up to case is kept.
            lenient ??= new HashSet<string>(accounted.Pairs, StringComparer.OrdinalIgnoreCase);
            var removable = foreign
                .Where(f => !lenient.Contains(Pair(UcSecurableType.Table, securable.Key.FullName, f.Principal, f.Privilege)))
                .ToList();
            if (removable.Count == 0)
            {
                continue;
            }

            guard ??= await RevertGuardAsync(dataSource, db, tenant, desired, now, ct).ConfigureAwait(false);
            if (guard.Allows(securable.Key.FullName))
            {
                await RevertForeignAsync(dataSource, tenant, securable.Key.FullName, removable, ct).ConfigureAwait(false);
            }
            else
            {
                UcProvisioningMetrics.Count("revert", "skipped", removable.Count);
            }
        }

        return repaired;
    }

    /// <summary>The direct privileges on a securable that nothing accounts for (principal, privilege), in a stable order.</summary>
    private static List<(string Principal, string Privilege)> ForeignPrivileges(
        UcSecurableType type, string fullName, IReadOnlyList<UcPrivilegeAssignment> actual, (HashSet<string> Pairs, HashSet<string> Principals) accounted)
    {
        var foreign = new List<(string Principal, string Privilege)>();
        foreach (var assignment in actual)
        {
            if (accounted.Principals.Contains(assignment.Principal))
            {
                continue;
            }

            foreach (var privilege in assignment.Privileges.Distinct(StringComparer.Ordinal))
            {
                if (!accounted.Pairs.Contains(Pair(type, fullName, assignment.Principal, privilege)))
                {
                    foreign.Add((assignment.Principal, privilege));
                }
            }
        }

        foreign.Sort((a, b) =>
        {
            var byPrincipal = string.CompareOrdinal(a.Principal, b.Principal);
            return byPrincipal != 0 ? byPrincipal : string.CompareOrdinal(a.Privilege, b.Privilege);
        });
        return foreign;
    }

    /// <summary>
    /// Decides once per drift check whether foreign privileges may be removed and on which tables. Nothing is removed when the
    /// active consents changed since they were planned (a consent missed by the plan could account for a privilege) or the allow
    /// pattern consents cannot be read. A table is never reverted while an active consent of the tenant on it is not provisionable
    /// or could not be planned, or an allow pattern consent matches it: their grantees may hold privileges Autheris cannot account for.
    /// </summary>
    private async Task<UcRevertGuard> RevertGuardAsync(
        string dataSource, DatabricksDataSourceOptions db, TenantId tenant, UcDesiredState desired, DateTimeOffset now, CancellationToken ct)
    {
        // The startup rules are checked again: a configuration that changed at runtime never removes anything.
        if (UcRevertPreconditions.Violation(options.CurrentValue, dataSource) is not null)
        {
            logger.LogWarning("Reverting drift on {DataSource} is skipped: the current configuration does not meet the Revert preconditions.", dataSource);
            return UcRevertGuard.None;
        }

        if (!UcSecurableNames.TryNormalizeSegment(db.Catalog, out var catalog) ||
            !await ConsentSetIsStableAsync(dataSource, tenant, desired, now, "revert", ct).ConfigureAwait(false))
        {
            return UcRevertGuard.None;
        }

        IReadOnlyList<Consent> patterns;
        try
        {
            patterns = (await context.GetActivePatternConsentsAsync(tenant, now, ct).ConfigureAwait(false))
                .Where(c => c.Effect == ConsentEffect.Allow && c.IsActive(now))
                .ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Reading the pattern consents before reverting drift on {DataSource} failed ({ExceptionType}).", dataSource, ex.GetType().Name);
            return UcRevertGuard.None;
        }

        var blocked = new HashSet<string>(StringComparer.Ordinal);
        foreach (var plan in desired.Consents.Where(p => !p.IsProvisionable))
        {
            // A name that does not normalize cannot be a managed table (those are normalized), so it blocks nothing.
            if (UcSecurableNames.TryNormalizeSegment(plan.Consent.TableIdentifier.Schema, out var schema) &&
                UcSecurableNames.TryNormalizeSegment(plan.Consent.TableIdentifier.TableName, out var table))
            {
                blocked.Add(catalog + "." + schema + "." + table);
            }
        }

        return new UcRevertGuard(dataSource, blocked, patterns);
    }

    /// <summary>
    /// Removes the foreign privileges of one table. A fenced audit entry announces each removal first, so a stale lease holder fails
    /// before it changes anything; one update covers every principal and falls back to one update per principal; a removal counts as
    /// reverted only after a read confirms it, otherwise it is audited as failed and retried at the next drift check. Foreign principal
    /// names stay out of the audit.
    /// </summary>
    private async Task RevertForeignAsync(
        string dataSource, TenantId tenant, string fullName, IReadOnlyList<(string Principal, string Privilege)> foreign, CancellationToken ct)
    {
        var intent = foreign.Select(f => Audit(tenant, AuditEventTypes.GrantProvisioningDrift, "REVERTING", dataSource, ForeignKey(fullName, f.Privilege), [])).ToList();
        await store.SaveLedgerAsync(dataSource, _fencingToken, [], intent, ct).ConfigureAwait(false);

        var changes = foreign.GroupBy(f => f.Principal, StringComparer.Ordinal)
            .Select(g => new UcPermissionChange(g.Key, [], g.Select(f => f.Privilege).Distinct(StringComparer.Ordinal).ToList()))
            .ToList();
        var (gone, errors, after) = await RemoveAsync(dataSource, UcSecurableType.Table, fullName, changes, ct).ConfigureAwait(false);

        var audit = new List<AuditLogEntry>(foreign.Count);
        var reverted = new List<string>(foreign.Count);
        foreach (var (principal, privilege) in foreign)
        {
            var error = errors.TryGetValue(principal, out var code) ? code : null;
            if (gone || (error is null && after is not null && !Holds(after, principal, privilege)))
            {
                reverted.Add(principal + "|" + privilege);
                audit.Add(Audit(tenant, AuditEventTypes.GrantProvisioningDrift, gone ? "SECURABLE_GONE" : "REVERTED", dataSource, ForeignKey(fullName, privilege), []));
                continue;
            }

            audit.Add(Audit(tenant, AuditEventTypes.GrantProvisioningFailed, "REVERT_FAILED", dataSource, ForeignKey(fullName, privilege), [], error ?? UcErrorCodes.Rejected));
        }

        UcProvisioningMetrics.Count("revert", "ok", reverted.Count);
        UcProvisioningMetrics.Count("revert", "failed", foreign.Count - reverted.Count);
        await store.SaveLedgerAsync(dataSource, _fencingToken, [], audit, ct).ConfigureAwait(false);

        // A reverted finding is gone: if it comes back it is a new finding and is reported again.
        if (reverted.Count > 0 && _state.ReportedForeign.TryGetValue(ForeignSlot(dataSource, UcSecurableType.Table, fullName), out var reported))
        {
            lock (reported)
            {
                reported.ExceptWith(reverted);
            }
        }
    }

    private static string ForeignSlot(string dataSource, UcSecurableType type, string fullName) =>
        dataSource + "|" + type.ToStored() + "|" + fullName;

    /// <summary>The audit key of a foreign privilege: the principal is never named.</summary>
    private static UcPrivilegeKey ForeignKey(string fullName, string privilege) => new(UcSecurableType.Table, fullName, "foreign", privilege);

    /// <summary>
    /// Principal/privilege pairs that are not foreign on a securable: Autheris rows of every data source, the wanted privileges of this
    /// cycle, and every provisioning or query principal of a Databricks data source (by name, any privilege).
    /// </summary>
    private async Task<(HashSet<string> Pairs, HashSet<string> Principals)> AccountedPrincipalsAsync(UcDesiredState desired, CancellationToken ct)
    {
        var pairs = new HashSet<string>(StringComparer.Ordinal);
        foreach (var source in await store.ListLedgerDataSourcesAsync(ct).ConfigureAwait(false))
        {
            foreach (var row in await store.ListLedgerAsync(source, ct).ConfigureAwait(false))
            {
                pairs.Add(Pair(row.SecurableType, row.FullName, row.Principal, row.Privilege));
            }
        }

        foreach (var wanted in desired.Privileges.Values)
        {
            pairs.Add(Pair(wanted.Key.SecurableType, wanted.Key.FullName, wanted.Principal, wanted.Key.Privilege));
        }

        var principals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var connection in options.CurrentValue.DataSources.Connections.Values)
        {
            if (connection?.Databricks is not { } db)
            {
                continue;
            }

            foreach (var id in new[] { db.Auth.ClientId, db.Auth.Obo?.ClientId, db.Provisioning?.Auth?.ClientId }
                         .Concat(db.Auth.Tenants.Values.Select(t => t?.ClientId)))
            {
                if (!string.IsNullOrWhiteSpace(id))
                {
                    principals.Add(id.Trim());
                }
            }
        }

        return (pairs, principals);
    }

    private static string Pair(UcSecurableType type, string fullName, string principal, string privilege) =>
        type.ToStored() + "|" + fullName + "|" + principal + "|" + privilege;

    private async Task RepairMissingAsync(
        string dataSource,
        TenantId tenant,
        UcDesiredState desired,
        IReadOnlyList<UcLedgerEntry> applied,
        IReadOnlyList<UcPrivilegeAssignment> actual,
        IReadOnlyList<UcLedgerEntry> rows,
        Dictionary<UcPrivilegeKey, (UcKeyStatus, string?)> repaired,
        DateTimeOffset now,
        CancellationToken ct)
    {
        // Only privileges still wanted under the recorded name: a rename is confirmed by its own path, never re-granted here.
        var missing = applied.Where(row =>
                desired.Privileges.TryGetValue(row.Key, out var wanted) &&
                string.Equals(wanted.Principal, row.Principal, StringComparison.Ordinal) &&
                !Holds(actual, row.Principal, row.Privilege))
            .ToList();
        if (missing.Count == 0)
        {
            return;
        }

        var audit = missing.Select(row => Audit(tenant, AuditEventTypes.GrantProvisioningDrift, "MISSING", dataSource, row.Key, desired.Privileges[row.Key].ConsentIds)).ToList();
        UcProvisioningMetrics.DriftFindings.Add(missing.Count, new KeyValuePair<string, object?>("kind", "missing"));
        var pending = missing.Select(row => row with { State = UcLedgerState.Pending, UpdatedAt = now }).ToList();
        await store.SaveLedgerAsync(dataSource, _fencingToken, pending, audit, ct).ConfigureAwait(false);

        var byKey = rows.ToDictionary(row => row.Key);
        foreach (var row in pending)
        {
            byKey[row.Key] = row;
        }

        var first = missing[0];
        await GrantSecurableAsync(
            dataSource, tenant, first.SecurableType, first.FullName, missing.Select(row => desired.Privileges[row.Key]).ToList(), byKey, repaired, now, ct)
            .ConfigureAwait(false);
    }

    /// <summary>Reports each foreign privilege once while it stands. Foreign principal names stay out of the audit.</summary>
    private async Task ReportForeignAsync(
        string dataSource,
        TenantId tenant,
        UcSecurableType type,
        string fullName,
        IReadOnlyList<(string Principal, string Privilege)> foreign,
        CancellationToken ct)
    {
        var current = foreign.Select(f => f.Principal + "|" + f.Privilege).ToHashSet(StringComparer.Ordinal);

        var slot = ForeignSlot(dataSource, type, fullName);
        var reported = _state.ReportedForeign.GetOrAdd(slot, _ => new HashSet<string>(StringComparer.Ordinal));
        List<string> fresh;
        lock (reported)
        {
            // A finding that disappeared is forgotten, so it is reported again if it comes back.
            reported.IntersectWith(current);
            fresh = current.Where(f => !reported.Contains(f)).ToList();
        }

        if (fresh.Count == 0)
        {
            return;
        }

        UcProvisioningMetrics.DriftFindings.Add(fresh.Count, new KeyValuePair<string, object?>("kind", "foreign"));
        var audit = fresh
            .Select(f => Audit(tenant, AuditEventTypes.GrantProvisioningDrift, "FOREIGN", dataSource, new UcPrivilegeKey(type, fullName, "foreign", f[(f.LastIndexOf('|', StringComparison.Ordinal) + 1)..]), []))
            .ToList();
        await store.SaveLedgerAsync(dataSource, _fencingToken, [], audit, ct).ConfigureAwait(false);
        lock (reported)
        {
            reported.UnionWith(fresh);
        }
    }
}
