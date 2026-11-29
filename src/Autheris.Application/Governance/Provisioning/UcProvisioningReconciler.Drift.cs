namespace Autheris.Application.Governance.Provisioning;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

/// <summary>
/// Process-wide state of the reconciler that outlives one cycle: when each data source was last checked for drift, which foreign
/// privileges are currently reported (so a standing finding is audited once, and again after it disappeared and came back) and the
/// backoff of foreign privileges whose removal failed.
/// </summary>
public sealed class UcProvisioningState
{
    public ConcurrentDictionary<string, DateTimeOffset> LastDriftCheck { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Reported foreign findings per data source and securable.</summary>
    public ConcurrentDictionary<string, HashSet<string>> ReportedForeign { get; } = new(StringComparer.Ordinal);

    /// <summary>Ledger privileges of data sources without a provisioning section that were already audited.</summary>
    public ConcurrentDictionary<string, byte> ReportedOrphans { get; } = new(StringComparer.Ordinal);

    /// <summary>Failed removals of foreign privileges (per data source, table, principal and privilege): attempts and next attempt.</summary>
    public ConcurrentDictionary<string, (int Attempts, DateTimeOffset NextAttemptAt)> RevertFailures { get; } = new(StringComparer.Ordinal);
}

/// <summary>
/// Which managed tables of one data source may have foreign privileges removed in one drift check. <see cref="None"/> allows nothing.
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

    /// <summary>Longest wait before a failed removal of a foreign privilege is tried again.</summary>
    public static readonly TimeSpan RevertBackoffCap = TimeSpan.FromHours(6);

    /// <summary>Per-process key of the opaque ids that stand for foreign principals in the audit; never stored or logged.</summary>
    private static readonly byte[] ForeignIdKey = RandomNumberGenerator.GetBytes(32);

    /// <summary>
    /// Reads every table and schema with an applied privilege back from Unity Catalog. A missing Autheris privilege that is still
    /// wanted under the same principal name is re-applied through the normal add-and-read path (audited as drift, then as applied).
    /// A direct privilege that neither Autheris (on any data source), a wanted consent, a provisioning principal nor a query principal
    /// accounts for is foreign: it is reported once while it stands. With <see cref="DatabricksDriftMode.Revert"/> a foreign privilege on
    /// a table is also removed (see <see cref="RevertTableAsync"/>); schemas are never reverted. Securables whose principals are being
    /// renamed or could not be planned are skipped. Returns the status of the re-applied privileges.
    /// </summary>
    private async Task<Dictionary<UcPrivilegeKey, (UcKeyStatus Status, string? ErrorCode)>> CheckDriftAsync(
        string dataSource, DatabricksDataSourceOptions db, TenantId tenant, UcDesiredState desired, DateTimeOffset now, CancellationToken ct)
    {
        var repaired = new Dictionary<UcPrivilegeKey, (UcKeyStatus, string?)>();
        if (_state.LastDriftCheck.TryGetValue(dataSource, out var last) && now - last < DriftCheckInterval)
        {
            return repaired;
        }

        _state.LastDriftCheck[dataSource] = now;
        await CompleteOpenRevertIntentsAsync(dataSource, ct).ConfigureAwait(false);
        var revert = new UcRevertCheck(db.Provisioning?.DriftMode == DatabricksDriftMode.Revert);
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
            if (revert.Active && securable.Key.SecurableType == UcSecurableType.Table)
            {
                await RevertTableAsync(dataSource, db, tenant, desired, securable.Key.FullName, actual, foreign, accounted, revert, now, ct).ConfigureAwait(false);
            }
        }

        return repaired;
    }

    /// <summary>
    /// Issue #1321: completes any open <c>REVERTING</c> intents left behind by a process exit or a failed outcome write by
    /// observing the table's current Unity Catalog grants and auditing the observed outcome (<c>REVERTED</c>, <c>REVERT_UNKNOWN</c>
    /// with <c>NOT_REMOVED</c>, or <c>SECURABLE_GONE</c>) in the same fenced transaction that deletes the intent.
    /// Foreign principals appear in the audit only as opaque per-process ids.
    /// </summary>
    private async Task CompleteOpenRevertIntentsAsync(string dataSource, CancellationToken ct)
    {
        var openIntents = await store.ListRevertIntentsAsync(dataSource, ct).ConfigureAwait(false);
        foreach (var intent in openIntents)
        {
            var gone = false;
            IReadOnlyList<UcPrivilegeAssignment> actual = [];
            try
            {
                actual = await client.GetPermissionsAsync(dataSource, UcSecurableType.Table, intent.FullName, ct).ConfigureAwait(false);
            }
            catch (UcProvisioningException ex) when (ex.Code == UcErrorCodes.NotFound)
            {
                gone = true;
            }
            catch (UcProvisioningException ex)
            {
                UcProvisioningMetrics.Count("drift", "failed");
                logger.LogWarning("Completing an open drift-revert intent on {DataSource} failed ({Code}).", dataSource, ex.Code);
                continue;
            }

            var audit = new List<AuditLogEntry>(intent.Pairs.Count);
            foreach (var pair in intent.Pairs)
            {
                var key = ForeignKey(UcSecurableType.Table, intent.FullName, pair.Principal, pair.Privilege);
                if (gone)
                {
                    audit.Add(Audit(intent.Tenant, AuditEventTypes.GrantProvisioningDrift, "SECURABLE_GONE", dataSource, key, []));
                }
                else if (!Holds(actual, pair.Principal, pair.Privilege))
                {
                    audit.Add(Audit(intent.Tenant, AuditEventTypes.GrantProvisioningDrift, "REVERTED", dataSource, key, []));
                }
                else
                {
                    audit.Add(Audit(intent.Tenant, AuditEventTypes.GrantProvisioningFailed, "REVERT_UNKNOWN", dataSource, key, [], "NOT_REMOVED"));
                }
            }

            await store.CompleteRevertIntentAsync(dataSource, _fencingToken, intent.Id, audit, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>The state of reverting within one drift check: the guard is built once, before the first removal.</summary>
    private sealed class UcRevertCheck(bool active)
    {
        public bool Active { get; } = active;

        public UcRevertGuard? Guard { get; set; }

        public HashSet<string>? Lenient { get; set; }
    }

    /// <summary>
    /// Removes the foreign privileges of one managed table when everything that could account for them is known. Kept, and only
    /// reported, are: pairs that match an accounted pair up to case; every privilege of a principal that holds a wanted privilege on
    /// the table (a broader privilege it held before Autheris, for example); all privileges of a table whose wanted privileges are not
    /// all in place; privileges in backoff after a failed removal. Right before the removal the lease, the configuration preconditions
    /// (<see cref="UcRevertPreconditions"/>) and the stability of the consent set are checked again for this table.
    /// </summary>
    private async Task RevertTableAsync(
        string dataSource,
        DatabricksDataSourceOptions db,
        TenantId tenant,
        UcDesiredState desired,
        string fullName,
        IReadOnlyList<UcPrivilegeAssignment> actual,
        IReadOnlyList<(string Principal, string Privilege)> foreign,
        (HashSet<string> Pairs, HashSet<string> Principals) accounted,
        UcRevertCheck revert,
        DateTimeOffset now,
        CancellationToken ct)
    {
        PruneRevertFailures(dataSource, fullName, foreign);
        revert.Lenient ??= new HashSet<string>(accounted.Pairs, StringComparer.OrdinalIgnoreCase);
        var wanted = desired.Privileges.Values
            .Where(w => w.Key.SecurableType == UcSecurableType.Table && string.Equals(w.Key.FullName, fullName, StringComparison.Ordinal))
            .ToList();
        var holders = wanted.Select(w => w.Principal).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var removable = foreign
            .Where(f => !holders.Contains(f.Principal) &&
                        !revert.Lenient.Contains(Pair(UcSecurableType.Table, fullName, f.Principal, f.Privilege)) &&
                        !InBackoff(dataSource, fullName, f, now))
            .ToList();
        if (removable.Count == 0)
        {
            return;
        }

        if (wanted.Any(w => !Holds(actual, w.Principal, w.Key.Privilege)))
        {
            // A wanted privilege is missing: nothing on this table is removed until the consents are in place.
            UcProvisioningMetrics.Count("revert", "skipped", removable.Count);
            return;
        }

        revert.Guard ??= await RevertGuardAsync(dataSource, db, tenant, desired, now, ct).ConfigureAwait(false);
        if (!revert.Guard.Allows(fullName) || !await MayRevertNowAsync(dataSource, tenant, desired, now, ct).ConfigureAwait(false))
        {
            UcProvisioningMetrics.Count("revert", "skipped", removable.Count);
            return;
        }

        await RevertForeignAsync(dataSource, tenant, fullName, removable, now, ct).ConfigureAwait(false);
    }

    /// <summary>The checks repeated right before each table is reverted: lease held, preconditions met, consent set unchanged.</summary>
    private async Task<bool> MayRevertNowAsync(string dataSource, TenantId tenant, UcDesiredState desired, DateTimeOffset now, CancellationToken ct)
    {
        if (_lease?.LeaseLost.IsCancellationRequested == true)
        {
            return false;
        }

        if (UcRevertPreconditions.Violation(options.CurrentValue, dataSource) is not null)
        {
            logger.LogWarning("Reverting drift on {DataSource} is skipped: the current configuration does not meet the Revert preconditions.", dataSource);
            return false;
        }

        try
        {
            return await ConsentSetIsStableAsync(dataSource, tenant, desired, now, "revert", ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Reading the consents before reverting drift on {DataSource} failed ({ExceptionType}).", dataSource, ex.GetType().Name);
            return false;
        }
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
    /// Built once per drift check, before the first removal. A table is never reverted while an active consent of the provisioning
    /// tenant on it is not provisionable or could not be planned, while an active allow consent of any other tenant names it, or while
    /// an active allow pattern consent of any tenant with consents matches it: their grantees may hold privileges Autheris cannot
    /// account for. When any of these reads fails, nothing is reverted in this check.
    /// </summary>
    private async Task<UcRevertGuard> RevertGuardAsync(
        string dataSource, DatabricksDataSourceOptions db, TenantId tenant, UcDesiredState desired, DateTimeOffset now, CancellationToken ct)
    {
        if (!UcSecurableNames.TryNormalizeSegment(db.Catalog, out var catalog))
        {
            return UcRevertGuard.None;
        }

        var blocked = new HashSet<string>(StringComparer.Ordinal);
        void Block(TableIdentifier table)
        {
            // A name that does not normalize cannot be a managed table (those are normalized), so it blocks nothing.
            if (UcSecurableNames.TryNormalizeSegment(table.Schema, out var schema) && UcSecurableNames.TryNormalizeSegment(table.TableName, out var name))
            {
                blocked.Add(catalog + "." + schema + "." + name);
            }
        }

        foreach (var plan in desired.Consents.Where(p => !p.IsProvisionable))
        {
            Block(plan.Consent.TableIdentifier);
        }

        var patterns = new List<Consent>();
        try
        {
            var tenants = (await store.ListConsentTenantsAsync(dataSource, now, ct).ConfigureAwait(false)).ToHashSet();
            tenants.Add(tenant);
            foreach (var other in tenants)
            {
                patterns.AddRange((await context.GetActivePatternConsentsAsync(other, now, ct).ConfigureAwait(false))
                    .Where(c => c.TenantId == other && c.Effect == ConsentEffect.Allow && c.IsActive(now)));
                if (other == tenant)
                {
                    continue;
                }

                foreach (var consent in await store.ListTableConsentsAsync(other, dataSource, now, ct).ConfigureAwait(false))
                {
                    if (consent.TenantId == other && consent.Effect == ConsentEffect.Allow && consent.IsActive(now))
                    {
                        Block(consent.TableIdentifier);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Reading the consents before reverting drift on {DataSource} failed ({ExceptionType}).", dataSource, ex.GetType().Name);
            return UcRevertGuard.None;
        }

        return new UcRevertGuard(dataSource, blocked, patterns);
    }

    /// <summary>
    /// Removes the foreign privileges of one table. A fenced audit entry announces each removal first, so a lease holder whose token
    /// the store has already seen superseded fails before it changes anything; one update covers every principal and falls back to one
    /// update per principal; a removal counts as reverted only after a read confirms it, otherwise it is audited as failed and retried
    /// with backoff (<c>REVERT_OVERDUE</c> once after <see cref="OverdueRevokeAttempts"/> failures). When the cycle is cancelled after
    /// the announcement, the outcome is audited as unknown before the cancellation propagates. Foreign principals appear in the audit
    /// only as opaque per-process ids.
    /// </summary>
    private async Task RevertForeignAsync(
        string dataSource, TenantId tenant, string fullName, IReadOnlyList<(string Principal, string Privilege)> foreign, DateTimeOffset now, CancellationToken ct)
    {
        var intent = foreign.Select(f => Audit(tenant, AuditEventTypes.GrantProvisioningDrift, "REVERTING", dataSource, ForeignKey(UcSecurableType.Table, fullName, f.Principal, f.Privilege), [])).ToList();
        var revertIntent = new UcRevertIntent(
            Guid.NewGuid(),
            dataSource,
            tenant,
            fullName,
            foreign.Select(static f => new UcRevertPair(f.Principal, f.Privilege)).ToList(),
            _fencingToken,
            now);
        await store.SaveRevertIntentAsync(dataSource, _fencingToken, revertIntent, intent, ct).ConfigureAwait(false);

        var changes = foreign.GroupBy(f => f.Principal, StringComparer.Ordinal)
            .Select(g => new UcPermissionChange(g.Key, [], g.Select(f => f.Privilege).Distinct(StringComparer.Ordinal).ToList()))
            .ToList();
        bool gone;
        Dictionary<string, string> errors;
        IReadOnlyList<UcPrivilegeAssignment>? after;
        try
        {
            (gone, errors, after) = await RemoveAsync(dataSource, UcSecurableType.Table, fullName, changes, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // The update may or may not have been applied: the announcement gets an outcome before the cancellation propagates.
            var unknown = foreign.Select(f => Audit(tenant, AuditEventTypes.GrantProvisioningFailed, "REVERT_UNKNOWN", dataSource, ForeignKey(UcSecurableType.Table, fullName, f.Principal, f.Privilege), [], "CANCELLED")).ToList();
            await store.CompleteRevertIntentAsync(dataSource, _fencingToken, revertIntent.Id, unknown, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        var audit = new List<AuditLogEntry>(foreign.Count * 2);
        var reverted = new List<string>(foreign.Count);
        foreach (var (principal, privilege) in foreign)
        {
            var key = ForeignKey(UcSecurableType.Table, fullName, principal, privilege);
            var slot = RevertFailureSlot(dataSource, fullName, principal, privilege);
            var error = errors.TryGetValue(principal, out var code) ? code : null;
            if (gone || (error is null && after is not null && !Holds(after, principal, privilege)))
            {
                reverted.Add(principal + "|" + privilege);
                _state.RevertFailures.TryRemove(slot, out _);
                audit.Add(Audit(tenant, AuditEventTypes.GrantProvisioningDrift, gone ? "SECURABLE_GONE" : "REVERTED", dataSource, key, []));
                continue;
            }

            var attempts = (_state.RevertFailures.TryGetValue(slot, out var failure) ? failure.Attempts : 0) + 1;
            _state.RevertFailures[slot] = (attempts, now + UcProvisioningPlanner.Backoff(attempts, RevertBackoffCap));
            audit.Add(Audit(tenant, AuditEventTypes.GrantProvisioningFailed, "REVERT_FAILED", dataSource, key, [], error ?? UcErrorCodes.Rejected, attempts));
            if (attempts == OverdueRevokeAttempts)
            {
                audit.Add(Audit(tenant, AuditEventTypes.GrantProvisioningFailed, "REVERT_OVERDUE", dataSource, key, [], error ?? UcErrorCodes.Rejected, attempts));
            }
        }

        UcProvisioningMetrics.Count("revert", "ok", reverted.Count);
        UcProvisioningMetrics.Count("revert", "failed", foreign.Count - reverted.Count);

        // The changes are made: their outcome is written and the open intent deleted even when the cycle is being cancelled.
        await store.CompleteRevertIntentAsync(dataSource, _fencingToken, revertIntent.Id, audit, CancellationToken.None).ConfigureAwait(false);

        // A reverted finding is gone: if it comes back it is a new finding and is reported again.
        if (reverted.Count > 0 && _state.ReportedForeign.TryGetValue(ForeignSlot(dataSource, UcSecurableType.Table, fullName), out var reported))
        {
            lock (reported)
            {
                reported.ExceptWith(reverted);
            }
        }
    }

    private bool InBackoff(string dataSource, string fullName, (string Principal, string Privilege) finding, DateTimeOffset now) =>
        _state.RevertFailures.TryGetValue(RevertFailureSlot(dataSource, fullName, finding.Principal, finding.Privilege), out var failure) &&
        failure.NextAttemptAt > now;

    /// <summary>Forgets the backoff of findings on the table that are no longer there.</summary>
    private void PruneRevertFailures(string dataSource, string fullName, IReadOnlyList<(string Principal, string Privilege)> foreign)
    {
        var prefix = RevertFailureSlot(dataSource, fullName, string.Empty, string.Empty)[..^1];
        var current = foreign.Select(f => RevertFailureSlot(dataSource, fullName, f.Principal, f.Privilege)).ToHashSet(StringComparer.Ordinal);
        foreach (var slot in _state.RevertFailures.Keys)
        {
            if (slot.StartsWith(prefix, StringComparison.Ordinal) && !current.Contains(slot))
            {
                _state.RevertFailures.TryRemove(slot, out _);
            }
        }
    }

    private static string RevertFailureSlot(string dataSource, string fullName, string principal, string privilege) =>
        dataSource + "|" + fullName + "|" + privilege + "|" + principal;

    private static string ForeignSlot(string dataSource, UcSecurableType type, string fullName) =>
        dataSource + "|" + type.ToStored() + "|" + fullName;

    /// <summary>
    /// The audit key of a foreign privilege. The principal is never named: it appears as an opaque id (keyed hash with a per-process
    /// key), so several foreign principals on one securable stay distinguishable within a process without being identifiable.
    /// </summary>
    private static UcPrivilegeKey ForeignKey(UcSecurableType type, string fullName, string principal, string privilege) =>
        new(type, fullName, ForeignId(principal), privilege);

    private static string ForeignId(string principal) =>
        "foreign:" + Convert.ToHexStringLower(HMACSHA256.HashData(ForeignIdKey, Encoding.UTF8.GetBytes(principal)))[..16];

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
            .Select(f =>
            {
                var split = f.LastIndexOf('|', StringComparison.Ordinal);
                return Audit(tenant, AuditEventTypes.GrantProvisioningDrift, "FOREIGN", dataSource, ForeignKey(type, fullName, f[..split], f[(split + 1)..]), []);
            })
            .ToList();
        await store.SaveLedgerAsync(dataSource, _fencingToken, [], audit, ct).ConfigureAwait(false);
        lock (reported)
        {
            reported.UnionWith(fresh);
        }
    }
}
