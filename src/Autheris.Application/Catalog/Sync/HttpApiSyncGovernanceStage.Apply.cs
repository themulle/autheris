namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class HttpApiSyncGovernanceStage
{
    private const string ConsentKind = "consent";

    /// <summary>
    /// Plans the consent entries of the governed tables as one declarative consent manifest (no prune: removing an entry from Git never
    /// revokes a grant). The manifest is validated as a whole by the consent service; entries of tables that are created by this commit are
    /// reported as <c>addAfterCreate</c> and validated again, against the created table, when the commit is applied.
    /// </summary>
    private async Task<(IReadOnlyList<HttpApiSyncGovernanceItem> Items, DeclarativeConsentManifest? Manifest)> PlanConsentAsync(
        HttpApiSyncRequest request,
        SecurityPrincipalContext? security,
        IReadOnlyList<GovernedTable> planned,
        CancellationToken ct)
    {
        var policies = new List<DeclarativeConsentPolicy>();
        foreach (var table in planned)
        {
            foreach (var entry in table.Consent)
            {
                // Issue #1121: an Allow on secret data needs two distinct approvals; a Git commit has one, so it is refused (as for a manifest).
                if (table.DeclaresSecret && string.Equals(entry.Effect, "Allow", StringComparison.OrdinalIgnoreCase))
                {
                    throw new HttpApiSyncRejectedException(
                        HttpApiSyncReasons.ConsentRejected,
                        detail: $"An Allow consent on secret table '{table.Identifier}' needs two approvals; request it through the permission request workflow.");
                }

                policies.Add(new DeclarativeConsentPolicy(
                    table.Identifier.Domain,
                    table.Identifier.Schema,
                    table.Identifier.TableName,
                    entry.GranteeType,
                    entry.GranteeRef,
                    entry.Effect,
                    Description: entry.Description,
                    ValidUntil: entry.ValidUntil));
            }
        }

        if (policies.Count == 0)
        {
            return ([], null);
        }

        var manifest = new DeclarativeConsentManifest($"git:{request.Commit}", policies);
        ThrowIfSelfGrant(security!, policies);
        var plan = await RunConsentAsync(() => _consentPlanner.ValidateAndDiffAsync(security!.Principal!, manifest, security, DeclarativePruneMode.False, ct)).ConfigureAwait(false);
        var afterApply = planned.Where(static t => t.Action != HttpApiSyncAction.Unchanged).Select(static t => t.Identifier.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var items = new List<HttpApiSyncGovernanceItem>(plan.Diff.Count);
        foreach (var diff in plan.Diff)
        {
            var policy = policies.FirstOrDefault(p =>
                string.Equals($"{p.Domain}.{p.Schema}.{p.TableName}", diff.Target, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(p.GranteeRef, diff.Grantee, StringComparison.OrdinalIgnoreCase));
            if (policy is null)
            {
                continue;
            }

            if (diff.Action == DeclarativeDiffAction.Skipped && !afterApply.Contains(diff.Target))
            {
                // The table exists for the sync but is not an eligible consent target: nothing would be granted, so the commit is refused.
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.ConsentRejected, detail: $"Consent target '{diff.Target}' is not an eligible table.");
            }

            var action = diff.Action == DeclarativeDiffAction.Skipped ? "addAfterCreate" : JsonNamingPolicy.CamelCase.ConvertName(diff.Action.ToString());
            items.Add(new HttpApiSyncGovernanceItem(
                policy.Domain,
                policy.Schema,
                policy.TableName,
                ConsentKind,
                action,
                policy.GranteeRef,
                $"{policy.Effect} until {FormatInstant(policy.ValidUntil!.Value)}"));
        }

        return (items, manifest);
    }

    /// <summary>
    /// SR-M-10 before anything is written: the sync identity must not grant consent to itself, directly or through a group it belongs to (the
    /// consent service repeats the check for existing tables; this check also covers tables created by the commit).
    /// </summary>
    private static void ThrowIfSelfGrant(SecurityPrincipalContext security, IReadOnlyList<DeclarativeConsentPolicy> policies)
    {
        var actor = ActorIdentifiers.Collect(security.Principal, security.UserSid, security);
        var groupsDegraded = security.GroupResolutionStatus == Autheris.Domain.Identity.GroupResolutionStatus.Degraded;
        foreach (var policy in policies)
        {
            var individual = !GranteeTypeParsing.TryParse(policy.GranteeType, out var type) || type is not GranteeType.Group;
            var allow = string.Equals(policy.Effect, "Allow", StringComparison.OrdinalIgnoreCase);
            if (!individual && allow && groupsDegraded)
            {
                // As the consent service: with an incomplete group list a grant to an own group cannot be ruled out (fail closed).
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.ConsentRejected,
                    detail: "Four-eyes rule: the group memberships of the sync identity are not completely resolved, so a group grant is refused.");
            }

            if ((individual || allow) && ActorIdentifiers.IsActorSubject(actor, policy.GranteeRef))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.ConsentRejected,
                    detail: "Four-eyes rule: the sync identity cannot grant consent to itself or to a group it belongs to.");
            }
        }
    }

    /// <summary>Runs a consent service call and maps its refusals to a sync rejection (closed reason, neutral detail).</summary>
    private static async Task<T> RunConsentAsync<T>(Func<Task<T>> call)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (ConsentApplyForbiddenException)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceRoleRequired, detail: "Applying consent needs the governance role of the sync identity.");
        }
        catch (Exception ex) when (ex is DeclarativeManifestValidationException or GrantPolicyViolationException or DeclarativePlanStaleException or ArgumentException or System.Security.SecurityException)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.ConsentRejected, detail: "The declared consent was refused by the consent policy.");
        }
    }

    /// <summary>
    /// Applies the planned governance after the table writes of the same commit (protection, then owner container, then consent). Every check
    /// that can fail on the declaration ran in the plan; a failure here (a concurrent change or an unavailable service) throws, and the sync
    /// compensates its table writes and reverts the consents and owner assignments through <see cref="UndoAsync"/>. Protection classes already
    /// written stay; they are tightenings only.
    /// </summary>
    internal static Task ApplyAsync(HttpApiSyncGovernanceStage? stage, HttpApiSyncRequest request, HttpApiSyncGovernancePlan? plan, string planHash, CancellationToken ct)
    {
        if (plan is null)
        {
            return Task.CompletedTask;
        }

        if (stage is null)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceUnavailable);
        }

        return stage.ApplyCoreAsync(request, plan, planHash, ct);
    }

    /// <summary>
    /// Reverts what <see cref="ApplyAsync"/> wrote beyond the table metadata when the commit is not applied completely: the consents it
    /// created are revoked, the ones they had replaced are granted again, and the tables it assigned to an owner container return to the unassigned container (which removes the owner
    /// grants). Protection classes stay: they only tighten. Returns the number of reverts that failed.
    /// </summary>
    internal static async Task<int> UndoAsync(HttpApiSyncGovernanceStage? stage, HttpApiSyncRequest request, HttpApiSyncGovernancePlan? plan)
    {
        if (plan is null || plan.Undo.IsEmpty || stage is null)
        {
            return 0;
        }

        var security = request.Caller?.Security;
        var consents = plan.Undo.Consents.ToList();
        var assigned = plan.Undo.Assigned.ToList();
        plan.Undo.Consents.Clear();
        plan.Undo.Assigned.Clear();
        var failed = 0;
        foreach (var applied in consents)
        {
            var created = applied.CreatedConsentIds?.Count ?? 0;
            try
            {
                failed += security?.Principal is { } principal
                    ? await stage._consentPlanner.UndoAsync(applied, principal, CancellationToken.None).ConfigureAwait(false)
                    : created;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failed += created;
            }
        }

        for (var i = assigned.Count - 1; i >= 0; i--)
        {
            try
            {
                if (security is null || !await stage._ownerAssigner.AssignAsync(security, Guid.Empty, assigned[i].ToString(), CancellationToken.None).ConfigureAwait(false))
                {
                    failed++;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failed++;
            }
        }

        return failed;
    }

    private async Task ApplyCoreAsync(HttpApiSyncRequest request, HttpApiSyncGovernancePlan plan, string planHash, CancellationToken ct)
    {
        var security = request.Caller?.Security;
        var warnings = new List<string>();
        var skippedByPrecedence = 0;
        foreach (var table in plan.Tables)
        {
            var metadata = await _tables.GetTableMetadataAsync(table.Identifier, ct).ConfigureAwait(false)
                ?? throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceApplyFailed, detail: "A governed table was not found after the table writes.");
            if (table.TableClass is { } tableClass)
            {
                skippedByPrecedence += await WriteTableProtectionAsync(table, tableClass, ct).ConfigureAwait(false);
            }

            foreach (var (column, edit) in table.ColumnProtections)
            {
                var columnId = metadata.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, column, StringComparison.OrdinalIgnoreCase))?.Id;
                if (columnId is not { } id || id == Guid.Empty || !_protectionWriter.CanWriteColumns)
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceApplyFailed, detail: "A column protection could not be written.");
                }

                var result = await _protectionWriter.ApplyAsync(
                    ProtectionActor, id, new ColumnClassificationEdit(null, null, null, edit), dryRun: false, "HTTP API sync", $"{table.Identifier}.{column}", warnings, ct).ConfigureAwait(false);
                if (result.Outcome is null)
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceApplyFailed, detail: "A column protection could not be written.");
                }

                skippedByPrecedence += result.SkippedByPrecedence ? 1 : 0;
            }

            if (table.AssignToDomain is { } domainId)
            {
                plan.Undo.Assigned.Add(table.Identifier);
            }

            if (table.AssignToDomain is { } assignDomainId &&
                (security is null || !await _ownerAssigner.AssignAsync(security, assignDomainId, table.Identifier.ToString(), ct).ConfigureAwait(false)))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceApplyFailed, detail: "The table could not be assigned to the owner group's container.");
            }
        }

        var consent = 0;
        if (plan.Manifest is { } manifest && security?.Principal is { } principal)
        {
            // Validated again now that every table exists and carries its declared protection; the consent service writes the grants and the
            // GITOPS_CONSENT_APPLY audit entries in one transaction.
            var consentPlan = await RunConsentAsync(() => _consentPlanner.ValidateAndDiffAsync(principal, manifest, security, DeclarativePruneMode.False, ct)).ConfigureAwait(false);
            if (consentPlan.Diff.Any(static d => d.Action == DeclarativeDiffAction.Skipped))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.ConsentRejected, detail: "A consent target is not an eligible table.");
            }

            var applied = await RunConsentAsync(() => _consentPlanner.ApplyAsync(consentPlan, principal, ct)).ConfigureAwait(false);
            consent = applied.Applied + applied.Updated;
            plan.Undo.Consents.Add(applied);
        }
        else if (plan.Manifest is not null)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceRoleRequired);
        }

        await _audit.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = AuditEventTypes.HttpApiSyncGovernanceApplied,
            ActorSid = request.Caller?.Sid ?? new Sid("S-1-5-21-UNKNOWN"),
            TargetTable = "catalog.apis.sync",
            Decision = "ALLOW",
            DetailsJson = JsonSerializer.Serialize(new
            {
                commit = request.Commit,
                planHash,
                tables = plan.Tables.Select(static t => t.Identifier.ToString()).ToArray(),
                changes = plan.Items.Count(static i => i.Action != ActionUnchanged),
                consentWritten = consent,
                skippedByPrecedence
            }),
            OccurredAt = _time.GetUtcNow()
        }, ct).ConfigureAwait(false);
    }

    /// <summary>Writes the table protection as the ingestion writer; returns 1 when a Data Governance decision kept precedence.</summary>
    private async Task<int> WriteTableProtectionAsync(GovernedTable table, ProtectionClass tableClass, CancellationToken ct)
    {
        if (!_protectionWriter.CanWriteTableProtection)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceUnavailable, detail: "Table protection writes are not available.");
        }

        var result = await _protectionWriter.SetTableProtectionAsync(
            ProtectionActor, table.Identifier.ToString(), tableClass, table.StoredTableMask, dryRun: false, ct).ConfigureAwait(false);
        if (result.Status != Autheris.Application.Governance.Domains.DomainServiceStatus.Ok || result.Value is null)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceApplyFailed, detail: "A table protection could not be written.");
        }

        return result.Value.Outcome == ColumnWriteOutcome.SkippedByPrecedence ? 1 : 0;
    }
}
