namespace Autheris.Application.Governance.Services;

using System.Security.Claims;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>The table protection member of the catalog settings write: planned before the first store call, written in the settings transaction.</summary>
public sealed partial class DatasetCatalogAdminService
{
    /// <summary>
    /// Authorizes and validates the protection member as a manual writer of the request tenant (classify authority, delegated-mode and Secret
    /// rules) without writing anything. A refusal is returned as the result to answer; otherwise the plan.
    /// </summary>
    private async Task<(GovernanceDomainService.TableProtectionPlan? Plan, DatasetCatalogResult? Refusal)> PlanProtectionAsync(
        ClaimsPrincipal? caller, Caller actor, TableIdentifier table, DatasetCatalogEdit edit, bool dryRun, CancellationToken ct)
    {
        if (_protection is null)
        {
            return (null, new DatasetCatalogResult(DatasetCatalogOutcome.Unavailable));
        }

        var context = edit.CallerContext ?? SecurityPrincipalContext.FromPrincipal(caller!, actor.Tenant);
        var planned = await _protection.PlanTableProtectionAsync(
            ColumnClassificationCaller.Manual(context, ClassificationAdminScope.Tenant),
            actor.Tenant,
            DatasetId.Format(table),
            edit.Protection!.Class,
            edit.Protection.MaskCategory,
            dryRun,
            ct).ConfigureAwait(false);
        return planned.Status switch
        {
            DomainServiceStatus.Ok => (planned.Value, null),
            DomainServiceStatus.Forbidden => (null, new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden)),
            DomainServiceStatus.NotFound => (null, await NotFoundWithProbeAsync(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound), actor, dryRun, ct).ConfigureAwait(false)),
            _ => (null, new DatasetCatalogResult(DatasetCatalogOutcome.InvalidRequest)),
        };
    }

    /// <summary>
    /// The settings write plus the planned protection write in one store transaction; the required protection audit runs inside it. A rejected
    /// protection part wrote nothing: an unknown table answers like an unknown dataset, a part skipped by source precedence is refused.
    /// </summary>
    private async Task<(DatasetSettingsChange? Change, TableProtectionWriteResult? Protection, DatasetCatalogResult? Refusal)> ApplyWithProtectionAsync(
        DatasetSettingsWrite write, GovernanceDomainService.TableProtectionPlan plan, CancellationToken ct)
    {
        var combined = await _tables.ApplyDatasetSettingsWithProtectionAsync(
            write,
            new DatasetProtectionPart(plan.Write, (written, innerCt) => _protection!.AuditTableProtectionAppliedAsync(plan, written, innerCt)),
            ct).ConfigureAwait(false);
        if (combined.ProtectionRejected)
        {
            return (null, null, combined.Protection?.Outcome == ColumnWriteOutcome.ColumnNotFound
                ? new DatasetCatalogResult(DatasetCatalogOutcome.NotFound)
                : new DatasetCatalogResult(DatasetCatalogOutcome.Forbidden));
        }

        return (combined.Settings, combined.Protection, null);
    }
}
