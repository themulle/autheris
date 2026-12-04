using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;

namespace Autheris.Application.Sql.Services;

public sealed partial class FederatedDuckDbExecutionService
{
    private readonly IHitLStepUpEnforcer? _hitlStepUpEnforcer;

    private async Task EnforceFederatedStepUpAsync(
        bool enforceStepUp,
        ClaimsPrincipal user,
        TenantId tenantId,
        Sid userSid,
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions,
        string? rawSql,
        CancellationToken ct)
    {
        if (!enforceStepUp || _hitlStepUpEnforcer is null || tables.Count == 0)
        {
            return;
        }

        var targets = new List<HitLStepUpTableTarget>(tables.Count);
        foreach (var resolved in tables)
        {
            decisions.TryGetValue(CrossSourcePlanner.DecisionKey(resolved), out var decision);
            targets.Add(new HitLStepUpTableTarget(resolved.Metadata.Identifier, decision, resolved.Metadata));
        }

        await _hitlStepUpEnforcer.EnforceAsync(
            new HitLStepUpRequest(
                Surface: "http:sql",
                Principal: user,
                TenantId: tenantId.Value,
                RequesterSid: userSid.Value,
                Tables: targets,
                CanonicalPayload: rawSql),
            ct).ConfigureAwait(false);
    }
}
