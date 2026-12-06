using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Common;

namespace Autheris.Application.Sql.Services;

public sealed partial class GovernedSqlRewriter
{
    private readonly IHitLStepUpEnforcer? _hitlStepUpEnforcer;

    private async Task EnforceSqlReadStepUpAsync(
        bool enforceStepUp,
        ClaimsPrincipal user,
        TenantId tenantId,
        IReadOnlyList<HitLStepUpTableTarget> targets,
        string rawSql,
        CancellationToken ct)
    {
        if (!enforceStepUp || _hitlStepUpEnforcer is null || targets.Count == 0)
        {
            return;
        }

        await _hitlStepUpEnforcer.EnforceAsync(
            new HitLStepUpRequest(
                Surface: HitLStepUpEnforcer.SqlSurface,
                Principal: user,
                TenantId: tenantId.Value,
                RequesterSid: user.GetUserSid()?.Value,
                Tables: targets,
                CanonicalPayload: rawSql),
            ct).ConfigureAwait(false);
    }
}
