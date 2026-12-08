namespace Autheris.Application.Policy.Explain.Contributors;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Security;
using Autheris.Domain.Model;

/// <summary>
/// Reports whether a human approval step applies. It asks the same applicability rule enforcement uses, which is the same on every
/// channel (no token scope exempts a caller), and never touches a ticket. A registered enforcer without the applicability rule fails the
/// trace (fail closed). The rule needs no caller scope, so explaining another subject (whose principal is not available) reports exactly
/// what enforcement would do for that subject and never overstates.
/// </summary>
[TracesMechanism(DecisionTraceMechanism.HitLStepUp)]
public sealed class HitLStepUpTraceContributor(IHitLStepUpEnforcer? enforcer = null) : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.HitLStepUp;

    public async ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        if (enforcer is null)
        {
            return null;
        }

        if (enforcer is not IHitLStepUpApplicability applicability)
        {
            throw new InvalidOperationException("The registered step-up enforcer does not expose its applicability rule.");
        }

        var target = new HitLStepUpTableTarget(context.Object.Identifier, context.Decision, context.Object);
        var applies = await applicability
            .AppliesAsync(target, context.Subject.Principal, context.Subject.TenantId.Value, ct)
            .ConfigureAwait(false);
        return applies
            ? new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.RequiresApproval, DecisionTraceSummaries.HitLStepUp)
            : null;
    }
}
