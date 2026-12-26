namespace Autheris.Application.Policy.Pdp;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class AccessDecisionPoint
{
    private async ValueTask<(EffectiveColumnPolicy? Policy, bool Failed)> TryResolveColumnPolicyAsync(AccessRequest request, CancellationToken ct)
    {
        try
        {
            var policy = await Classification.EffectiveColumnClassifications.ResolvePolicyAsync(
                _typedPolicies?.ClassificationResolver?.Repository, request.Object, request.ColumnRowPrefetch, _timeProvider, ct).ConfigureAwait(false);
            return (policy, false);
        }
        catch (System.Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogError("The column classifications could not be resolved ({ExceptionType}); access is denied for this decision.", ex.GetType().Name);
            return (null, true);
        }
    }
}
