namespace Autheris.Application.Policy.Pdp;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Interfaces;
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

    /// <summary>One value that does not fit denies the whole table: the log names the column and the grants, never the value.</summary>
    private TableAccessDecision WarnRowPolicyMisfit(TableAccessDecision decision)
    {
        if (decision.RowPolicyMisfit is { } misfit)
        {
            _logger.LogWarning(
                "Access to {Table} is denied: a row policy value does not fit the type of column {Column} (grants: {GrantIds}). The migration report lists all of them.",
                decision.Table.ToQualifiedName(), misfit.Column, string.Join(", ", misfit.GrantIds));
        }

        return decision;
    }
}
