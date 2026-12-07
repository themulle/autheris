namespace Autheris.Application.Policy.Explain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Security;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Runs one contributor per mechanism in enforcement order and applies the audience rules once. A contributor failure,
/// a missing or duplicate contributor fails the whole build (no partial trace); cancellation propagates unchanged.
/// </summary>
public sealed class DecisionTraceBuilder : IDecisionTraceBuilder
{
    /// <summary>Upper bound of <see cref="DecisionTraceEntry.Columns"/> per entry.</summary>
    public const int MaxColumns = 100;

    private static readonly DecisionTraceMechanism[] Ordered = Enum.GetValues<DecisionTraceMechanism>().Order().ToArray();

    private readonly IDecisionTraceContributor[] _contributors;

    /// <summary>Production constructor: one contributor per mechanism over the services enforcement uses (null means enforcement is skipped as well).</summary>
    public DecisionTraceBuilder(
        IOptions<GatewayOptions>? gatewayOptions = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
        IQueryCostQuota? costQuota = null,
        IWriteBudgetStore? writeBudgetStore = null)
        : this(DecisionTraceContributors.Create(
            gatewayOptions, analyticsOptions, protectionProvider, hitlStepUpEnforcer, costQuota, writeBudgetStore))
    {
    }

    internal DecisionTraceBuilder(IEnumerable<IDecisionTraceContributor> contributors)
    {
        ArgumentNullException.ThrowIfNull(contributors);
        _contributors = contributors.ToArray();
    }

    public async ValueTask<IReadOnlyList<DecisionTraceEntry>> BuildAsync(DecisionTraceContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        var byMechanism = Resolve();
        if (!context.Decision.IsAllowed)
        {
            return [];
        }

        var result = new List<DecisionTraceEntry>(Ordered.Length);
        foreach (var mechanism in Ordered)
        {
            if (!DecisionTraceDisclosure.IsVisible(mechanism, context.Audience))
            {
                continue;
            }

            ct.ThrowIfCancellationRequested();
            DecisionTraceEntry? entry;
            try
            {
                entry = await byMechanism[mechanism].ContributeAsync(context, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new DecisionTraceUnavailableException(mechanism, ex);
            }

            if (entry is null)
            {
                continue;
            }

            var filtered = DecisionTraceDisclosure.ForAudience(entry, context.Audience);
            result.Add(filtered with
            {
                Order = result.Count + 1,
                Mechanism = mechanism,
                Columns = VisibleColumns(filtered.Columns, context)
            });
        }

        return result;
    }

    private Dictionary<DecisionTraceMechanism, IDecisionTraceContributor> Resolve()
    {
        var map = new Dictionary<DecisionTraceMechanism, IDecisionTraceContributor>(Ordered.Length);
        foreach (var contributor in _contributors)
        {
            if (!map.TryAdd(contributor.Mechanism, contributor))
            {
                throw new DecisionTraceUnavailableException(contributor.Mechanism);
            }
        }

        foreach (var mechanism in Ordered)
        {
            if (!map.ContainsKey(mechanism))
            {
                throw new DecisionTraceUnavailableException(mechanism);
            }
        }

        return map;
    }

    private static IReadOnlyList<string>? VisibleColumns(IReadOnlyList<string>? columns, DecisionTraceContext context)
    {
        if (columns is null)
        {
            return null;
        }

        var known = context.Object.Columns.Select(c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return columns
            .Where(c => known.Contains(c)
                && (context.Audience != DecisionTraceAudience.Self
                    || context.Decision.GetEffectiveColumnAccess(c, context.Object) != ColumnAccessLevel.Deny))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .Take(MaxColumns)
            .ToArray();
    }
}
