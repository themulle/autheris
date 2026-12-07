using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

namespace Autheris.Application.Security;

/// <summary>
/// The step-up rule for push channels that cannot answer a challenge (the GraphQL all-tables stream, outbound CDC webhooks): while
/// step-up is enabled, every event of a step-up table is dropped. The table is classified per event, so a table that becomes a step-up
/// table stops emitting with its next event. Fails closed: without an enforcer, or when the classification fails, the event is dropped.
/// </summary>
public static class HitLStepUpStreamFilter
{
    /// <summary>Whether the filter applies. Without options the secure default (enabled) applies.</summary>
    public static bool IsEnabled(GatewayOptions? options) => (options ?? new GatewayOptions()).HitLStepUp.Enabled;

    /// <summary>Returns <c>true</c> when the event of <paramref name="table"/> must not be delivered.</summary>
    public static async ValueTask<bool> IsBlockedAsync(
        IHitLStepUpEnforcer? enforcer,
        TableIdentifier table,
        string? tenantId,
        ILogger? logger,
        CancellationToken ct)
    {
        if (enforcer is null)
        {
            return true;
        }

        try
        {
            return await enforcer.IsTableStepUpRestrictedAsync(table, null, null, tenantId, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Type only: classification failures can carry table or source details.
            logger?.LogWarning("Step-up classification of a streamed table failed ({ErrorType}); the event is dropped (fail-closed).", ex.GetType().Name);
            return true;
        }
    }
}
