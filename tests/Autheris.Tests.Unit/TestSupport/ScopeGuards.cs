namespace Autheris.Tests.Unit.TestSupport;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Domain.Model;

/// <summary>A real scope guard over a fixed per-scope policy, and a way to hold one of its concurrency slots from another flow.</summary>
internal static class ScopeGuards
{
    public static ScopeQueryExecutionGuard With(int? maxConcurrent = null, int? maxRows = null, int? maxDurationSeconds = null)
    {
        var policy = ClientQuotaPolicy.ForTier(ClientTier.Standard) with
        {
            MaxConcurrentQueries = maxConcurrent,
            MaxResultRows = maxRows,
            MaxQueryDurationSeconds = maxDurationSeconds
        };
        return new ScopeQueryExecutionGuard(new Autheris.Tests.Unit.TestDoubles.FixedTierResolver(policy));
    }

    /// <summary>Takes one slot on a separate async flow (no ambient lease leaks into the caller) until the returned handle is disposed.</summary>
    public static async Task<IAsyncDisposable> HoldSlotAsync(IScopeQueryExecutionGuard guard, ClaimsPrincipal user)
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var holder = Task.Run(() => guard.RunAsync(user, null, null, async (_, _) =>
        {
            entered.SetResult();
            await release.Task.ConfigureAwait(false);
            return 0;
        }));
        await entered.Task.ConfigureAwait(false);
        return new Holder(release, holder);
    }

    private sealed class Holder(TaskCompletionSource release, Task holder) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            release.TrySetResult();
            await holder.ConfigureAwait(false);
        }
    }
}
