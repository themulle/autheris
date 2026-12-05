namespace Autheris.Tests.Unit.Common;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Shouldly;
using Xunit;

public sealed class GitSyncTenantLockTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_SecondAcquireForSameTenant_WaitsUntilFirstReleased_AndRegistryIsReleased()
    {
        var locks = new GitSyncTenantLock();
        var first = await locks.AcquireAsync("acme", CancellationToken.None);
        var secondTask = InFreshFlow(locks, "ACME", CancellationToken.None);

        await Task.Yield();
        secondTask.IsCompleted.ShouldBeFalse();

        await first.DisposeAsync();
        var second = await secondTask.WaitAsync(TimeSpan.FromSeconds(30));
        await second.DisposeAsync();

        locks.TrackedTenantCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_AcquireIsReentrantAlongOneFlow_AndDifferentTenantsDoNotBlock()
    {
        var locks = new GitSyncTenantLock();
        await using (await locks.AcquireAsync("acme", CancellationToken.None))
        {
            await using (await locks.AcquireAsync("acme", CancellationToken.None))
            {
                locks.TrackedTenantCount.ShouldBe(1);
            }

            await using (await locks.AcquireAsync("other", CancellationToken.None))
            {
                locks.TrackedTenantCount.ShouldBe(2);
            }
        }

        locks.TrackedTenantCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_CancelledWaiter_ThrowsAndLeavesNoRegistryEntryBehind()
    {
        var locks = new GitSyncTenantLock();
        var holder = await locks.AcquireAsync("acme", CancellationToken.None);
        using var cts = new CancellationTokenSource();
        var waiter = InFreshFlow(locks, "acme", cts.Token);

        await Task.Yield();
        await cts.CancelAsync();
        await Should.ThrowAsync<OperationCanceledException>(waiter.WaitAsync(TimeSpan.FromSeconds(30)));

        await holder.DisposeAsync();
        locks.TrackedTenantCount.ShouldBe(0);
    }

    // Task.Run would flow the caller's AsyncLocal lease and make the acquisition re-entrant; model an unrelated request instead.
    private static Task<IAsyncDisposable> InFreshFlow(GitSyncTenantLock locks, string tenant, CancellationToken ct)
    {
        using var _ = ExecutionContext.SuppressFlow();
        return Task.Run(async () => await locks.AcquireAsync(tenant, ct));
    }
}
