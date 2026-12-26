namespace Autheris.Tests.Common;

using System.Diagnostics;

/// <summary>
/// A wall-clock limit that a busy machine cannot break: the work runs again while it is above the limit, up to a number of attempts. Other load
/// makes some runs slow; an algorithm that does not scale makes every run slow, and the check still fails. The work must be repeatable.
/// </summary>
public static class WallClockLimit
{
    private const int DefaultAttempts = 10;

    public static void ShouldHoldFor(TimeSpan limit, Action work, int attempts = DefaultAttempts)
    {
        ArgumentNullException.ThrowIfNull(work);
        ShouldHoldForAsync(
            limit,
            () =>
            {
                work();
                return Task.CompletedTask;
            },
            attempts).GetAwaiter().GetResult();
    }

    public static async Task ShouldHoldForAsync(TimeSpan limit, Func<Task> work, int attempts = DefaultAttempts)
    {
        ArgumentNullException.ThrowIfNull(work);
        var best = TimeSpan.MaxValue;
        for (var i = 0; i < attempts && best >= limit; i++)
        {
            var watch = Stopwatch.StartNew();
            await work().ConfigureAwait(false);
            best = watch.Elapsed < best ? watch.Elapsed : best;
        }

        if (best >= limit)
        {
            throw new TimeoutException($"The fastest of {attempts} runs took {best}, the limit is {limit}.");
        }
    }
}
