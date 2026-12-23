namespace Autheris.Infrastructure.Persistence;

using System;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// A retention purge publishes its checkpoint and then deletes in batches. A scan that started before the checkpoint was visible, or that a
/// delete batch overtook, can report a gap the checkpoint explains. A first failure is therefore not latched: the scan runs once more with
/// the checkpoint and rows read again, and only a failure that repeats is reported as a violation.
/// </summary>
internal static class AuditChainScanRetry
{
    public static async Task<bool> RunAsync(Func<Action<string>, Task<bool>> scan, Action<string> flagViolation, ILogger? logger)
    {
        string? firstFailure = null;
        if (await scan(reason => firstFailure ??= reason).ConfigureAwait(false))
        {
            return true;
        }

        logger?.LogWarning("The audit chain scan reported a failure and is repeated once before it is treated as a violation: {Reason}", firstFailure);
        return await scan(flagViolation).ConfigureAwait(false);
    }
}
