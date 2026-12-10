namespace Autheris.Application.Governance.Writes;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;

/// <summary>
/// Bounds the work that runs inside an open source write transaction before its commit (write budget and the required outcome audit).
/// The source rows stay exclusively locked until the commit, so a slow governance database or audit writer must never hold them: on expiry
/// the work is cancelled and <see cref="AuditUnavailableException"/> is thrown, which makes the caller roll the transaction back (no write
/// without audit). A cancellation of <paramref name="ct"/> itself stays a cancellation.
/// </summary>
public static class PreCommitDeadline
{
    /// <summary>
    /// Fixed bound for the pre-commit phase of a write and for the wait on the process-wide audit append lock: 15 s, the default governance
    /// command timeout, so a write waits for at most one slow append instead of a queue of them.
    /// </summary>
    public static readonly TimeSpan Default = TimeSpan.FromSeconds(15);

    public static async Task RunAsync(TimeSpan timeout, Func<CancellationToken, Task> work, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(work);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        try
        {
            await work(deadline.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (deadline.IsCancellationRequested && !ct.IsCancellationRequested && ex is not AuditUnavailableException)
        {
            throw new AuditUnavailableException("The pre-commit audit did not complete in time; the write was rolled back (fail-closed).", ex);
        }
    }
}
