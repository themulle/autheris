namespace Autheris.Application.Procedures.Services;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// Records the outcome of a write that already ran. The call has left the database, so the record is written under its own short bound,
/// not under the caller's token (which may be cancelled), and a failing audit store is logged instead of turning a completed write into an
/// error the caller would retry.
/// </summary>
internal static class ProcedureOutcomeAudit
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static async Task RecordAsync(Func<CancellationToken, Task> audit, ILogger? logger, string procedure, string traceId)
    {
        using var bound = new CancellationTokenSource(Timeout);
        try
        {
            await audit(bound.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger?.LogError("The outcome audit of write procedure '{Procedure}' failed with {ExceptionType} (trace {TraceId}).", procedure, ex.GetType().Name, traceId);
        }
    }
}
