namespace Autheris.Application.Procedures.Interfaces;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// Sync-time catalog check of a write procedure target. It runs on every product sync and re-sync, not per call.
/// </summary>
public interface IProcedureTargetProbe
{
    /// <summary>
    /// Returns null when the target is admitted or the check does not apply (a source that is not PostgreSQL); otherwise a fixed
    /// failure code that is meant for the log only. Fails closed: any error while probing yields a failure code.
    /// </summary>
    Task<string?> CheckWriteTargetAsync(ProcedureDefinition definition, CancellationToken ct);
}
