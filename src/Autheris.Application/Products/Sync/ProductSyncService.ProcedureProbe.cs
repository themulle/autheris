namespace Autheris.Application.Products.Sync;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class ProductSyncService
{
    /// <summary>
    /// Static policy first. Only the sync admits a PostgreSQL write procedure, and only after the catalog probe approves its target. A
    /// missing probe, a probe error and a rejection all fail closed with the generic policy rejection; the probe code goes to the log only.
    /// </summary>
    private async Task RequireProcedureAdmittedAsync(ProcedureDefinition definition, int fileIndex, CancellationToken ct)
    {
        if (_procedureLoader!.CheckPolicy(definition, admitPostgreSqlWrite: true) is not null)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.ProcedurePolicyRejected, fileIndex);
        }

        if (definition is not { Kind: ProcedureKind.Procedure, Mode: ProcedureMode.Write } || !_procedureLoader.IsPostgreSqlSource(definition))
        {
            return;
        }

        string? code;
        if (_procedureTargetProbe is null)
        {
            code = "PG_PROBE_UNAVAILABLE";
        }
        else
        {
            try
            {
                code = await _procedureTargetProbe.CheckWriteTargetAsync(definition, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                code = "PG_PROBE_FAILED";
            }
        }

        if (code is not null)
        {
            _logger?.LogWarning("PostgreSQL write procedure '{Procedure}' rejected by the target probe ({Code}).", definition.Name, code);
            throw new ProductSyncRejectedException(ProductSyncReasons.ProcedurePolicyRejected, fileIndex);
        }
    }
}
