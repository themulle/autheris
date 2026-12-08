namespace Autheris.Application.Policy.Classification;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Domain.Common;
using Microsoft.Extensions.Logging;

/// <summary>
/// Applies one planned ingestion edit through the column classification service as the lowest-ranked automated writer. Only the dbt and
/// OpenMetadata modules (and the tests) see this type; the caller is built here from a constant <c>system:</c> actor.
/// </summary>
internal static class IngestionColumnWriter
{
    /// <summary>Result of one ingestion write: the outcome, or null when the column does not exist or the write was rejected.</summary>
    internal readonly record struct Result(ColumnWriteOutcome? Outcome)
    {
        public bool Applied => Outcome == ColumnWriteOutcome.Applied;

        public bool SkippedByPrecedence => Outcome == ColumnWriteOutcome.SkippedByPrecedence;
    }

    internal static async Task<Result> ApplyAsync(
        IColumnClassificationService service,
        string systemActor,
        TenantId? tenant,
        Guid columnId,
        ColumnClassificationEdit edit,
        bool dryRun,
        string sourceLabel,
        string targetName,
        List<string> warnings,
        ILogger logger,
        CancellationToken ct)
    {
        var caller = ColumnClassificationCaller.Ingestion(systemActor, tenant);
        var result = await service.ApplyAsync(caller, ColumnRef.ById(columnId.ToString()), edit, dryRun, ct).ConfigureAwait(false);
        switch (result.Status)
        {
            case DomainServiceStatus.Ok when result.Value is { } outcome:
                if (outcome.Outcome == ColumnWriteOutcome.SkippedByPrecedence)
                {
                    // The text names the column only; no classification value and no actor reaches the warning.
                    var warning = $"{sourceLabel} '{targetName}': skipped, a manual or proposal classification of the column takes precedence over ingestion.";
                    logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                }

                return new Result(outcome.Outcome);
            case DomainServiceStatus.NotFound:
                logger.LogDebug("{Source} '{Target}': the column is not in the catalog yet; its classification is not written.", sourceLabel, targetName);
                return new Result(null);
            default:
            {
                var warning = $"{sourceLabel} '{targetName}': column classification rejected ({result.ErrorCode ?? result.Status.ToString()}).";
                logger.LogWarning("{Warning}", warning);
                warnings.Add(warning);
                return new Result(null);
            }
        }
    }
}
