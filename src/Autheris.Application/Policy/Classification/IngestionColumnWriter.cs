namespace Autheris.Application.Policy.Classification;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

/// <summary>
/// Applies one planned ingestion edit through the column classification service as the lowest-ranked automated writer. The modules only
/// see <see cref="IIngestionColumnWriter"/>; the caller is built here from a <c>system:</c> actor and never from request data.
/// </summary>
internal sealed class IngestionColumnWriter(
    ILogger<IngestionColumnWriter> logger,
    IColumnClassificationService? service = null,
    GovernanceDomainService? domainService = null) : IIngestionColumnWriter
{
    public bool CanWriteColumns => service is not null;

    public bool CanWriteTableProtection => domainService is not null;

    public Task<DomainServiceResult<ProtectionWriteOutcome>> SetTableProtectionAsync(
        string systemActor,
        TenantId tenant,
        string datasetId,
        ProtectionClass? requestedClass,
        string? requestedMaskCategory,
        bool dryRun,
        CancellationToken ct)
    {
        if (domainService is null)
        {
            throw new InvalidOperationException("Table protection writes are not available.");
        }

        var caller = ColumnClassificationCaller.Ingestion(systemActor, tenant);
        return domainService.SetTableProtectionAsync(caller, tenant, datasetId, requestedClass, requestedMaskCategory, dryRun, ct);
    }

    /// <summary>Test seam: a writer over the given services with a no-op logger, or null when there is none.</summary>
    internal static IIngestionColumnWriter? Over(IColumnClassificationService? service, GovernanceDomainService? domainService = null) =>
        service is null && domainService is null ? null : new IngestionColumnWriter(Microsoft.Extensions.Logging.Abstractions.NullLogger<IngestionColumnWriter>.Instance, service, domainService);

    public async Task<IngestionColumnWriteResult> ApplyAsync(
        string systemActor,
        TenantId? tenant,
        Guid columnId,
        ColumnClassificationEdit edit,
        bool dryRun,
        string sourceLabel,
        string targetName,
        List<string> warnings,
        CancellationToken ct)
    {
        if (service is null)
        {
            throw new InvalidOperationException("Column classification writes are not available.");
        }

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

                return new IngestionColumnWriteResult(outcome.Outcome);
            case DomainServiceStatus.NotFound:
                logger.LogDebug("{Source} '{Target}': the column is not in the catalog yet; its classification is not written.", sourceLabel, targetName);
                return new IngestionColumnWriteResult(null);
            default:
            {
                var warning = $"{sourceLabel} '{targetName}': column classification rejected ({result.ErrorCode ?? result.Status.ToString()}).";
                logger.LogWarning("{Warning}", warning);
                warnings.Add(warning);
                return new IngestionColumnWriteResult(null);
            }
        }
    }
}
