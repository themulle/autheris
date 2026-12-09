namespace Autheris.Application.Policy.Classification;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Public contract the metadata ingestion modules (dbt, OpenMetadata) use to write column classifications. The implementation always
/// writes as the lowest-ranked automated writer and rejects any actor that is not a <c>system:</c> identity.
/// </summary>
public interface IIngestionColumnWriter
{
    /// <summary>True when column classification writes are available.</summary>
    bool CanWriteColumns { get; }

    /// <summary>True when table protection writes are available.</summary>
    bool CanWriteTableProtection { get; }

    /// <summary>
    /// Writes the table protection as the ingestion writer. Throws <see cref="ArgumentException"/> when <paramref name="systemActor"/> is
    /// not a <c>system:</c> identity, and <see cref="InvalidOperationException"/> when <see cref="CanWriteTableProtection"/> is false.
    /// </summary>
    Task<DomainServiceResult<ProtectionWriteOutcome>> SetTableProtectionAsync(
        string systemActor,
        TenantId tenant,
        string datasetId,
        ProtectionClass? requestedClass,
        string? requestedMaskCategory,
        bool dryRun,
        CancellationToken ct);

    /// <summary>
    /// Applies one planned ingestion edit. Throws <see cref="ArgumentException"/> when <paramref name="systemActor"/> is not a
    /// <c>system:</c> identity.
    /// </summary>
    Task<IngestionColumnWriteResult> ApplyAsync(
        string systemActor,
        TenantId? tenant,
        Guid columnId,
        ColumnClassificationEdit edit,
        bool dryRun,
        string sourceLabel,
        string targetName,
        List<string> warnings,
        CancellationToken ct);
}

/// <summary>Result of one ingestion write: the outcome, or null when the column does not exist or the write was rejected.</summary>
public readonly record struct IngestionColumnWriteResult(ColumnWriteOutcome? Outcome)
{
    public bool Applied => Outcome == ColumnWriteOutcome.Applied;

    public bool SkippedByPrecedence => Outcome == ColumnWriteOutcome.SkippedByPrecedence;
}
