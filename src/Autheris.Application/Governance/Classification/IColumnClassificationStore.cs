using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

namespace Autheris.Application.Governance.Classification;

/// <summary>Protection part of a column write: both members null clears the column protection row.</summary>
public sealed record ProtectionEdit(ProtectionClass? Class, string? MaskCategory);

/// <summary>
/// One rank-aware column write. <see cref="Source"/> is set by the calling service only, never from request input. <see cref="Scope"/> is
/// <c>*</c> (global) or a tenant id; <see cref="Tenant"/> addresses the protection row and is required whenever <see cref="Protection"/> is set.
/// </summary>
public sealed record ColumnClassificationWrite(
    TenantId? Tenant,
    string Scope,
    string TableColumnId,
    string Source,
    string Actor,
    IReadOnlyList<string>? SetCodes,
    IReadOnlyList<string> AddCodes,
    IReadOnlyList<string> RemoveCodes,
    ProtectionEdit? Protection,
    bool OwnSourceRemovalsOnly,
    bool DryRun,
    DateTimeOffset At);

public enum ColumnWriteOutcome
{
    Applied,
    NoChange,
    SkippedByPrecedence,
    ColumnNotFound
}

/// <summary>The classification codes of the written scope and the column protection row, as stored.</summary>
public sealed record ColumnClassificationState(IReadOnlyList<(string Scope, string Code, string Source)> Codes, ObjectProtection? Protection)
{
    public static ColumnClassificationState Empty { get; } = new([], null);
}

public sealed record ColumnClassificationWriteResult(ColumnWriteOutcome Outcome, ColumnClassificationState Before, ColumnClassificationState After);

/// <summary>
/// One rank-aware table protection write (the table row is <c>column_name = ''</c>). <see cref="Source"/> and <see cref="Actor"/> are set by
/// the calling service only. <see cref="DeclaredClass"/> is the table class the write leaves declared (the requested class or the container
/// default); the store itself reads the column overrides after taking the table lock and clears those that became redundant, so the
/// candidate list never comes from a stale read.
/// </summary>
public sealed record TableProtectionWrite(
    TenantId Tenant,
    Guid TableId,
    ObjectProtection Protection,
    ProtectionClass DeclaredClass,
    string Source,
    string Actor,
    bool OwnSourceRemovalsOnly,
    bool DryRun,
    DateTimeOffset At);

/// <summary>Outcome of a table protection write: the stored table row before the write and the column overrides cleared or kept.</summary>
public sealed record TableProtectionWriteResult(
    ColumnWriteOutcome Outcome,
    ObjectProtection? Before,
    string? BeforeSource,
    IReadOnlyList<string> ClearedColumns,
    IReadOnlyList<string> KeptColumns)
{
    public static TableProtectionWriteResult NotFound { get; } = new(ColumnWriteOutcome.ColumnNotFound, null, null, [], []);
}

/// <summary>
/// The table protection part of one combined dataset settings write. <see cref="Applied"/> runs inside the transaction after the protection
/// statements and before the commit (the required audit entry): a failure there rolls the whole write back.
/// </summary>
public sealed record DatasetProtectionPart(TableProtectionWrite Write, Func<TableProtectionWriteResult, CancellationToken, Task>? Applied = null);

/// <summary>Result of a combined dataset settings and table protection write. <see cref="ProtectionRejected"/> means nothing was written.</summary>
public sealed record DatasetSettingsProtectionResult(DatasetSettingsChange? Settings, TableProtectionWriteResult? Protection, bool ProtectionRejected = false);

/// <summary>
/// The only write path for column classification codes and column protection. The precedence decision (manual over proposal over ingestion)
/// is taken atomically inside the write statements; a skipped write touches no row of either table.
/// </summary>
public interface IColumnClassificationStore
{
    Task<ColumnClassificationWriteResult> ApplyAsync(ColumnClassificationWrite write, CancellationToken ct = default);

    /// <summary>
    /// Writes the table protection row when no higher-ranked source owns it and clears the redundant column overrides the writer outranks.
    /// A missing table returns <see cref="ColumnWriteOutcome.ColumnNotFound"/>.
    /// </summary>
    Task<TableProtectionWriteResult> ApplyTableProtectionAsync(TableProtectionWrite write, CancellationToken ct = default);
}
