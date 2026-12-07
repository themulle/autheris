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
/// The only write path for column classification codes and column protection. The precedence decision (manual over proposal over ingestion)
/// is taken atomically inside the write statements; a skipped write touches no row of either table.
/// </summary>
public interface IColumnClassificationStore
{
    Task<ColumnClassificationWriteResult> ApplyAsync(ColumnClassificationWrite write, CancellationToken ct = default);
}
