namespace Autheris.Application.Procedures.Interfaces;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Governed result of a stored procedure call (first result set only).</summary>
public sealed record GovernedProcedureResult(
    IReadOnlyList<string> Columns,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows,
    int RowCount,
    bool Truncated,
    long ElapsedMilliseconds,
    [property: System.Text.Json.Serialization.JsonIgnore] bool HasMaskedValues = false,
    [property: System.Text.Json.Serialization.JsonIgnore] IReadOnlyList<Autheris.Application.Sql.SqlResultColumn>? ColumnDescriptions = null,
    [property: System.Text.Json.Serialization.JsonIgnore] IReadOnlySet<string>? MaskedColumns = null,
    [property: System.Text.Json.Serialization.JsonIgnore] IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>? DatasetFacts = null);

public interface IProcedureExecutionService
{
    Task<GovernedProcedureResult> ExecuteAsync(
        string name,
        IReadOnlyDictionary<string, object?>? rawInputs,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default);

    /// <summary>
    /// True if the caller may see the procedure: it is <see cref="ProcedureState.Active"/> and the visibility stage (identity, role
    /// gate, non-empty table set, consent on every table) passes. Any evaluation failure except cancellation yields false.
    /// Shared seam for the list, the OpenAPI document and later callers.
    /// </summary>
    Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default);

    /// <summary>
    /// For a name the caller may not learn about (unknown in the registry, another tenant's, filtered out): runs the visibility stage
    /// against a placeholder that is never visible, so the answer costs what an invisible procedure costs (no existence timing oracle).
    /// Grants nothing, writes no audit or usage row; any evaluation failure except cancellation is swallowed.
    /// </summary>
    Task EvaluateUnknownAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => Task.CompletedTask;
}

/// <summary>
/// Optional extension for <see cref="IProcedureExecutionService"/> implementations that can resolve governed table
/// metadata from an already-loaded caller-visible snapshot without redundant repository round trips.
/// </summary>
internal interface ISnapshotAwareProcedureExecutionService
{
    Task<bool> IsVisibleAsync(
        RegisteredProcedure procedure,
        ClaimsPrincipal user,
        TenantId tenantId,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables,
        CancellationToken ct = default);

    /// <summary><see cref="IProcedureExecutionService.EvaluateUnknownAsync"/> in snapshot mode (no repository read, as for a snapshot hit).</summary>
    Task EvaluateUnknownAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables,
        CancellationToken ct = default);
}

/// <summary>
/// The procedure raised a business error (THROW 50000-59999 or SQLSTATE P0001). Carries the error number or SQLSTATE only; the
/// database message text never leaves the invoker (it may contain data values), the message is fixed.
/// </summary>
public sealed class ProcedureBusinessException : System.Exception
{
    public const string FixedMessage = "The procedure rejected the request.";

    public ProcedureBusinessException(int? errorNumber, string? sqlState, string? traceId = null, string? mappedCode = null, string? mappedMessage = null) : base(FixedMessage)
    {
        MappedCode = mappedCode;
        MappedMessage = mappedMessage;
        ErrorNumber = errorNumber;
        SqlState = sqlState;
        TraceId = traceId;
    }

    public int? ErrorNumber { get; }

    public string? SqlState { get; }

    /// <summary>Operator-declared code of the matching <c>error_codes</c> entry, if any.</summary>
    public string? MappedCode { get; }

    /// <summary>Operator-declared fixed message of the matching entry, if any.</summary>
    public string? MappedMessage { get; }

    /// <summary>Trace id shared with the audit rows of the call (random per request).</summary>
    public string? TraceId { get; }
}

/// <summary>The procedure endpoint exists but is disabled (validation failed or drift detected).</summary>
public sealed class ProcedureUnavailableException : System.Exception
{
    public ProcedureUnavailableException(string message) : base(message)
    {
    }
}
