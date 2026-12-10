namespace Autheris.Application.Sql.Services;

using System;
using System.Threading;
using Autheris.Application.DataSources;

public sealed partial class GovernedSqlExecutor
{
    /// <summary>Test seam: overrides the resolved overall statement deadline.</summary>
    internal TimeSpan? StatementDeadlineOverride { get; init; }

    /// <summary>
    /// The overall deadline of a read on <paramref name="dsName"/>: <c>QueryTimeoutSeconds</c> of the data source profile (profile, then
    /// <c>Defaults</c>, then 300 s; capped by <c>Ceilings.QueryTimeoutCeilingSeconds</c>).
    /// </summary>
    internal TimeSpan ResolveStatementDeadline(string? dsName) =>
        StatementDeadlineOverride
        ?? _profiles?.Resolve(dsName).QueryTimeout
        ?? TimeSpan.FromSeconds(HierarchicalDataSourceOptionsResolver.DefaultQueryTimeoutSeconds);

    private CancellationTokenSource StartStatementDeadline(string? dsName, CancellationToken ct)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(ResolveStatementDeadline(dsName));
        return cts;
    }

    /// <summary>
    /// True when the failure follows the statement deadline, not a caller abort. Any failure type counts: a cancelled driver call surfaces
    /// as a provider error (for example "Operation cancelled by user") as often as an <see cref="OperationCanceledException"/>.
    /// </summary>
    private static bool StatementDeadlineExceeded(CancellationTokenSource? deadline, CancellationToken ct) =>
        deadline is { IsCancellationRequested: true } && !ct.IsCancellationRequested;
}
