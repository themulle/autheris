using System.Collections.Immutable;
using System.Data.Common;
using System.Security.Claims;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;

namespace Autheris.Tests.Common.Fakes;

/// <summary>
/// Configurable <see cref="IGovernedSqlExecutionService"/> test double for unit tests.
/// </summary>
public sealed class StubGovernedSqlExecutionService : IGovernedSqlExecutionService
{
    public Func<GovernedSqlQueryRequest, ClaimsPrincipal, Func<DbDataReader, CancellationToken, Task>, CancellationToken, Task>? OnStream { get; init; }
    public Func<GovernedSqlQueryRequest, ClaimsPrincipal, CancellationToken, Task<GovernedSqlResult>>? OnBuffered { get; init; }
    public Func<string, ClaimsPrincipal, CancellationToken, Task>? OnValidate { get; init; }

    /// <summary>Whether streamed results report that the database already applied the column masks.</summary>
    public bool InDbColumnMaskingExecuted { get; init; } = true;

    public static readonly StubGovernedSqlExecutionService Empty = new();

    private readonly List<GovernedSqlQueryRequest> _requests = [];

    public IReadOnlyList<GovernedSqlQueryRequest> Requests => _requests;

    public Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct = default)
    {
        if (OnStream is null && OnBuffered is not null)
        {
            return ExecuteBufferedAsStreamAsync(request, user, rowWriter, ct);
        }

        return ExecuteGovernedQueryAsync(
            request,
            user,
            (reader, token) => rowWriter(reader, new GovernedResultInfo(SqlResultColumns.Describe(reader), ImmutableArray<bool>.Empty, InDbColumnMaskingExecuted: InDbColumnMaskingExecuted), token),
            ct);
    }

    private async Task ExecuteBufferedAsStreamAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct)
    {
        _requests.Add(request);
        var result = await OnBuffered!(request, user, ct).ConfigureAwait(false);
        var rows = new object?[result.Rows.Count][];
        for (int r = 0; r < result.Rows.Count; r++)
        {
            var values = new object?[result.Columns.Count];
            for (int c = 0; c < result.Columns.Count; c++)
            {
                values[c] = result.Rows[r].TryGetValue(result.Columns[c], out var v) ? v : null;
            }

            rows[r] = values;
        }

        var columns = result.Columns.Select(static name => new SqlResultColumn(name, typeof(object))).ToArray();
        await using var reader = new StubDbDataReader(result.Columns, rows);
        await rowWriter(reader, new GovernedResultInfo(columns, ImmutableArray<bool>.Empty), ct).ConfigureAwait(false);
    }

    public async Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Func<DbDataReader, CancellationToken, Task> rowWriter,
        CancellationToken ct = default)
    {
        _requests.Add(request);
        if (OnStream is not null)
        {
            request.OnResultInfo?.Invoke(new GovernedResultInfo([], ImmutableArray<bool>.Empty, InDbColumnMaskingExecuted: InDbColumnMaskingExecuted));
            await OnStream(request, user, rowWriter, ct).ConfigureAwait(false);
            return;
        }

        if (OnBuffered is not null)
        {
            var result = await OnBuffered(request, user, ct).ConfigureAwait(false);
            var rows = new object?[result.Rows.Count][];
            for (int r = 0; r < result.Rows.Count; r++)
            {
                var values = new object?[result.Columns.Count];
                for (int c = 0; c < result.Columns.Count; c++)
                {
                    values[c] = result.Rows[r].TryGetValue(result.Columns[c], out var v) ? v : null;
                }

                rows[r] = values;
            }

            await using var reader = new StubDbDataReader(result.Columns, rows);
            await rowWriter(reader, ct).ConfigureAwait(false);
        }
    }

    public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        CancellationToken ct = default)
    {
        _requests.Add(request);
        return OnBuffered is not null
            ? OnBuffered(request, user, ct)
            : Task.FromResult(new GovernedSqlResult(request.Sql, [], [], 0, 0));
    }

    public Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        CancellationToken ct = default)
        => OnValidate is not null
            ? OnValidate(rawSql, user, ct)
            : Task.CompletedTask;
}
