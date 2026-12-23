namespace Autheris.Application.Sql.Interfaces;

using System;
using System.Collections.Immutable;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;

public interface IFederatedQueryExecutionService
{
    Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct = default) =>
        ExecuteGovernedQueryAsync(request, user, (reader, token) => rowWriter(reader, new GovernedResultInfo(SqlResultColumns.Describe(reader), ImmutableArray<bool>.Empty), token), ct);

    Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Func<DbDataReader, CancellationToken, Task> rowWriter,
        CancellationToken ct = default) =>
        ExecuteGovernedQueryAsync(request, user, (reader, _, token) => rowWriter(reader, token), ct);

    Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        CancellationToken ct = default);

    /// <summary>G-6: plans a cross-source statement without executing it and without returning SQL text.</summary>
    Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        CancellationToken ct = default);

    /// <summary>
    /// Dry run of the federated pipeline scoped to a data source, client parameters, and ingress transport.
    /// </summary>
    Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        System.Collections.Generic.IReadOnlyDictionary<string, object?>? parameters,
        string? transport = SqlTransports.WebSql,
        bool readOnlyRequired = false,
        CancellationToken ct = default) =>
        dataSourceName is null && (parameters is null || parameters.Count == 0)
            ? ValidateAsync(rawSql, user, ct)
            : throw new NotSupportedException("This federated SQL execution service cannot validate a statement for a named data source or parameters.");

    /// <summary>
    /// The dry run with the request option <c>maskedAggregates</c>. The federated path does not support the option and refuses it once every
    /// table is authorized; an implementation that does not know it fails closed.
    /// </summary>
    Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        System.Collections.Generic.IReadOnlyDictionary<string, object?>? parameters,
        string? transport,
        bool readOnlyRequired,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates,
        CancellationToken ct = default) =>
        maskedAggregates == TrinoSqlEngine.MaskedAggregateMode.Refuse
            ? ValidateAsync(rawSql, user, dataSourceName, parameters, transport, readOnlyRequired, ct)
            : throw new NotSupportedException("This federated SQL execution service cannot validate a statement with maskedAggregates.");
}
