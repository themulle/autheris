using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using TrinoSqlEngine.Ast.Emit;

namespace Autheris.Application.Olap;

public sealed record OlapTableSource(
    TableIdentifier Table,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> GovernedRows,
    TableMetadata Metadata,
    string? StagingTableName = null,
    IReadOnlySet<string>? MaskedColumns = null);

public sealed record OlapQueryRequest(
    string Sql,
    IReadOnlyList<OlapTableSource> Sources,
    int? Limit = null,
    IReadOnlyList<BoundParameter>? Parameters = null,
    bool CrossSource = false,
    bool AllowNonEquiJoins = false,
    CompiledSql? Compiled = null,
    IReadOnlyDictionary<string, object?>? ClientValues = null);

/// <param name="Truncated">true when the row limit (request limit or DuckDbOlap:MaxResultRows) stopped the read while more rows existed.</param>
public sealed record OlapQueryResult(
    IReadOnlyList<string> Columns,
    IReadOnlyList<IReadOnlyList<object?>> Rows,
    int TotalRowCount,
    TimeSpan ExecutionDuration,
    bool Truncated = false);

public sealed record GeneratedOlapQuery(
    string Sql,
    IReadOnlyList<BoundParameter>? Parameters = null,
    CompiledSql? Compiled = null,
    IReadOnlyDictionary<string, object?>? ClientValues = null);

public interface IDuckDbOlapEngine : IDisposable
{
    Task<OlapQueryResult> ExecuteOlapQueryAsync(
        OlapQueryRequest request,
        CancellationToken ct = default);

    Task<OlapQueryResult> ExecuteGeneratedAsync(
        GeneratedOlapQuery query,
        IReadOnlyList<OlapTableSource> sources,
        int? limit = null,
        CancellationToken ct = default);
}
