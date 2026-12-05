namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;

/// <summary><c>SHOW FUNCTIONS</c> answers from the function reference and never reaches a data source.</summary>
public sealed partial class GovernedSqlExecutionService
{
    // Without the service, or with WebSQL disabled, nothing is intercepted: the statement reaches the pipeline and is refused there
    // exactly like any other (syntax error, endpoint disabled).
    private bool IsShowFunctionsRequest(GovernedSqlQueryRequest request) =>
        _functionReference is not null && _gatewayOptions.Value.WebSql?.Enabled == true && TrinoMetadataQueryHandler.IsShowFunctions(request.Sql);

    private Task<GovernedSqlResult> ShowFunctionsBufferedAsync(
        GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct)
    {
        var rowLimit = request.RowLimit is { } limit ? (int?)Math.Min(int.MaxValue, limit.Effective(null)) : null;
        return _functionReference!.Value.ShowAsync(request.Sql, user, tenantId, rowLimit, ct);
    }

    private async Task StreamShowFunctionsAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct)
    {
        var result = await ShowFunctionsBufferedAsync(request, user, tenantId, ct).ConfigureAwait(false);
        using var table = new DataTable();
        foreach (var column in result.Columns)
        {
            table.Columns.Add(column, column == "Deterministic" ? typeof(bool) : typeof(string));
        }

        foreach (var row in result.Rows)
        {
            table.Rows.Add(result.Columns.Select(c => row[c] ?? DBNull.Value).ToArray());
        }

        using var reader = table.CreateDataReader();
        var described = SqlResultColumns.Describe(reader);
        var masks = ImmutableArray.CreateRange(Enumerable.Repeat(false, described.Count));
        await rowWriter(reader, new GovernedResultInfo(described, masks), ct).ConfigureAwait(false);
    }
}
