namespace Autheris.Application.Governance.Analysis;

using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Dry run of the governed SQL compile for query analysis: the verdict execution would give an ad-hoc statement for the same principal
/// and data source, without a connection, cost admission, quota charge or deny audit.
/// </summary>
public interface ISqlCompileParityCheck
{
    /// <summary>Null when execution would accept the statement; the fixed failure it would answer otherwise. Anything execution answers as a server error (or that cannot be classified) is rethrown, never reported as valid.</summary>
    Task<SqlCompileParityFailure?> CheckAsync(string sql, ClaimsPrincipal principal, string? dataSourceName, CancellationToken ct);

    /// <summary>Runs the governed dry-run check, optionally enforcing read-only SQL, and returns execution index hints when valid.</summary>
    async Task<SqlCompileParityOutcome> CheckWithHintsAsync(
        string sql,
        ClaimsPrincipal principal,
        string? dataSourceName,
        bool readOnlyRequired,
        CancellationToken ct)
    {
        var failure = await CheckAsync(sql, principal, dataSourceName, ct).ConfigureAwait(false);
        return new SqlCompileParityOutcome(failure, Array.Empty<Autheris.Domain.Model.WebSqlIndexHint>());
    }

    /// <summary>The check with the request option <c>maskedAggregates</c>. An implementation that does not know the option fails closed.</summary>
    Task<SqlCompileParityOutcome> CheckWithHintsAsync(
        string sql,
        ClaimsPrincipal principal,
        string? dataSourceName,
        bool readOnlyRequired,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates,
        CancellationToken ct) =>
        maskedAggregates == TrinoSqlEngine.MaskedAggregateMode.Refuse
            ? CheckWithHintsAsync(sql, principal, dataSourceName, readOnlyRequired, ct)
            : throw new NotSupportedException("This compile check cannot judge a statement with maskedAggregates.");
}

/// <summary>Result of a governed dry-run compile check: either a parity refusal or the execution index hints when valid.</summary>
public sealed record SqlCompileParityOutcome(
    SqlCompileParityFailure? Failure,
    IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint> IndexHints);

/// <summary>The refusal of the compile: the stable code and fixed message of execution, plus its position, named subject (function, construct or column) and hint.</summary>
public sealed record SqlCompileParityFailure(
    string Code,
    string Message,
    int? Line,
    int? Column,
    string? SubjectKind,
    string? SubjectName,
    string? Hint);
