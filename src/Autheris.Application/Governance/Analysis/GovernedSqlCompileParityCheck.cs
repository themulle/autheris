namespace Autheris.Application.Governance.Analysis;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// <see cref="ISqlCompileParityCheck"/> over <see cref="IGovernedSqlExecutionService.ValidateAsync(string, ClaimsPrincipal, string?, CancellationToken)"/>.
/// The error is mapped with the mapper every execution surface uses, so code, fixed message, position, subject and hint are the ones execution answers.
/// </summary>
public sealed class GovernedSqlCompileParityCheck(IGovernedSqlExecutionService execution) : ISqlCompileParityCheck
{
    public async Task<SqlCompileParityFailure?> CheckAsync(string sql, ClaimsPrincipal principal, string? dataSourceName, CancellationToken ct)
    {
        var outcome = await CheckWithHintsAsync(sql, principal, dataSourceName, readOnlyRequired: false, ct).ConfigureAwait(false);
        return outcome.Failure;
    }

    public Task<SqlCompileParityOutcome> CheckWithHintsAsync(
        string sql,
        ClaimsPrincipal principal,
        string? dataSourceName,
        bool readOnlyRequired,
        CancellationToken ct) =>
        CheckWithHintsAsync(sql, principal, dataSourceName, readOnlyRequired, MaskedAggregateMode.Refuse, ct);

    public async Task<SqlCompileParityOutcome> CheckWithHintsAsync(
        string sql,
        ClaimsPrincipal principal,
        string? dataSourceName,
        bool readOnlyRequired,
        MaskedAggregateMode maskedAggregates,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(principal);

        try
        {
            var hints = maskedAggregates == MaskedAggregateMode.Refuse
                ? await execution.ValidateWithHintsAsync(sql, principal, dataSourceName, readOnlyRequired, ct).ConfigureAwait(false)
                : await execution.ValidateWithHintsAsync(sql, principal, dataSourceName, maskedAggregates, readOnlyRequired, ct).ConfigureAwait(false);
            return new SqlCompileParityOutcome(null, hints);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (TryDescribe(ex, out var failure))
        {
            return new SqlCompileParityOutcome(failure, Array.Empty<Autheris.Domain.Model.WebSqlIndexHint>());
        }
    }

    private static bool TryDescribe(Exception ex, out SqlCompileParityFailure? failure)
    {
        failure = null;
        var classified = SqlFailureClassifier.Classify(ex);
        if (classified.Kind is not (SqlFailureKind.InvalidQuery or SqlFailureKind.PolicyDenied or SqlFailureKind.NotSupported))
        {
            return false;   // throttling, timeouts, cancellation and server errors are the analysis' own failure, never "valid"
        }

        if (SqlCompilerErrorMapper.TryMap(ex, out var mapped))
        {
            // A policy denial carries no name, position or hint: hidden objects stay indistinguishable from missing ones.
            failure = string.Equals(mapped.Code, GovernedSqlErrorCodes.PolicyDenied, StringComparison.Ordinal)
                ? new SqlCompileParityFailure(mapped.Code, mapped.Title, null, null, null, null, null)
                : new SqlCompileParityFailure(mapped.Code, mapped.Title, mapped.Line, mapped.Column, mapped.Subject?.Kind, mapped.Subject?.Name, mapped.Hint);
            return true;
        }

        var code = classified.Code ?? classified.Kind switch
        {
            SqlFailureKind.PolicyDenied => "ACCESS_DENIED",
            SqlFailureKind.NotSupported => "NOT_IMPLEMENTED",
            _ => "BAD_REQUEST"
        };
        failure = new SqlCompileParityFailure(code, classified.FixedMessage, classified.Line, classified.Column, null, null, null);
        return true;
    }
}
