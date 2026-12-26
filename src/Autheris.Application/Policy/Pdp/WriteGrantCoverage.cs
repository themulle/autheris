namespace Autheris.Application.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>The consents of the caller that apply to a write on one table.</summary>
internal sealed record LoadedWriteConsents(
    bool HasUnconditionalDeny,
    IReadOnlyList<Consent> MatchingAllows,
    IReadOnlyList<Consent> DenyRowFilters,
    IReadOnlyList<Consent> AllMatchingDenies);

/// <summary>
/// The write grants of a decision under the coverage rule of reads (<see cref="RowScopeCompiler.WithoutUncoveredAsync"/>): a grant whose row
/// scope needs a column that the table does not have contributes nothing to a write.
/// </summary>
internal static class WriteGrantCoverage
{
    /// <summary>The consents that contribute to the write and the ids of the allow grants that do not cover the table.</summary>
    public static async ValueTask<(LoadedWriteConsents Consents, IReadOnlySet<Guid> Uncovered)> SelectAsync(
        RowScopeCompiler? compiler, LoadedWriteConsents consents, TableAccessQuery query, CancellationToken ct)
    {
        var covering = compiler is null
            ? consents.MatchingAllows
            : await compiler.WithoutUncoveredAsync(consents.MatchingAllows, query, ct).ConfigureAwait(false);
        return (consents with { MatchingAllows = covering }, consents.MatchingAllows.Except(covering).Select(static c => c.Id).ToHashSet());
    }

    public static TableAccessDecision Denied(TableIdentifier table, WriteGrantDecision grants)
    {
        var code = grants.DenyCode ?? "no_write_grant";
        return TableAccessDecision.Denied(table, $"Write access to table '{table.ToQualifiedName()}' is not permitted ({code}).") with
        {
            DenialKind = string.Equals(grants.DenyCode, "no_write_grant", StringComparison.Ordinal) ? TableAccessDenialKind.ConsentMissing : TableAccessDenialKind.Policy,
            Reasons = [new DecisionReason(DecisionStep.DefaultDeny, code, "WriteGrant", null)],
            WriteGrant = new TableWriteDecision(
                grants.RowScope,
                grants.WritableColumns,
                grants.MaxRowsPerStatement,
                grants.GrantIds,
                grants.DenyCode,
                grants.Policy),
            EvaluatedByPdp = true
        };
    }
}
