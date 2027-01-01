namespace Autheris.Infrastructure.Persistence.Catalog;

using System;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>The stored form of the mask of an undecided column (<see cref="MaskingRule.ForUndecidedColumn"/>).</summary>
internal static class UndecidedColumnMask
{
    /// <summary>The parameters such a row is written with; only the catalog upsert writes it, so the text is exact.</summary>
    internal static readonly string StoredParams = MaskingRuleOverrideMapper.FromRule(MaskingRule.ForUndecidedColumn()).ParamsJson!;

    private static readonly string DecidedParams =
        MaskingRuleOverrideMapper.FromRule(MaskingRule.ForUndecidedColumn() with { AwaitingDecision = false }).ParamsJson!;

    private const string DecideSql = @"UPDATE COLUMN_MASK_OVERRIDES
SET params_json = @decided, updated_by = @by, updated_at = @at
WHERE table_column_id = @colId AND scope = '*' AND code IS NULL AND params_json = @undecided";

    /// <summary>
    /// A steward or an approved proposal classified the column: that is the decision. The mask stays as an ordinary one, which grants and
    /// unmask grants lift by the normal rules.
    /// </summary>
    internal static async Task DecideAsync(DbConnection conn, DbTransaction tx, string tableColumnId, string actor, DateTimeOffset at, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = DecideSql;
        cmd.AddBound("@decided", DecidedParams);
        cmd.AddBound("@by", actor);
        cmd.AddBound("@at", at, System.Data.DbType.DateTimeOffset);
        cmd.AddBound("@colId", tableColumnId);
        cmd.AddBound("@undecided", StoredParams);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
