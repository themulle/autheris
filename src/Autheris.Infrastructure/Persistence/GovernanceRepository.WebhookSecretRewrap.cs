namespace Autheris.Infrastructure.Persistence;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Compare-and-set replacement of protected external workflow system secrets. Used to re-wrap values protected before
/// the single-domain conversion; the row version of an external workflow system is left unchanged, so a concurrent admin
/// edit never fails because of a re-wrap.
/// </summary>
public partial class GovernanceRepository
{
    public async Task<bool> ReplaceExternalWorkflowSecretAsync(Guid systemId, string expected, string replacement, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(expected);
        ArgumentException.ThrowIfNullOrEmpty(replacement);

        var sql = _dialect is PostgreSqlGovernanceDialect
            ? "UPDATE EXTERNAL_WORKFLOW_SYSTEMS SET webhook_secret_protected = @replacement WHERE id = @id AND webhook_secret_protected = @expected;"
            : "UPDATE dbo.EXTERNAL_WORKFLOW_SYSTEMS SET webhook_secret_protected = @replacement WHERE id = @id AND webhook_secret_protected = @expected;";
        return await ExecuteCompareAndSetAsync(sql, systemId.ToString(), expected, replacement, ct).ConfigureAwait(false);
    }

    private async Task<bool> ExecuteCompareAndSetAsync(string sql, string id, string expected, string replacement, CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.AddBound("@id", id);
        cmd.AddBound("@expected", expected);
        cmd.AddBound("@replacement", replacement);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }
}
