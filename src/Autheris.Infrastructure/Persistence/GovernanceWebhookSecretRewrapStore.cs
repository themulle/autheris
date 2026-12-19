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
public sealed class GovernanceWebhookSecretRewrapStore(IGovernanceDbSession session)
{
    private const string ReplacePg = "UPDATE EXTERNAL_WORKFLOW_SYSTEMS SET webhook_secret_protected = @replacement WHERE id = @id AND webhook_secret_protected = @expected;";
    private const string ReplaceSs = "UPDATE dbo.EXTERNAL_WORKFLOW_SYSTEMS SET webhook_secret_protected = @replacement WHERE id = @id AND webhook_secret_protected = @expected;";

    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<bool> ReplaceExternalWorkflowSecretAsync(Guid systemId, string expected, string replacement, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(expected);
        ArgumentException.ThrowIfNullOrEmpty(replacement);

        var sql = _session.Dialect.SelectSql(ReplacePg, ReplaceSs);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@id", systemId.ToString());
        cmd.AddBound("@expected", expected);
        cmd.AddBound("@replacement", replacement);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }
}
