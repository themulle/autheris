namespace Autheris.Tests.Integration;

using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Migrations;

/// <summary>Applies the shipped governance base SQL directly (outside the runner, no history row) to a connection; for tests that need the bare base schema.</summary>
internal static class GovernanceBaseSqlApplier
{
    internal static async Task ApplyAsync(DbConnection conn, string engine, CancellationToken ct = default)
    {
        foreach (var batch in GovernanceBaseStep.Batches(GovernanceBaseStep.ReadSql(engine)))
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = batch;
            await cmd.ExecuteNonQueryAsync(ct);
        }
    }
}
