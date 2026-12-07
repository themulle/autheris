using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Persistence;

[Trait("Category", "Security")]
public sealed class OldSchemaNodeReadinessTests
{
    [Fact]
    public async Task Older_node_fails_readiness()
    {
        await using var pgDb = await PostgreSqlTestDatabase.CreateAsync();
        if (!pgDb.IsAvailable) return;

        await GovernanceSchemaTestSupport.RunPostgreSqlAsync(pgDb.ConnectionString, Domain.Options.GovernanceMigrationMode.Apply);

        var dialect = new PostgreSqlGovernanceDialect(pgDb.ConnectionString);
        var purgeStore = new MigrationPurgeStore(dialect);
        var currentBinaryMax = GovernanceSchemaVersionReadinessCheck.ResolveHighestKnownVersion(dialect);
        var baseMax = await purgeStore.GetAppliedSchemaMaxVersionAsync(CancellationToken.None);
        baseMax.ShouldBe(currentBinaryMax, "a freshly migrated database sits exactly at the version this build knows");

        // A newer node applied one step beyond what this build knows: the database is now ahead of this (older) binary.
        var newerVersion = currentBinaryMax + 1;
        await using (var conn = new Npgsql.NpgsqlConnection(pgDb.ConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO autheris_schema_migrations (version, name, checksum, applied_at, applied_by) VALUES ("
                + newerVersion + ", 'newer_node_step', 'x', 'x', 'x')";
            await cmd.ExecuteNonQueryAsync();
        }

        var appliedMax = await purgeStore.GetAppliedSchemaMaxVersionAsync(CancellationToken.None);
        appliedMax.ShouldBe(newerVersion);

        var olderBinaryCheck = new GovernanceSchemaVersionReadinessCheck(
            purgeStore.GetAppliedSchemaMaxVersionAsync,
            highestKnownVersion: currentBinaryMax,
            NullLogger<GovernanceSchemaVersionReadinessCheck>.Instance);

        var staleReport = await olderBinaryCheck.EvaluateAsync(CancellationToken.None);
        staleReport.IsHealthy.ShouldBeFalse();
        staleReport.Name.ShouldBe(GovernanceSchemaVersionReadinessCheck.ComponentName);

        var currentBinaryCheck = new GovernanceSchemaVersionReadinessCheck(
            purgeStore.GetAppliedSchemaMaxVersionAsync,
            highestKnownVersion: appliedMax,
            NullLogger<GovernanceSchemaVersionReadinessCheck>.Instance);
        var currentReport = await currentBinaryCheck.EvaluateAsync(CancellationToken.None);
        currentReport.IsHealthy.ShouldBeTrue();
    }
}
