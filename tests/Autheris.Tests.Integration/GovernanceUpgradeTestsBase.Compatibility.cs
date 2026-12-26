namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Autheris.Tests.Integration.Persistence.LegacyGovernanceBase;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

public abstract partial class GovernanceUpgradeTestsBase
{
    /// <summary>
    /// A history table of an earlier build has no compatibility column. The run that records the next step adds it first; a run without a
    /// pending step changes nothing, because its login may not hold DDL rights.
    /// </summary>
    [Fact]
    [Trait("Category", "Security")]
    public Task HistoryOfAnEarlierBuild_GetsTheCompatibilityColumnWithTheNextStep() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        (await CountAsync(cs, "SELECT min_compatible_version FROM autheris_schema_migrations WHERE version = 9")).ShouldBe(8);
        await ExecAsync(cs, "ALTER TABLE autheris_schema_migrations DROP COLUMN min_compatible_version");
        await ExecAsync(cs, "ALTER TABLE autheris_schema_migrations DROP COLUMN compatibility_reason");
        var before = await QueryAsync(cs, FingerprintSql);
        var trace = new List<string>();

        await RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace);
        await RunAsync(cs, GovernanceMigrationMode.Verify);

        trace.ShouldBeEmpty();
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before);
        (await ReadPurgeStore(cs).GetNewerSchemaStepsAsync(ProbeVersion - 2)).ShouldHaveSingleItem().Allows(ProbeVersion - 2).ShouldBeFalse("without the columns no older build is compatible");

        await RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep() with { MinCompatibleVersion = ProbeVersion - 1, CompatibilityReason = "adds a column" }]);

        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations WHERE min_compatible_version IS NULL")).ShouldBe(ProbeVersion - 1);
        var step = (await ReadPurgeStore(cs).GetNewerSchemaStepsAsync(ProbeVersion - 1)).ShouldHaveSingleItem();
        (step.Version, step.MinCompatibleVersion, step.Reason, step.Allows(ProbeVersion - 1)).ShouldBe((ProbeVersion, ProbeVersion - 1, "adds a column", true));
        (await ReadPurgeStore(cs).GetNewerSchemaStepsAsync(ProbeVersion - 2)).Select(s => s.Allows(ProbeVersion - 2)).ShouldBe([false, false], "a step without a value requires itself");
    });

    /// <summary>A replica two additive steps behind may serve: both state the version that brought the last rule, not the step before them.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public Task ReplicaTwoAdditiveStepsBehind_MayKeepServing() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        await RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep() with { MinCompatibleVersion = 8 }]);

        (await ReadPurgeStore(cs).GetNewerSchemaStepsAsync(ProbeVersion - 2)).ShouldAllBe(s => s.Allows(ProbeVersion - 2));
        (await ReadPurgeStore(cs).GetNewerSchemaStepsAsync(8)).ShouldAllBe(s => s.Allows(8));
        var rule = (await ReadPurgeStore(cs).GetNewerSchemaStepsAsync(7))[0];
        (rule.Version, rule.Allows(7), rule.Reason is not null).ShouldBe((8, false, true), "0008 brings a rule");
    });

    private MigrationPurgeStore ReadPurgeStore(string connectionString) =>
        new(Engine == "postgresql"
            ? new Autheris.Infrastructure.Persistence.Dialects.PostgreSqlGovernanceDialect(connectionString)
            : new Autheris.Infrastructure.Persistence.Dialects.SqlServerGovernanceDialect(connectionString));
}
