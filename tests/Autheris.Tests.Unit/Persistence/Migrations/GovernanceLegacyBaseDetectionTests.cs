using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class GovernanceLegacyBaseDetectionTests
{
    private const string NewChecksum = "ab12";

    private static readonly string LegacyChecksum = MigrationStep.ComputeChecksum("postgresql:0001:baseline_governance_schema:v1");

    private static (int Version, string Name, string Checksum) LegacyRow1 => (1, "baseline_governance_schema", LegacyChecksum);

    private static (int Version, string Name, string Checksum) NewRow1 => (1, GovernanceBaseStep.Name, NewChecksum);

    private static GovernanceSchemaDriftException? Detect(params (int Version, string Name, string Checksum)[] rows) =>
        GovernanceBaseStep.DetectLegacyBase(rows, NewChecksum);

    private static (int, string, string)[] LegacyHistoryAt(int max) =>
        [LegacyRow1, .. GovernanceBaseStep.LegacyStepNames.Where(s => s.Version <= max).OrderBy(s => s.Version).Select(s => (s.Version, s.Name, "x"))];

    [Fact]
    public void LegacyBaseName_FailsUnsupportedBase_NamingHighestVersion()
    {
        var ex = Detect(LegacyRow1, (2, "key_and_index_column_direction", "x"), (7, "any", "x"));

        ex.ShouldNotBeNull();
        ex.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        ex.Message.ShouldContain("baseline_governance_schema");
        ex.Message.ShouldContain("0007");
        ex.Message.ShouldContain("governance_base_v3");
        ex.Message.ShouldContain("Recreate the governance database with this build; nothing was executed");
    }

    [Fact]
    public void LegacyChecksumWithForeignName_FailsUnsupportedBase()
    {
        var sqlServerChecksum = MigrationStep.ComputeChecksum("sqlserver:0001:baseline_governance_schema:v1");

        Detect((1, "renamed", LegacyChecksum))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        Detect((1, "renamed", sqlServerChecksum))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
    }

    [Fact]
    public void LegacyAt60_IsRejectedBeforeNewerThanBuildAndAllowNewerSchema()
    {
        // The detection is pure and consults no option: a legacy history at 0060 (newer than this build's catalogue) is rejected as an unsupported base.
        var ex = Detect(LegacyHistoryAt(60));

        ex.ShouldNotBeNull();
        ex.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        ex.Code.ShouldNotBe(GovernanceMigrationCodes.NewerThanBuild);
        ex.Message.ShouldContain("0060");
    }

    [Fact]
    public void Row1Missing_WithHigherVersions_FailsUnsupportedBase()
    {
        Detect((2, "future_step", "x"))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        Detect((2, "future_step", "x"), (3, "another", "x"))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
    }

    [Fact]
    public void NewBaseRow1_WithLegacyStep0002Name_FailsUnsupportedBase()
    {
        // Hybrid forgery: row 1 is the new base but a retired step name is applied.
        Detect(NewRow1, (2, "key_and_index_column_direction", "x"))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        GovernanceBaseStep.LegacyStepNames.ShouldContain((2, "key_and_index_column_direction"));
        GovernanceBaseStep.LegacyStepNames.Count.ShouldBe(59);
    }

    [Fact]
    public void ForeignRow1_FailsClosed()
    {
        Detect((1, "something_else", "zz"), (2, "next", "x"))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        Detect((1, GovernanceBaseStep.Name, "tampered"), (2, "next", "x"))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
    }

    [Fact]
    public void NewBaseRow_PassesDetection()
    {
        Detect().ShouldBeNull();
        Detect(NewRow1).ShouldBeNull();
        Detect(NewRow1, (2, "a_future_step_name", "x")).ShouldBeNull();
    }

    [Fact]
    public void BaseV2History_IsRejectedAsUnsupportedBase()
    {
        // A database of the v2 base fails closed whatever its checksum, alone or with its forward steps (issue #1785).
        foreach (var rows in new[]
        {
            new[] { (1, "governance_base_v2", "any") },
            [(1, "governance_base_v2", "any"), (2, "classification_source_provenance", "x"), (3, "access_profile_assignment_decisions", "x")],
            [(1, "governance_base_v2", NewChecksum)]
        })
        {
            var ex = Detect(rows);
            ex.ShouldNotBeNull();
            ex.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
            ex.Message.ShouldContain("governance_base_v2");
            ex.Message.ShouldContain(GovernanceBaseStep.Name);
        }
    }

    [Fact]
    public void RetiredV2Step_IsRejectedAsUnsupportedBase()
    {
        // Hybrid forgery: row 1 is the v3 base but a forward step of v2 is applied.
        Detect(NewRow1, (2, "classification_source_provenance", "x"))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        Detect(NewRow1, (2, "x", "x"), (3, "access_profile_assignment_decisions", "x"))!.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        GovernanceBaseStep.RetiredV2StepNames.ShouldBe([(2, "classification_source_provenance"), (3, "access_profile_assignment_decisions")], ignoreOrder: true);
        GovernanceBaseStep.Name.ShouldBe("governance_base_v3");
    }

    [Fact]
    public void Message_ContainsNoConnectionDetails_NoInnerException()
    {
        var ex = Detect(LegacyHistoryAt(60))!;

        ex.InnerException.ShouldBeNull();
        foreach (var forbidden in new[] { "Host=", "Server=", "Data Source", "Password", "User Id", "Database=", "Pwd=", "://" })
        {
            ex.Message.ShouldNotContain(forbidden, Case.Insensitive);
        }
    }
}
