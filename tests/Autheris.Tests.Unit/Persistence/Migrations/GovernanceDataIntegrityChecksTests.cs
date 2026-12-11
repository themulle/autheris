using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

/// <summary>Issue #1794: the <c>--verify-governance</c> data checks, including the drift check of the <c>POLICY_EPOCHS</c> natural-key copy.</summary>
public sealed class GovernanceDataIntegrityChecksTests
{
    [Theory]
    [InlineData("")]
    [InlineData("dbo.")]
    public void Policy_epoch_copy_is_compared_with_the_catalog_row(string prefix)
    {
        var (label, sql) = GovernanceDataIntegrityChecks.Checks(prefix).Single(c => c.Label.StartsWith("POLICY_EPOCHS: natural key", StringComparison.Ordinal));

        label.ShouldBe("POLICY_EPOCHS: natural key differs from TABLES");
        sql.ShouldBe(
            $"SELECT COUNT(*) FROM {prefix}POLICY_EPOCHS c JOIN {prefix}TABLES s ON s.id = c.table_id " +
            "WHERE LOWER(c.domain) <> LOWER(s.source_name) OR LOWER(c.schema_name) <> LOWER(s.schema_name) OR LOWER(c.table_name) <> LOWER(s.table_name)");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Policy_epoch_copy_check_is_read_only_and_counts_only()
    {
        // The checks run on the verify connection: each one is a single counting SELECT, and a finding names the table, never row data.
        foreach (var (label, sql) in GovernanceDataIntegrityChecks.Checks("dbo."))
        {
            sql.ShouldStartWith("SELECT COUNT(*) FROM ");
            sql.ShouldNotContain(";");
            sql.ShouldNotContain("INSERT", Case.Insensitive);
            sql.ShouldNotContain("UPDATE ", Case.Insensitive);
            sql.ShouldNotContain("DELETE", Case.Insensitive);
            label.ShouldNotContain("@");
        }

        GovernanceDataIntegrityChecks.Checks(string.Empty).Count.ShouldBe(GovernanceDataIntegrityChecks.Checks("dbo.").Count);
    }
}
