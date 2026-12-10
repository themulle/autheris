namespace Autheris.Tests.Unit.Governance;

using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

/// <summary>Issue #1787: SQL Server Apply and Verify require a _CI_AS database collation and the dbo default schema (fail closed).</summary>
public sealed class SqlServerDatabaseRequirementsTests
{
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Latin1_General_100_CS_AS")]
    [InlineData("SQL_Latin1_General_CP1_CI_AI")]
    [InlineData("Latin1_General_BIN2")]
    [InlineData("")]
    [InlineData(null)]
    public void AccentInsensitiveOrCaseSensitiveCollation_IsRejected(string? collation)
    {
        var violation = SqlServerDatabaseRequirements.Check(collation, "dbo").ShouldNotBeNull();

        violation.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedCollation);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("app")]
    [InlineData("")]
    [InlineData(null)]
    public void NonDboDefaultSchema_IsRejected(string? schema)
    {
        var violation = SqlServerDatabaseRequirements.Check("SQL_Latin1_General_CP1_CI_AS", schema).ShouldNotBeNull();

        violation.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedDefaultSchema);
    }

    [Theory]
    [InlineData("SQL_Latin1_General_CP1_CI_AS")]
    [InlineData("Latin1_General_100_CI_AS_SC_UTF8")]
    [InlineData("Latin1_General_CI_AS_KS_WS")]
    public void CaseInsensitiveAccentSensitiveCollation_WithDbo_IsAccepted(string collation) =>
        SqlServerDatabaseRequirements.Check(collation, "dbo").ShouldBeNull();
}
