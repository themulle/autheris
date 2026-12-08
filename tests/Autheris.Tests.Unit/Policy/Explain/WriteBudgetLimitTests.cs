namespace Autheris.Tests.Unit.Policy.Explain;

using Autheris.Application.Policy.WriteGrants;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

public sealed class WriteBudgetLimitTests
{
    [Fact]
    public void FromOptions_CopiesConfiguredLimitsAndGrantCap()
    {
        var webSql = new WebSqlOptions { WriteStatementsPerMinute = 7, WriteRowsPerHour = 900, MaxAffectedRows = 50 };

        var limit = WriteBudgetLimit.FromOptions(webSql, 20);

        limit.ShouldBe(new WriteBudgetLimit(7, 900, 20, 50));
        limit.EffectiveStatementMaxRows().ShouldBe(20);
    }

    [Fact]
    public void FromOptions_WithoutGrantCap_UsesConfiguredMaximum()
    {
        var limit = WriteBudgetLimit.FromOptions(new WebSqlOptions { MaxAffectedRows = 50 }, null);

        limit.GrantMaxRowsPerStatement.ShouldBeNull();
        limit.EffectiveStatementMaxRows().ShouldBe(50);
    }
}
