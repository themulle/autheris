namespace TrinoSqlEngine.Tests;

using System;
using System.Collections.Generic;
using System.Security;
using System.Threading;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Tests.Security;
using Xunit;

/// <summary>
/// Function allowlist and denylist remediation tests (R4-SQ06) of <see cref="SecurityRemediationTests"/>.
/// </summary>
public partial class SecurityRemediationTests
{
    [Fact]
    [Trait("Category", "SqlGate")]
    [Trait("Category", "Security")]
    [RowPolicyGuardOff]
    public void R4_SQ06_AnalyticsQuery_WithPostgreSqlAllowlist_Works()
    {
        var env = Env(TargetSqlDialect.PostgreSql);
        var request = env.Request() with { AllowedFunctions = SqlFunctionAllowlists.PostgreSql };
        const string sql = "SELECT region, count(*), sum(amount), round(avg(amount), 2), coalesce(max(email), 'n/a'), " +
                           "row_number() OVER (ORDER BY region) FROM orders GROUP BY region";

        var compiled = env.Engine.Compile(sql.AsMemory(), request, CancellationToken.None);

        Assert.True(Tenants(compiled) > 0);
        Assert.ThrowsAny<SecurityException>(() =>
            env.Engine.Compile("SELECT md5(email) FROM orders".AsMemory(), env.Request() with { AllowedFunctions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "count" } }, CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "SqlGate")]
    [Trait("Category", "Security")]
    public void R4_SQ06_DenylistBeatsAllowlist()
    {
        var env = Env();
        var request = env.Request() with
        {
            AllowedFunctions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ts_stat", "load_extension", "upper" }
        };

        Assert.ThrowsAny<SecurityException>(() => env.Engine.Compile("SELECT ts_stat('SELECT 1'), id FROM orders".AsMemory(), request, CancellationToken.None));
        Assert.ThrowsAny<SecurityException>(() => env.Engine.Compile("SELECT load_extension('x'), id FROM orders".AsMemory(), request, CancellationToken.None));
        env.Engine.Compile("SELECT upper(status) FROM orders".AsMemory(), request, CancellationToken.None);

        var built = SqlFunctionAllowlists.Build(TargetSqlDialect.PostgreSql, new[] { "md5", " TS_STAT ", "setval", "" });
        Assert.Contains("md5", built);
        Assert.DoesNotContain("ts_stat", built);
        Assert.DoesNotContain("setval", built);
    }
}
