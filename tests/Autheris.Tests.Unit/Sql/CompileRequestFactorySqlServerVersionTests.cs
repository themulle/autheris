namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>The configured SQL Server version reaches the compile request; it only exists for the SQL Server dialect.</summary>
public sealed class CompileRequestFactorySqlServerVersionTests
{
    private static CompileRequest Create(TargetSqlDialect dialect, string? version)
    {
        var env = new TestCompileEnv(dialect).Table("orders", "tenant_id", "id:int", "tenant_id:varchar");
        var policy = env.Request().Policy with { Dml = DmlGuardOptions.Strict };
        return CompileRequestFactory.Create(policy, dialect, new WebSqlOptions(), isDml: false, 100, new HashSet<string>(), sqlServerVersion: version);
    }

    [Fact]
    public void SqlServer_Unset_Uses2017() =>
        Create(TargetSqlDialect.SqlServer, null).SqlServerVersion.ShouldBe(SqlServerVersion.Sql2017);

    [Theory]
    [InlineData("2017", SqlServerVersion.Sql2017)]
    [InlineData("2019", SqlServerVersion.Sql2019)]
    [InlineData("2022", SqlServerVersion.Sql2022)]
    public void SqlServer_Configured_IsCarried(string configured, SqlServerVersion expected) =>
        Create(TargetSqlDialect.SqlServer, configured).SqlServerVersion.ShouldBe(expected);

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void NonSqlServerDialect_AlwaysSql2017(TargetSqlDialect dialect) =>
        Create(dialect, null).SqlServerVersion.ShouldBe(SqlServerVersion.Sql2017);

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("-1")]
    [InlineData("0")]
    [InlineData("2016")]
    [InlineData("2018")]
    [InlineData("2023")]
    [InlineData("")]
    [InlineData("Sql2022")]
    public void UnknownValue_ThrowsConfigurationException(string configured)
    {
        Should.Throw<SqlCompileConfigurationException>(() => Create(TargetSqlDialect.SqlServer, configured));
        Should.Throw<SqlCompileConfigurationException>(() => CompileRequestFactory.ToSqlServerVersion(configured));
    }
}
