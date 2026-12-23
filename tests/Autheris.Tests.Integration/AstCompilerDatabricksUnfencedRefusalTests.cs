using Autheris.Tests.Common;

namespace Autheris.Tests.Integration;

using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>
/// Databricks SELECT runs without an evaluation fence, so a user expression may only be one that cannot raise depending on row data:
/// the forms that could raise only for some rows are refused at compile time, before any statement reaches Spark.
/// </summary>
[Trait("Category", "Security")]
public sealed class AstCompilerDatabricksUnfencedRefusalTests
{
    private readonly FastSqlEngine _engine = new();

    [Theory]
    [InlineData("SELECT id FROM orders WHERE id = 5 AND CASE WHEN amount > 45 THEN substr(email, 5000000000) = 'x' ELSE FALSE END")]
    [InlineData("SELECT id FROM orders WHERE id = 5 AND CASE WHEN amount > 45 THEN substr(email, 1, 5000000000) = 'x' ELSE FALSE END")]
    [InlineData("SELECT id FROM orders WHERE id = 5 AND CASE WHEN amount > 45 THEN email LIKE 'c!' ESCAPE '!' ELSE FALSE END")]
    [InlineData("SELECT id FROM orders WHERE id = 5 AND CASE WHEN amount > 45 THEN email LIKE 'c!a' ESCAPE '!' ELSE FALSE END")]
    [InlineData("SELECT id FROM orders WHERE id = 5 AND CASE WHEN amount > 45 THEN email LIKE __param_p ESCAPE '!' ELSE FALSE END")]
    public void FormsThatRaiseOnlyForSomeRows_AreRefusedBeforeSpark(string sql)
    {
        Should.Throw<System.Security.SecurityException>(() => _engine.Compile(sql.AsMemory(), AstCompilerDatabricksSparkUnfencedGuardTests.Request(), System.Threading.CancellationToken.None));
    }
}
