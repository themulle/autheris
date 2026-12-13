using System.ComponentModel;
using System.Data.Common;
using Autheris.Application.Common;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Data;

/// <summary>
/// O7 (docs/plans/rls-subquery-in-strategy.md, OData-Härtung): database errors are classified by provider error numbers,
/// SQLSTATE and IsTransient, not by searching the message text.
/// </summary>
public sealed class DataAccessErrorClassifierTests
{
    /// <summary>Shape of Microsoft.Data.SqlClient.SqlException: an int Number property.</summary>
    private sealed class FakeSqlException(int number, string message = "error") : DbException(message)
    {
        public int Number { get; } = number;
    }

    private sealed class FakePostgresException(string sqlState) : DbException("error")
    {
        public override string? SqlState { get; } = sqlState;
    }

    private sealed class FakeTransientException() : DbException("error")
    {
        public override bool IsTransient => true;
    }

    [Theory]
    [InlineData(-2)]     // SqlClient: Execution Timeout Expired
    public void SqlServerTimeout_IsTimeout(int number)
    {
        DataAccessErrorClassifier.Classify(new FakeSqlException(number)).ShouldBe(DataAccessErrorKind.Timeout);
    }

    [Theory]
    [InlineData(1205)]   // deadlock victim
    [InlineData(4060)]   // cannot open database
    [InlineData(40613)]  // database unavailable
    [InlineData(40501)]  // service busy
    [InlineData(40197)]  // service error processing request
    [InlineData(10928)]  // resource limit
    [InlineData(10929)]
    [InlineData(233)]    // connection broken
    [InlineData(53)]     // network path not found
    [InlineData(2)]      // server not found / cannot open connection
    [InlineData(10061)]  // connection refused
    [InlineData(10051)]  // network unreachable
    [InlineData(10065)]  // no route to host
    [InlineData(11001)]  // host not found
    [InlineData(18456)]  // login failed for user
    [InlineData(18452)]  // login failed (untrusted domain)
    [InlineData(18487)]  // password expired
    [InlineData(18488)]  // password must change
    [InlineData(40615)]  // client IP not allowed
    [InlineData(-1)]     // connection error
    [InlineData(6005)]   // SHUTDOWN is in progress
    [InlineData(6006)]   // server shut down by request
    [InlineData(18451)]  // only administrators may connect (startup, shutdown, single-user)
    [InlineData(121)]    // semaphore timeout (transport)
    public void SqlServerTransientErrors_AreUnavailable(int number)
    {
        DataAccessErrorClassifier.Classify(new FakeSqlException(number)).ShouldBe(DataAccessErrorKind.Unavailable);
    }

    [Theory]
    [InlineData(102)]   // syntax error
    [InlineData(8116)]  // invalid argument type (e.g. format)
    [InlineData(195)]   // unrecognized function name
    [InlineData(245)]   // conversion error
    public void SqlServerStatementErrors_AreStatementRejected(int number)
    {
        DataAccessErrorClassifier.Classify(new FakeSqlException(number, "Incorrect syntax near 'Timeout'")).ShouldBe(DataAccessErrorKind.StatementRejected);
    }

    [Theory]
    [InlineData("42601")] // syntax error
    [InlineData("22P02")] // invalid text representation
    public void PostgresStatementErrors_AreStatementRejected(string sqlState)
    {
        DataAccessErrorClassifier.Classify(new FakePostgresException(sqlState)).ShouldBe(DataAccessErrorKind.StatementRejected);
    }

    [Fact]
    public void PostgresStatementTimeout_IsTimeout()
    {
        DataAccessErrorClassifier.Classify(new FakePostgresException("57014")).ShouldBe(DataAccessErrorKind.Timeout);
    }

    [Theory]
    [InlineData("40P01")] // deadlock
    [InlineData("08006")] // connection failure
    [InlineData("53300")] // too many connections
    [InlineData("57P03")] // cannot connect now
    [InlineData("28000")] // invalid authorization
    [InlineData("28P01")] // invalid password
    public void PostgresTransientStates_AreUnavailable(string sqlState)
    {
        DataAccessErrorClassifier.Classify(new FakePostgresException(sqlState)).ShouldBe(DataAccessErrorKind.Unavailable);
    }

    [Fact]
    public void IsTransient_IsUnavailable()
    {
        DataAccessErrorClassifier.Classify(new FakeTransientException()).ShouldBe(DataAccessErrorKind.Unavailable);
    }

    [Fact]
    public void TimeoutException_AndWin32Timeout_AreTimeout()
    {
        DataAccessErrorClassifier.Classify(new TimeoutException()).ShouldBe(DataAccessErrorKind.Timeout);
        DataAccessErrorClassifier.Classify(new InvalidOperationException("wrapped", new Win32Exception(258))).ShouldBe(DataAccessErrorKind.Timeout);
    }

    [Fact]
    public void ConnectionPoolExhausted_IsUnavailable()
    {
        var ex = new InvalidOperationException(
            "Timeout expired.  The timeout period elapsed prior to obtaining a connection from the pool.  This may have occurred because all pooled connections were in use and max pool size was reached.");

        DataAccessErrorClassifier.Classify(ex).ShouldBe(DataAccessErrorKind.Unavailable);
    }

    [Fact]
    public void NestedTimeout_IsFoundInInnerExceptions()
    {
        var ex = new InvalidOperationException("outer", new AggregateException(new FakeSqlException(-2)));

        DataAccessErrorClassifier.Classify(ex).ShouldBe(DataAccessErrorKind.Timeout);
    }

    [Fact]
    public void UnrelatedException_IsOther()
    {
        DataAccessErrorClassifier.Classify(new InvalidOperationException("Fatal unexpected engine crash")).ShouldBe(DataAccessErrorKind.Other);
    }
}
