namespace Autheris.Tests.Unit.Security;

using System.Data.Common;
using System.Reflection;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1873: only credential errors open the SQL Server login breaker. Server, database and transport states (shutdown 6005/6006,
/// startup 18451, failover 40613, broken connection 233, severity 20+) never block the data source, also when the server adds
/// "Login failed for user" to them.
/// </summary>
[Trait("Category", "Security")]
public sealed class SqlLoginBreakerCredentialClassificationSecurityTests
{
    private sealed class FakeSqlException(int number, byte state, byte cls, string message) : DbException(message)
    {
        public int Number { get; } = number;
        public byte State { get; } = state;
        public byte Class { get; } = cls;
    }

    private static DataSourceConnectionOptions IntegratedOptions(int cooldown = 3600) => new()
    {
        Provider = "SqlServer",
        ConnectionString = "Server=10.160.2.94,1433;Database=Reporting;Integrated Security=true;Encrypt=True;",
        LoginFailureCooldownSeconds = cooldown,
        WindowsAuth = new SqlServerWindowsAuthOptions { Mode = SqlServerWindowsAuthMode.Ntlm, Domain = "CORP", Username = "svc-autheris" }
    };

    /// <summary>Opens through the same path as the factory: classify, then record.</summary>
    private static bool ClassifyAndRecord(SqlLoginCircuitBreaker breaker, Exception openFailure)
    {
        var options = IntegratedOptions();
        return breaker.RecordFailure(options, SqlServerWindowsAuthConfigurator.ClassifyOpenException(openFailure, options));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void T_SEC_1873_Error18456_StillOpensBreaker()
    {
        var breaker = new SqlLoginCircuitBreaker(new FakeTimeProvider());

        ClassifyAndRecord(breaker, new FakeSqlException(18456, 8, 14, "Login failed for user 'CORP\\svc-autheris'.")).ShouldBeTrue();

        var blocked = Should.Throw<SqlSourceLoginBlockedException>(() => breaker.ThrowIfOpen(IntegratedOptions()));
        blocked.Message.ShouldContain("SqlNumber=18456");
        blocked.Message.ShouldNotContain("svc-autheris");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void T_SEC_1873_RawSqlException18456_StillOpensBreaker_ForSqlAuthentication()
    {
        var failure = CreateSqlException((18456, 14, "Login failed for user 'app'."));
        failure.Number.ShouldBe(18456);
        failure.Errors.Count.ShouldBe(1);

        SqlLoginCircuitBreaker.IsLoginFailure(failure, out string reason).ShouldBeTrue();
        reason.ShouldBe("SqlNumber=18456");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(6005, 14)]   // SHUTDOWN is in progress
    [InlineData(6006, 16)]   // server shut down by request
    [InlineData(233, 16)]    // no process is on the other end of the pipe
    [InlineData(40613, 17)]  // database is not currently available (failover)
    [InlineData(4060, 11)]   // cannot open database requested by the login (authenticated already)
    [InlineData(18451, 14)]  // only administrators may connect at this time (startup, shutdown, single-user)
    [InlineData(10054, 20)]  // connection reset
    [InlineData(0, 20)]      // any fatal severity class
    public void T_SEC_1873_ServerUnavailableErrors_DoNotOpenBreaker(int number, byte errorClass)
    {
        var breaker = new SqlLoginCircuitBreaker(new FakeTimeProvider());
        var failure = new FakeSqlException(number, 1, errorClass, "SHUTDOWN is in progress. Login failed for user 'CORP\\svc-autheris'.");

        var classified = SqlServerWindowsAuthConfigurator.ClassifyOpenException(failure, IntegratedOptions());

        classified.ShouldBeSameAs(failure, "a server state is no rejected login");
        ClassifyAndRecord(breaker, failure).ShouldBeFalse();
        Should.NotThrow(() => breaker.ThrowIfOpen(IntegratedOptions()));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void T_SEC_1873_ShutdownAccompaniedByLoginFailedEntry_DoesNotOpenBreaker()
    {
        var failure = CreateSqlException((6005, 14, "SHUTDOWN is in progress."), (18456, 14, "Login failed for user 'CORP\\svc-autheris'."));
        failure.Number.ShouldBe(6005);
        failure.Errors.Count.ShouldBe(2);
        failure.Errors[1].Number.ShouldBe(18456);

        var breaker = new SqlLoginCircuitBreaker(new FakeTimeProvider());

        ClassifyAndRecord(breaker, failure).ShouldBeFalse();
        SqlLoginCircuitBreaker.IsLoginFailure(failure, out _).ShouldBeFalse();
        Should.NotThrow(() => breaker.ThrowIfOpen(IntegratedOptions()));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(6005)]
    [InlineData(6006)]
    [InlineData(233)]
    [InlineData(40613)]
    public void T_SEC_1873_LoginRejectedWithServerUnavailableNumber_DoesNotOpenBreaker(int number)
    {
        var wrapped = new SqlServerWindowsAuthException(SqlServerWindowsAuthFailureCategory.LoginRejected, "rejected", sqlNumber: number, sqlClass: 14);

        SqlLoginCircuitBreaker.IsLoginFailure(wrapped, out _).ShouldBeFalse();
        new SqlLoginCircuitBreaker(new FakeTimeProvider()).RecordFailure(IntegratedOptions(), wrapped).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void T_SEC_1873_UnknownLoginFailedNumber_StillOpensBreaker()
    {
        // an unlisted login-phase error that reports a failed login keeps protecting the account
        var breaker = new SqlLoginCircuitBreaker(new FakeTimeProvider());

        ClassifyAndRecord(breaker, new FakeSqlException(50123, 1, 14, "Login failed for user 'CORP\\svc-autheris'.")).ShouldBeTrue();
        Should.Throw<SqlSourceLoginBlockedException>(() => breaker.ThrowIfOpen(IntegratedOptions()));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void T_SEC_1873_NtlmCredentialStatus_WithSevereSqlClass_StillOpensBreaker()
    {
        // the client found the credentials invalid; the fatal class of the SSPI error it surfaced does not make that transient
        var inner = new FakeSqlException(0, 0, 20, "Cannot generate SSPI context.");
        var failure = new SqlServerWindowsAuthException(
            SqlServerWindowsAuthFailureCategory.NtlmNegotiation, "ntlm", inner, sqlNumber: 0, sqlClass: 20, ntlmStatus: "InvalidCredentials");

        SqlLoginCircuitBreaker.IsLoginFailure(failure, out string reason).ShouldBeTrue();
        reason.ShouldBe("NtlmNegotiation, NtlmStatus=InvalidCredentials");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void T_SEC_1873_SuccessfulOpenAfterBlock_ClearsBreaker()
    {
        var time = new FakeTimeProvider();
        var breaker = new SqlLoginCircuitBreaker(time);
        ClassifyAndRecord(breaker, new FakeSqlException(18456, 8, 14, "Login failed for user 'x'.")).ShouldBeTrue();

        time.Advance(TimeSpan.FromSeconds(3601));
        Should.NotThrow(() => breaker.ThrowIfOpen(IntegratedOptions()));
        breaker.RecordSuccess(IntegratedOptions());

        Should.NotThrow(() => breaker.ThrowIfOpen(IntegratedOptions()));
    }

    /// <summary>
    /// A real <see cref="SqlException"/> with the given errors, built through the internal SqlClient API by reflection. Fails the test when
    /// that API changed, so a security test never passes without reaching its assertions.
    /// </summary>
    private static SqlException CreateSqlException(params (int Number, byte Class, string Message)[] errors) =>
        TryCreateSqlException(errors)
        ?? throw new Xunit.Sdk.XunitException(
            $"SqlClient {typeof(SqlException).Assembly.GetName().Version} changed its internal SqlError API; update {nameof(CreateSqlException)}.");

    private static SqlException? TryCreateSqlException((int Number, byte Class, string Message)[] errors)
    {
        try
        {
            var ctor = typeof(SqlError)
                .GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
                .SingleOrDefault(c => c.GetParameters().Select(p => p.ParameterType).SequenceEqual(
                    [typeof(int), typeof(byte), typeof(byte), typeof(string), typeof(string), typeof(string), typeof(int), typeof(int), typeof(Exception)]));
            var add = typeof(SqlErrorCollection).GetMethod("Add", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
            var create = typeof(SqlException).GetMethod(
                "CreateException", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public, [typeof(SqlErrorCollection), typeof(string)]);
            if (ctor is null || add is null || create is null ||
                Activator.CreateInstance(typeof(SqlErrorCollection), nonPublic: true) is not SqlErrorCollection collection)
            {
                return null;
            }

            foreach (var (number, errorClass, message) in errors)
            {
                add.Invoke(collection, [ctor.Invoke([number, (byte)1, errorClass, "server", message, string.Empty, 0, 0, null])]);
            }

            return create.Invoke(null, [collection, "16.0"]) as SqlException;
        }
        catch (Exception ex) when (ex is TargetInvocationException or MissingMethodException or MemberAccessException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }
}
