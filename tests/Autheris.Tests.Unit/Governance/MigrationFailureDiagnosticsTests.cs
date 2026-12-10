using System.Reflection;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Tests.Unit.Support;
using Microsoft.Data.SqlClient;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>
/// Issue #849: an intermittent SQL Server error 102 in a migration step was reported without a position. The failure report now names
/// the phase, the batch, the server line and the first 200 characters of the failing (static) statement; the splitter invariants are
/// pinned for every embedded SQL Server step, also under concurrent parsing.
/// </summary>
public sealed class MigrationFailureDiagnosticsTests
{
    private const string EmptyDelta = "{\"ops\":[]}";

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, true)]
    [InlineData(17, true)]
    public void FailedStep_IsShapeDiagnosed_OnlyAfterTheBase(int version, bool diagnosed)
    {
        // A failed base step must surface the provider error (StepFailed), not a list of tables missing after the rollback.
        GovernanceMigrationRunnerBase.DiagnosesShapeAfterFailure(version).ShouldBe(diagnosed);
    }

    [Fact]
    public void DescribeFailure_NamesPhaseBatchLineAndStatementPrefix_ForASqlServerError()
    {
        var sql = "IF COL_LENGTH('dbo.IDENTITY_USERS', 'object_sid') IS NULL\n    ALTER TABLE dbo.IDENTITY_USERS ADD object_sid NVARCHAR(184) NULL;";
        var failure = new InvalidOperationException("Incorrect syntax near 'secret-token'.");
        failure.Data[SqlMigrationStep.FailedPhaseDataKey] = "apply";
        failure.Data[SqlMigrationStep.FailedBatchDataKey] = 6;
        SqlMigrationStep.AnnotateStatement(failure, sql);

        var text = GovernanceMigrationRunnerBase.DescribeFailure(new GovernanceMigrationRunnerBase.SqlFailureInfo(102, 2), failure);

        text.ShouldStartWith("error 102, line 2, phase apply, batch 6, statement \"IF COL_LENGTH(");
        text.ShouldNotContain("\n");
        text.ShouldNotContain("secret-token");
        text.ShouldNotContain(failure.Message, Case.Sensitive, "the server message can carry values and stays out of the report");
    }

    [Fact]
    public void DescribeFailure_WithoutAnnotations_KeepsTheErrorNumberOnly()
    {
        GovernanceMigrationRunnerBase.DescribeFailure(new GovernanceMigrationRunnerBase.SqlFailureInfo(102, 0)).ShouldBe("error 102");
    }

    [RuntimeSkippableFact]
    public void RealSqlException_MapsNumberAndLine()
    {
        var failure = TryCreateSqlException(102, lineNumber: 2)
            ?? throw new RuntimeSkipException($"SqlClient {SqlClientVersion()} changed its internal SqlError API");

        var text = GovernanceMigrationRunnerBase.DescribeFailure(failure);

        text.ShouldBe("error 102, line 2");
        text.ShouldNotContain(failure.Message, Case.Sensitive, "the server message can carry values and stays out of the report");
    }

    [Fact]
    public void AnnotateStatement_KeepsAtMost200Characters_ReplacesControlCharacters_AndTheFirstStatementWins()
    {
        var failure = new InvalidOperationException("x");
        SqlMigrationStep.AnnotateStatement(failure, "\n" + new string('a', 150) + "\r\n\t" + new string('b', 150));
        SqlMigrationStep.AnnotateStatement(failure, "SELECT 1");

        var statement = failure.Data[SqlMigrationStep.FailedStatementDataKey].ShouldBeOfType<string>();
        statement.Length.ShouldBe(SqlMigrationStep.StatementPrefixLength);
        statement.ShouldStartWith(new string('a', 150));
        statement.ShouldNotContain("\n");
        statement.ShouldNotContain("\r");
        statement.ShouldNotContain("\t");
    }

    [Fact]
    public void EmbeddedSqlServerBase_SplitsIntoNonEmptyMarkerFreeBatches_AndStaysEqualUnderConcurrentParsing()
    {
        static string Fingerprint()
        {
            var sql = GovernanceBaseStep.ReadSql("sqlserver");
            return GovernanceBaseStep.ComputeChecksum("sqlserver", sql) + "|" + string.Join("\u0001", GovernanceBaseStep.Batches(sql));
        }

        var batches = GovernanceBaseStep.Batches(GovernanceBaseStep.ReadSql("sqlserver"));
        batches.ShouldNotBeEmpty();
        batches.ShouldAllBe(b => b.Length > 0 && b == b.Trim());
        batches.ShouldAllBe(b => !b.Split('\n').Any(l => l.Trim().Equals("-- batch", StringComparison.OrdinalIgnoreCase)));
        batches.ShouldAllBe(b => !b.Contains('\r'));

        var expected = Fingerprint();
        var mismatches = new System.Collections.Concurrent.ConcurrentBag<int>();
        Parallel.For(0, 64, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
        {
            if (!string.Equals(Fingerprint(), expected, StringComparison.Ordinal))
            {
                mismatches.Add(i);
            }
        });

        mismatches.ShouldBeEmpty();
        SqlMigrationStep.Parse("sqlserver", 2, "x", "A1;\n-- batch\nB1;", EmptyDelta).Batches.Count.ShouldBe(2);
    }

    internal static string SqlClientVersion() =>
        typeof(SqlException).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(SqlException).Assembly.GetName().Version?.ToString()
        ?? "unknown";

    internal static SqlException? TryCreateSqlException(int number, int lineNumber) =>
        TryCreateSqlException(number, lineNumber, errorClass: 15, state: 1, message: "Incorrect syntax near 'secret-token'.", procedure: "proc");

    /// <summary>A real <see cref="SqlException"/> with one error (internal SqlClient API by reflection; null when the API changed).</summary>
    internal static SqlException? TryCreateSqlException(int number, int lineNumber, byte errorClass, byte state, string message, string procedure)
    {
        try
        {
            var ctor = typeof(SqlError)
                .GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
                .SingleOrDefault(c => c.GetParameters().Select(p => p.ParameterType).SequenceEqual(
                    [typeof(int), typeof(byte), typeof(byte), typeof(string), typeof(string), typeof(string), typeof(int), typeof(int), typeof(Exception)]));
            if (ctor is null)
            {
                return null;
            }

            var error = ctor.Invoke([number, state, errorClass, "server", message, procedure, lineNumber, 0, null]);
            if (Activator.CreateInstance(typeof(SqlErrorCollection), nonPublic: true) is not SqlErrorCollection collection)
            {
                return null;
            }

            var add = typeof(SqlErrorCollection).GetMethod("Add", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
            if (add is null)
            {
                return null;
            }

            add.Invoke(collection, [error]);
            var create = typeof(SqlException).GetMethod(
                "CreateException", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public, [typeof(SqlErrorCollection), typeof(string)]);
            return create?.Invoke(null, [collection, "16.0"]) as SqlException;
        }
        catch (Exception ex) when (ex is TargetInvocationException or MissingMethodException or MemberAccessException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }
}
