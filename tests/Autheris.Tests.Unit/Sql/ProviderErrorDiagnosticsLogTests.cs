namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Application.Sql;
using Autheris.Infrastructure.Telemetry;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Logs;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// The server-side log of a sanitized provider error carries the provider's number, severity class, SQLSTATE and error class (value-free)
/// and, since #1810, the driver message with every bound value and quoted literal redacted; never a bound value.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProviderErrorDiagnosticsLogTests
{
    private const string BoundValue = "secret-bound-4711";

    private sealed class SqlServerLikeException(string message, int number, byte severity) : DbException(message)
    {
        public int Number { get; } = number;
        public byte Class { get; } = severity;
    }

    private sealed class PostgresLikeException(string message, string sqlState) : DbException(message)
    {
        public override string? SqlState { get; } = sqlState;
    }

    private sealed class DatabricksLikeFailure(string message, string? errorClass) : Exception(message), IProviderStatementFailure
    {
        public string? ErrorClass { get; } = errorClass;
    }

    private static async Task<CapturingLogger<Autheris.Application.Sql.Services.GovernedSqlExecutor>> RunAsync(string provider, Exception failure, bool clientList = false)
    {
        var sql = "SELECT id FROM orders";
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync(provider, sql);
        var h = GovernedSqlExecutorX1Tests.CreateHarness(provider, () => provider == "Oracle"
            ? new FakeBindByNameCommand { OnExecuteReader = (_, _) => throw failure }
            : new FakeDbCommand { OnExecuteReader = (_, _) => throw failure });
        IReadOnlyDictionary<string, object?>? values = clientList
            ? new Dictionary<string, object?> { ["ids"] = ClientListValue.Create([BoundValue], SqlParameterType.String) }
            : null;
        try
        {
            await GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, clientValues: values, tables: [new Autheris.Domain.Common.TableIdentifier("sales", "dbo", "orders")]);
        }
        catch (GovernedSqlException)
        {
            return h.Log;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"{provider}: {ex.GetType().Name} {ex.Message}", ex);
        }

        throw new InvalidOperationException($"{provider}: no error");
    }

    [Fact]
    public async Task ProviderErrorLog_ContainsNumberAndClass_AndOnlyTheRedactedMessage()
    {
        const string Quoted = "quoted-driver-text-xyz";

        var sqlServer = await RunAsync("SqlServer", new SqlServerLikeException(Quoted, 8116, 16));
        var sqlServerLine = sqlServer.Messages.Single(m => m.Contains("WebSQL provider error"));
        sqlServerLine.ShouldContain("ErrorNumber=8116");
        sqlServerLine.ShouldContain("ErrorSeverityClass=16");
        sqlServerLine.ShouldContain("ErrorType=SqlServerLikeException");
        sqlServerLine.ShouldContain($"ProviderMessage={Quoted}", Case.Sensitive, "an unquoted driver text without bound values is logged (#1810)");

        var quotedValue = await RunAsync("SqlServer", new SqlServerLikeException($"Conversion failed for '{Quoted}'.", 245, 16));
        quotedValue.Messages.Single(m => m.Contains("WebSQL provider error")).ShouldNotContain(Quoted);

        var oracle = await RunAsync("Oracle", new Oracle.Fake.FakeOracleException(942));
        oracle.Messages.Single(m => m.Contains("WebSQL provider error")).ShouldContain("ErrorNumber=ORA-00942");

        var postgres = await RunAsync("PostgreSQL", new PostgresLikeException(Quoted, "42P01"));
        postgres.Messages.Single(m => m.Contains("WebSQL provider error")).ShouldContain("ErrorState=42P01");

        var databricks = await RunAsync("Databricks", new DatabricksLikeFailure(Quoted, "UNRESOLVED_COLUMN.WITH_SUGGESTION"));
        var databricksLine = databricks.Messages.Single(m => m.Contains("WebSQL provider error"));
        databricksLine.ShouldContain("ErrorClass=UNRESOLVED_COLUMN.WITH_SUGGESTION");
    }

    /// <summary>The answer blames the statement, but a row policy can be the cause, so the log names the tables. No other error does.</summary>
    [Theory]
    [InlineData(206, true)]
    [InlineData(8116, false)]
    public async Task TypeMismatch_NamesTheTablesInTheLog(int number, bool named)
    {
        var log = await RunAsync("SqlServer", new SqlServerLikeException("operand type clash", number, 16));

        log.Messages.Any(m => m.Contains("a row policy of these tables is the cause", StringComparison.Ordinal) && m.Contains("orders", StringComparison.Ordinal)).ShouldBe(named);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProviderErrorLog_BoundValueNeverAppears(bool clientList)
    {
        var failure = new SqlServerLikeException($"Violation of PRIMARY KEY. The duplicate key value is ({BoundValue}).", 2627, 14);

        var log = await RunAsync("SqlServer", failure, clientList);

        var entry = log.Entries.Single(e => e.Message.Contains("WebSQL provider error"));
        entry.Message.ShouldNotContain(BoundValue);
        entry.Message.ShouldContain("ErrorNumber=2627");
        if (clientList)
        {
            entry.Exception.ShouldBeNull();
        }
        else
        {
            // the processor wraps the exception: its message is replaced by a safe one before any exporter sees it
            var redacted = new RedactedException(entry.Exception!);
            redacted.ToString().ShouldNotContain(BoundValue);
        }
    }

    /// <summary>
    /// Issue #1815: through the production log redactor the redacted driver message stays visible (it is not blanked like other
    /// "*Message" fields) and no bound value reaches any attribute.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProviderErrorLog_ThroughTheLogRedactor_KeepsTheRedactedDriverText_AndNoBoundValue(bool clientList)
    {
        var records = new List<IReadOnlyList<KeyValuePair<string, object?>>>();
        using var loggerFactory = Microsoft.Extensions.Logging.LoggerFactory.Create(builder =>
        {
            builder.AddOpenTelemetry(logging =>
            {
                logging.IncludeFormattedMessage = false;
                logging.AddProcessor(new LogRedactionProcessor());
                logging.AddProcessor(new AttributeCapture(records));
            });
        });
        var sql = "SELECT id FROM orders";
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("SqlServer", sql);
        var failure = new SqlServerLikeException($"Violation of PRIMARY KEY constraint 'PK_orders'. The duplicate key value is ({BoundValue}).", 2627, 14);
        var h = GovernedSqlExecutorX1Tests.CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw failure },
            logger: loggerFactory.CreateLogger("Autheris.Application.Sql.Services.GovernedSqlExecutor"));
        IReadOnlyDictionary<string, object?>? values = clientList
            ? new Dictionary<string, object?> { ["ids"] = ClientListValue.Create([BoundValue], SqlParameterType.String) }
            : null;

        await Should.ThrowAsync<GovernedSqlException>(() => GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, clientValues: values));

        var attributes = records.Single(r => r.Any(a => a.Key == "{OriginalFormat}" && a.Value is string f && f.Contains("WebSQL provider error")));
        var providerMessage = attributes.Single(a => a.Key == "ProviderMessage").Value.ShouldBeOfType<string>();
        providerMessage.ShouldContain("Violation of PRIMARY KEY constraint");
        providerMessage.ShouldNotContain("[redacted]");
        foreach (var attribute in attributes)
        {
            (attribute.Value?.ToString() ?? string.Empty).ShouldNotContain(BoundValue);
        }
    }

    [Fact]
    public void Describe_RejectsNonTokenClassAndSqlState_AndReadsInnerChain()
    {
        var inner = new DatabricksLikeFailure("m", "has spaces; DROP");
        DataAccessErrorClassifier.Describe(new InvalidOperationException("wrap", inner)).ErrorClass.ShouldBeNull();
        DataAccessErrorClassifier.Describe(new PostgresLikeException("m", "42p01 ")).SqlState.ShouldBeNull();
        var number = DataAccessErrorClassifier.Describe(new InvalidOperationException("wrap", new SqlServerLikeException("m", 50000, 11)));
        number.ErrorNumber.ShouldBe("50000");
        number.ErrorSeverityClass.ShouldBe(11);
        DataAccessErrorClassifier.Describe(new OverflowException("x")).ErrorNumber.ShouldBeNull();
        DataAccessErrorClassifier.Describe(new OverflowException("x")).ErrorType.ShouldBe(nameof(OverflowException));
    }

    private sealed class AttributeCapture(List<IReadOnlyList<KeyValuePair<string, object?>>> records) : OpenTelemetry.BaseProcessor<LogRecord>
    {
        public override void OnEnd(LogRecord data) => records.Add(data.Attributes?.ToList() ?? []);
    }
}
