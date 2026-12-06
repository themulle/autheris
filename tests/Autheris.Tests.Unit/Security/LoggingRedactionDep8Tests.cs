namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Autheris.Domain.Diagnostics;
using Autheris.Infrastructure.Telemetry;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Logs;
using Shouldly;
using Xunit;

/// <summary>
/// DEP-8: OpenTelemetry logging replaces Serilog. Log redaction processor enforces query string stripping,
/// sensitive keyword masking, and exception message redaction.
/// </summary>
[Trait("Category", "Security")]
public sealed class LoggingRedactionDep8Tests
{
    private sealed record LogRecordSnapshot(
        LogLevel LogLevel,
        string? Body,
        Exception? Exception,
        IReadOnlyList<KeyValuePair<string, object?>>? Attributes);

    private sealed class TestLogRecordProcessor(List<LogRecordSnapshot> records) : OpenTelemetry.BaseProcessor<LogRecord>
    {
        public override void OnEnd(LogRecord record)
        {
            records.Add(new LogRecordSnapshot(
                record.LogLevel,
                record.FormattedMessage ?? record.Body,
                record.Exception,
                record.Attributes?.ToList()));
        }
    }

    private static (ILogger Logger, List<LogRecordSnapshot> Records) CreateTestLogger(bool includeTenant = false)
    {
        var records = new List<LogRecordSnapshot>();
        var factory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Trace);
            builder.AddOpenTelemetry(logging =>
            {
                logging.IncludeFormattedMessage = true;
                logging.AddProcessor(new LogRedactionProcessor(includeTenant));
                logging.AddProcessor(new TestLogRecordProcessor(records));
            });
        });

        return (factory.CreateLogger("TestLogger"), records);
    }

    [Fact]
    public void QueryStringAndUrlProperties_AreRedacted()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        logger.LogWarning("Request {QueryString} {Uri}", "?$filter=email eq 'alice@corp.example'", "https://gw/odata/x?$filter=ssn eq '123'");

        records.Count.ShouldBe(1);
        var record = records[0];
        record.Attributes.ShouldNotBeNull();

        var qsAttr = record.Attributes.First(a => a.Key == "QueryString").Value?.ToString();
        var uriAttr = record.Attributes.First(a => a.Key == "Uri").Value?.ToString();

        qsAttr.ShouldBe(string.Empty);
        uriAttr.ShouldBe("https://gw/odata/x");
    }

    [Fact]
    public void SensitiveKeywords_AreRedacted()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        logger.LogInformation(
            "Processing query: {SqlQuery}, {Password}, {UserToken}, {DataSource}, {ErrorCode}",
            "SELECT * FROM Users WHERE Secret = '123'",
            "SuperSecret123",
            "jwt-token-value",
            "orders_db",
            "NOT_FOUND");

        records.Count.ShouldBe(1);
        var record = records[0];
        record.Attributes.ShouldNotBeNull();

        record.Attributes.First(a => a.Key == "SqlQuery").Value.ShouldBe("[redacted]");
        record.Attributes.First(a => a.Key == "Password").Value.ShouldBe("[redacted]");
        record.Attributes.First(a => a.Key == "UserToken").Value.ShouldBe("[redacted]");
        record.Attributes.First(a => a.Key == "DataSource").Value.ShouldBe("orders_db");
        record.Attributes.First(a => a.Key == "ErrorCode").Value.ShouldBe("NOT_FOUND");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void INF_12_MessageIpPrincipalAndKeyAttributes_AreRedacted()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        logger.LogWarning(
            "Failed {Message} {ErrorMessage} {Ip} {Principal} {IdempotencyKey} {DataSource}",
            "Key (email)=(alice@x) already exists",
            "driver detail",
            "10.1.2.3",
            "Alice Example",
            "idem-123",
            "orders_db");

        var record = records[0];
        record.Attributes.ShouldNotBeNull();
        foreach (var key in new[] { "Message", "ErrorMessage", "Ip", "Principal", "IdempotencyKey" })
        {
            record.Attributes.First(a => a.Key == key).Value.ShouldBe("[redacted]");
        }

        record.Attributes.First(a => a.Key == "DataSource").Value.ShouldBe("orders_db");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LOG426_T01_StatementText_And_QueryHash_AreNotRedacted()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        logger.LogDebug(
            "Governed query [{QueryHash}]: {StatementText} on {DataSource}",
            "a1b2c3d4e5f6",
            "SELECT c.id FROM customers c WHERE c.tenant_id = @p0",
            "orders_db");

        records.Count.ShouldBe(1);
        var record = records[0];
        record.Attributes.ShouldNotBeNull();

        record.Attributes.First(a => a.Key == "QueryHash").Value.ShouldBe("a1b2c3d4e5f6");
        record.Attributes.First(a => a.Key == "StatementText").Value.ShouldBe("SELECT c.id FROM customers c WHERE c.tenant_id = @p0");
        record.Attributes.First(a => a.Key == "DataSource").Value.ShouldBe("orders_db");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LOG426_T02_GenericSqlKeywords_RemainRedacted()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        logger.LogDebug(
            "Executing {Sql} and {SecuredSql} and {UserQuery}",
            "SELECT 1",
            "SELECT 2",
            "SELECT 3");

        records.Count.ShouldBe(1);
        var record = records[0];
        record.Attributes.ShouldNotBeNull();

        record.Attributes.First(a => a.Key == "Sql").Value.ShouldBe("[redacted]");
        record.Attributes.First(a => a.Key == "SecuredSql").Value.ShouldBe("[redacted]");
        record.Attributes.First(a => a.Key == "UserQuery").Value.ShouldBe("[redacted]");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LOG426_T03_StatementText_Truncation_Enforces4096Bound()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        var normalLongString = new string('x', 2000);
        var longStatement = "SELECT " + new string('a', 5000);

        logger.LogDebug(
            "Testing lengths: {NormalAttr} and {StatementText}",
            normalLongString,
            longStatement);

        records.Count.ShouldBe(1);
        var record = records[0];
        record.Attributes.ShouldNotBeNull();

        var normalVal = record.Attributes.First(a => a.Key == "NormalAttr").Value?.ToString();
        var statementVal = record.Attributes.First(a => a.Key == "StatementText").Value?.ToString();

        normalVal.ShouldNotBeNull();
        normalVal.Length.ShouldBe(1024);

        statementVal.ShouldNotBeNull();
        statementVal.ShouldContain("[truncated at 4096 of 5007 chars]");
        statementVal.Length.ShouldBeLessThan(4096 + 64);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void StatementLog_Truncated_HasMarkerAndTail()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        var statement = "SELECT-HEAD " + new string('a', 13812 - 12 - 8) + "TAIL-END";
        statement.Length.ShouldBe(13812);

        logger.LogDebug("Governed: {StatementText}", statement);

        var value = records.Single().Attributes!.First(a => a.Key == "StatementText").Value!.ToString()!;
        value.ShouldStartWith("SELECT-HEAD ");
        value.ShouldContain("...[truncated at 4096 of 13812 chars]...");
        value.ShouldEndWith("TAIL-END");
        value.Length.ShouldBeLessThan(4096 + 64);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void StatementLog_ExactlyAtBound_IsUnchanged_AndNonStatementKeysKeepPlainCut()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        var atBound = new string('s', 4096);

        logger.LogDebug("Governed: {StatementText} and {NormalAttr}", atBound, new string('n', 5000));

        var attributes = records.Single().Attributes!;
        attributes.First(a => a.Key == "StatementText").Value.ShouldBe(atBound);
        attributes.First(a => a.Key == "NormalAttr").Value!.ToString()!.Length.ShouldBe(1024);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void StatementLog_Truncation_DoesNotSplitSurrogatePairs()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        var emoji = "\U0001F600"; // two UTF-16 chars
        // a pair straddles the head cut (index 3071/3072) and the tail cut
        var statement = new string('a', 3071) + emoji + new string('b', 9000) + emoji + new string('c', 1023);

        logger.LogDebug("Governed: {StatementText}", statement);

        var value = records.Single().Attributes!.First(a => a.Key == "StatementText").Value!.ToString()!;
        for (var i = 0; i < value.Length; i++)
        {
            if (char.IsHighSurrogate(value[i]))
            {
                (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1])).ShouldBeTrue();
                i++;
            }
            else
            {
                char.IsLowSurrogate(value[i]).ShouldBeFalse();
            }
        }
    }

    [Fact]
    public void Exceptions_AreWrappedInRedactedException()
    {
        var (logger, records) = CreateTestLogger(includeTenant: false);
        var dbEx = new InvalidOperationException("Fatal SQL syntax error near 'SELECT * FROM Passwords'");

        logger.LogError(dbEx, "Database failure");

        records.Count.ShouldBe(1);
        var record = records[0];
        record.Exception.ShouldNotBeNull();
        record.Exception.ShouldBeOfType<RedactedException>();
        record.Exception.Message.ShouldBe(TelemetryExceptionPolicy.RedactedPlaceholder);
        ((RedactedException)record.Exception).OriginalTypeName.ShouldBe(typeof(InvalidOperationException).FullName);
    }

    [Fact]
    public void TenantContext_IsEnriched_WhenConfigured()
    {
        using (TelemetryTenantContext.Enter("tenant-corp-123"))
        {
            var (logger, records) = CreateTestLogger(includeTenant: true);
            logger.LogInformation("Tenant action");

            records.Count.ShouldBe(1);
            var record = records[0];
            record.Attributes.ShouldNotBeNull();
            record.Attributes.Any(a => a.Key == TelemetryAttributes.AutherisTenantId && (string?)a.Value == "tenant-corp-123").ShouldBeTrue();
        }
    }

    [Fact]
    public void AppSettings_ContainsLoggingOverridesAndNoSerilog()
    {
        var root = FindRepoRoot();
        var json = File.ReadAllText(Path.Combine(root, "src", "Autheris.Api", "appsettings.json"));
        json.ShouldNotContain("\"Serilog\"");
        json.ShouldContain("\"Microsoft.AspNetCore\": \"Warning\"");
        json.ShouldContain("\"Gateway\": {");
        json.ShouldContain("\"Telemetry\": {");
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(System.AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new DirectoryNotFoundException("Repository root not found.");
    }
}
