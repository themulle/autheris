using System.Data.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Telemetry;
using Autheris.Tests.Unit.Sql;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using OpenTelemetry.Logs;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>
/// Issue #1825: a managed NTLM SSPI failure at open clears the pool of the connection (rate-limited, counted as sspi_failed, visible to
/// readiness), and the failure reason (category, step, status, exception type and bounded message) reaches the log through the real
/// redactor without any credential.
/// </summary>
[Collection("ManagedNtlmSwitch")]
public sealed class ManagedNtlmFailureRecoveryTests
{
    private const string Password = "Pw-1825-secret";

    private static SqlServerWindowsAuthException SspiFailure() =>
        (SqlServerWindowsAuthException)SqlServerWindowsAuthConfigurator.ClassifyOpenException(
            new InvalidOperationException("Cannot generate SSPI context."),
            new DataSourceConnectionOptions
            {
                Provider = "SqlServer",
                ConnectionString = $"Server=db;Database=D;Integrated Security=true;Password={Password}",
                WindowsAuth = new SqlServerWindowsAuthOptions { Mode = SqlServerWindowsAuthMode.Ntlm, Domain = "DOM", Username = "svc", PasswordRef = Password }
            },
            managedNtlmUsed: true,
            managedNtlmFailure: new ManagedNtlmFailure(ManagedNtlmFailure.ChallengeStep, null, nameof(InvalidOperationException),
                ManagedNtlmFailure.BoundMessage($"This operation is not allowed on a disposed object. Password={Password}")));

    [Fact]
    [Trait("Category", "Security")]
    public void Sspi_failure_at_open_clears_the_pool_once_per_interval()
    {
        var time = new FakeTimeProvider();
        var tracker = new SourceConnectionFailureTracker(time);
        var evictor = new SqlServerConnectionRecoveryTests.RecordingEvictor();
        var first = new FakeDbConnection();
        var second = new FakeDbConnection();

        new SqlServerConnectionRecovery("erp", evictor, tracker, null).ObserveSspiFailure(first, SspiFailure());
        new SqlServerConnectionRecovery("erp", evictor, tracker, null).ObserveSspiFailure(second, SspiFailure());

        evictor.Cleared.ShouldBe([first], "a burst of failing opens clears the pool once per interval");
        tracker.EvictedWithin("erp", TimeSpan.FromSeconds(30)).ShouldBeTrue("readiness reports the source as degraded");

        time.Advance(SqlServerConnectionRecovery.PoolClearInterval);
        var third = new FakeDbConnection();
        new SqlServerConnectionRecovery("erp", evictor, tracker, null).ObserveSspiFailure(third, SspiFailure());
        evictor.Cleared.ShouldBe([first, third]);
    }

    [Fact]
    public void Classified_sspi_failure_carries_the_ntlm_reason_in_its_diagnostic_fields()
    {
        var failure = SspiFailure();

        failure.Category.ShouldBe(SqlServerWindowsAuthFailureCategory.NtlmNegotiation);
        var fields = SqlSourceAuthLogFields.From(new InvalidOperationException("outer", failure));
        fields.WindowsAuthFailureCategory.ShouldBe("NtlmNegotiation");
        fields.NtlmStep.ShouldBe("challenge");
        fields.NtlmExceptionType.ShouldBe(nameof(InvalidOperationException));
        fields.NtlmExceptionMessage.ShouldNotBeNull().ShouldStartWith("This operation is not allowed on a disposed object.");
        SqlSourceAuthLogFields.From(new InvalidOperationException("plain")).ShouldBe(default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Managed_ntlm_failure_fields_pass_the_log_redactor_without_credentials()
    {
        var records = new List<IReadOnlyList<KeyValuePair<string, object?>>>();
        using var loggerFactory = LoggerFactory.Create(builder => builder.AddOpenTelemetry(logging =>
        {
            logging.IncludeFormattedMessage = true;
            logging.AddProcessor(new LogRedactionProcessor(includeTenant: false));
            logging.AddProcessor(new AttributeCapture(records));
        }));
        var gateway = new GatewayOptions
        {
            WebSql = new WebSqlOptions { DefaultDataSourceName = "erp" },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["erp"] = new() { Provider = "SqlServer", ConnectionString = "Server=db;Database=D" }
                },
                Allowlist = ["erp"]
            }
        };
        var check = new DataSourceReadinessCheck(Options.Create(gateway), new FailingFactory(SspiFailure()),
            loggerFactory.CreateLogger<DataSourceReadinessCheck>()) { ProbeTimeout = TimeSpan.FromSeconds(3) };

        await check.EvaluateAsync();

        var attributes = records.Single(r => r.Any(a => a.Key == "{OriginalFormat}" && a.Value is string f && f.StartsWith("Readiness probe", StringComparison.Ordinal)))
            .ToDictionary(a => a.Key, a => a.Value?.ToString());
        attributes["WindowsAuthFailureCategory"].ShouldBe("NtlmNegotiation");
        attributes["NtlmStep"].ShouldBe("challenge");
        attributes["NtlmExceptionType"].ShouldBe(nameof(InvalidOperationException));
        attributes["NtlmExceptionMessage"].ShouldNotBeNull().ShouldStartWith("This operation is not allowed on a disposed object.");
        foreach (var record in records)
        {
            foreach (var attribute in record)
            {
                (attribute.Value?.ToString() ?? string.Empty).ShouldNotContain(Password);
            }
        }
    }

    private sealed class FailingFactory(Exception failure) : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default) =>
            Task.FromException<DbConnection>(failure);
    }

    private sealed class AttributeCapture(List<IReadOnlyList<KeyValuePair<string, object?>>> records) : OpenTelemetry.BaseProcessor<LogRecord>
    {
        public override void OnEnd(LogRecord data)
        {
            var attributes = data.Attributes?.ToList() ?? [];
            if (data.FormattedMessage is { } message)
            {
                attributes.Add(new KeyValuePair<string, object?>("FormattedMessage", message));
            }

            if (data.Exception is { } exception)
            {
                attributes.Add(new KeyValuePair<string, object?>("Exception", exception.ToString()));
            }

            records.Add(attributes);
        }
    }
}
