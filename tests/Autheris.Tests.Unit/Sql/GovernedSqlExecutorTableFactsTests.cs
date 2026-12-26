namespace Autheris.Tests.Unit.Sql;

using Autheris.Tests.Unit.Catalog;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Sql;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.Usage;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// A governed SQL read names the tables it read: one <c>TABLE_QUERY</c> entry and one usage fact per accessed table, next to the
/// statement entry, except where the calling channel records them itself.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernedSqlExecutorTableFactsTests
{
    private const string DataSource = "default";
    private const string JoinSql = "SELECT o.id FROM orders o JOIN customers c ON c.id = o.id LIMIT 5";

    [Theory]
    [InlineData(false, false, 1)]
    [InlineData(true, false, 0)]
    [InlineData(false, true, 0)]
    public void Source_table_of_a_write_is_counted_as_read_by_its_protection_class(bool failed, bool failingCount, int expected)
    {
        using var probe = new ClassReadProbe(failingCount);
        var rewrite = new Autheris.Application.Sql.Internal.GovernedRewrite(null!, [new TableIdentifier("crm", "public", "orders")], "crm")
        {
            AccessedTableGrants = new Dictionary<string, IReadOnlyList<Autheris.Domain.Interfaces.DecisionGrantRef>> { ["public.orders"] = ClassReadProbe.Mark }
        };

        new StatementReadTracker(new GovernedSqlQueryRequest("INSERT INTO archive SELECT * FROM orders")).Complete(rewrite, "crm", null, failed, isWrite: true);

        probe.Counted.Length.ShouldBe(expected);
        probe.Usage.Series.ShouldBeEmpty();
    }

    private static GovernedSqlExecutionService Service(IAuditLogRepository auditLog, IUsageRecorder? usage, params string[] catalogued)
    {
        var tables = catalogued.Select(t => new TableMetadata
        {
            Identifier = new TableIdentifier("default", "public", t),
            Table = new Table { TableName = t, SchemaName = "public", SourceName = string.Empty, SourceType = "SqlServer" },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        }).ToArray();
        var repo = new InMemoryTableMetadataRepository(tables);
        var consents = new InMemoryConsentRepository();
        var resolution = StubConsentResolutionService.AllowUnconstrained();
        return GovernedSqlExecutionServiceFactory.Create(
            Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = DataSource } }), auditLog, executionGuard: GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: repo, policyFactory: GovernedTestSupport.PolicyFactory(repo), typedPolicies: GovernedTestSupport.TypedPolicies(),
            environment: new TestHostEnvironment("Development"), logger: NullLogger<GovernedSqlExecutionService>.Instance, consentRepository: consents,
            sqlEngine: new TestWritePermitSqlEngine(new TrinoSqlEngine.FastSqlEngine()),
            usageRecorder: usage);
    }

    private static GovernedSqlQueryRequest Read(CallerRecordedFacts callerRecords = CallerRecordedFacts.None) =>
        new(JoinSql, Transport: SqlTransports.WebSql) { CallerRecords = callerRecords };

    [Fact]
    public async Task SqlRead_WritesOneTableEntryPerAccessedTable_NextToTheStatementEntry()
    {
        var auditLog = new InMemoryAuditLogRepository();
        var service = Service(auditLog, usage: null, "orders", "customers");

        await service.ExecuteQueryBufferedAsync(Read(), GovernedSqlExecutorX1Tests.Writer());

        var statement = auditLog.Entries.Single(e => e.EventType == AuditEventTypes.WebSqlQuery);
        statement.TargetTable.ShouldBe(DataSource);
        statement.DetailsJson.ShouldContain("\"tableEntries\":true");
        var tableEntries = auditLog.Entries.Where(e => e.EventType == AuditEventTypes.TableQuery).ToList();
        tableEntries.Select(e => e.TargetTable).ShouldBe(
            [new TableIdentifier("default", "public", "orders").ToString(), new TableIdentifier("default", "public", "customers").ToString()],
            ignoreOrder: true);
        tableEntries.ShouldAllBe(e => e.Decision == "ALLOW" && e.ActorSid.Value == "S-1-5-21-X1" && e.DetailsJson.Contains("\"grants\"") && e.DetailsJson.Contains("\"channel\":\"WebSql\""));
        // the statement text stays in the statement entry only
        tableEntries.ShouldAllBe(e => !e.DetailsJson.Contains("SELECT", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SqlRead_RecordsOneUsageFactPerAccessedTable_AndNoneForARefusedRead()
    {
        var usage = new RecordingUsageRecorder();
        var service = Service(NullAuditLogRepository.Instance, usage, "orders", "customers");

        await service.ExecuteQueryBufferedAsync(Read(), GovernedSqlExecutorX1Tests.Writer());

        usage.Recorded.Select(r => r.Fact.Table.TableName).ShouldBe(["orders", "customers"], ignoreOrder: true);
        usage.Recorded.ShouldAllBe(r => r.Fact.Outcome == UsageOutcome.Allow && r.Actor.Value == "S-1-5-21-X1");

        usage.Clear();
        await Should.ThrowAsync<WebSqlPolicyException>(() => service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT id FROM not_catalogued", Transport: SqlTransports.WebSql), GovernedSqlExecutorX1Tests.Writer()));
        usage.Facts.ShouldBeEmpty();
    }

    [Fact]
    public async Task SqlRead_OfAChannelThatRecordsItself_IsNotRecordedTwice()
    {
        var auditLog = new InMemoryAuditLogRepository();
        var usage = new RecordingUsageRecorder();
        var service = Service(auditLog, usage, "orders", "customers");

        await service.ExecuteQueryBufferedAsync(Read(CallerRecordedFacts.Both), GovernedSqlExecutorX1Tests.Writer());

        auditLog.Entries.Count(e => e.EventType == AuditEventTypes.TableQuery).ShouldBe(0);
        auditLog.Entries.Single(e => e.EventType == AuditEventTypes.WebSqlQuery).DetailsJson.ShouldContain("\"tableEntries\":true");
        usage.Facts.ShouldBeEmpty();

        await service.ExecuteQueryBufferedAsync(Read(CallerRecordedFacts.Usage), GovernedSqlExecutorX1Tests.Writer());

        auditLog.Entries.Count(e => e.EventType == AuditEventTypes.TableQuery).ShouldBe(2);
        usage.Facts.ShouldBeEmpty();
    }

    [Fact]
    public async Task SqlRead_WhoseTableEntryCannotBeWritten_FailsClosedBeforeAnyRow()
    {
        var auditLog = Substitute.For<IAuditLogRepository>();
        auditLog.RecordAuditEventAsync(Arg.Is<AuditLogEntry>(e => e.EventType == AuditEventTypes.TableQuery), Arg.Any<CancellationToken>())
            .Returns<Task>(_ => throw new InvalidOperationException("audit store down"));
        var service = Service(auditLog, usage: null, "orders", "customers");
        bool written = false;

        await Should.ThrowAsync<AuditUnavailableException>(() => service.ExecuteGovernedQueryAsync(
            Read(), GovernedSqlExecutorX1Tests.Writer(), (_, _) => { written = true; return Task.CompletedTask; }));
        written.ShouldBeFalse();
    }
}
