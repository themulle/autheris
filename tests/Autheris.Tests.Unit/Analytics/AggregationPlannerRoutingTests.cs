namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#112 WP-2 (A-5.1, A-5.2): SQL tables aggregate through the planner (no row cap), and a planner that cut groups reports it.</summary>
public sealed class AggregationPlannerRoutingTests
{
    private static readonly TableIdentifier TableId = new("sales", "public", "orders");

    private static TableMetadata Metadata(DataSourceType type = DataSourceType.Sql, string sourceType = "PostgreSQL", string deptType = "varchar")
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = TableId,
            Table = new Table
            {
                Id = id, SourceType = sourceType, SourceName = "default", SchemaName = "public", TableName = "orders",
                DataSourceType = type, IsActive = true
            },
            Columns =
            [
                new TableColumn { TableId = id, ColumnName = "department", DataType = deptType },
                new TableColumn { TableId = id, ColumnName = "amount", DataType = "decimal" }
            ]
        };
    }

    private static TableAccessDecision Decision() =>
        TableAccessDecision.Allowed(
            TableId,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["department"] = ColumnAccessLevel.Clear,
                ["amount"] = ColumnAccessLevel.Clear
            });

    private static ClaimsPrincipal Principal() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ANALYST"),
            new Claim(ClaimTypes.Name, "analyst"),
            new Claim(ClaimTypes.Role, "Analyst"),
            new Claim("tenant_id", "tenant-a")
        ], "TestAuth"));

    private static IReadOnlyDictionary<string, object?> SqlRow(string dept, long n) => new Dictionary<string, object?>
    {
        ["department"] = dept,
        [GovernedTableReadPlanner.GroupCountColumnAlias] = n,
        ["cnt"] = n
    };

    private sealed class CountingExecutor(int rowCount, DataSourceType type) : IDataSourceExecutor
    {
        public int Calls { get; private set; }

        public DataSourceType SupportedType => type;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default)
        {
            Calls++;
            IReadOnlyDictionary<string, object?> row = new Dictionary<string, object?> { ["department"] = "A", ["amount"] = 1m };
            return Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(Enumerable.Repeat(row, rowCount).ToList());
        }
    }

    private sealed class NullAudit : IAuditLogRepository
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, System.Data.Common.DbTransaction existingTx, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null, Sid? actorSid = null, DateTimeOffset? since = null, int limit = 1000, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => Task.FromResult(true);

        public Task<Autheris.Application.Governance.Paging.AuditLogPage> QueryAuditLogPageAsync(Autheris.Application.Governance.Paging.AuditLogPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static (GovernedAggregationService Service, IGovernedSqlExecutionService Sql, List<GovernedSqlQueryRequest> Requests) Create(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> sqlRows,
        CountingExecutor executor,
        int maxGroups = 1000,
        DataSourceType type = DataSourceType.Sql,
        string sourceType = "PostgreSQL",
        string deptType = "varchar",
        int minGroupSize = 1,
        bool truncated = false,
        NullAudit? audit = null)
    {
        var metaRepo = Substitute.For<ITableMetadataRepository>();
        metaRepo.GetTableMetadataAsync(TableId, Arg.Any<CancellationToken>()).Returns(Metadata(type, sourceType, deptType));
        var requests = new List<GovernedSqlQueryRequest>();
        var sql = Substitute.For<IGovernedSqlExecutionService>();
        sql.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<CancellationToken>())
            .Returns(call =>
            {
                requests.Add(call.Arg<GovernedSqlQueryRequest>());
                return new GovernedSqlResult("select", [], sqlRows, sqlRows.Count, 1, Truncated: truncated);
            });
        var service = new GovernedAggregationService(
            metaRepo,
            audit ?? new NullAudit(),
            Autheris.Tests.Unit.TestSupport.AccessDecisionPointStubs.Denying(),
            sqlExecutionService: sql,
            dataSourceExecutors: [executor],
            analyticsOptions: Options.Create(new AnalyticsOptions
            {
                Aggregation = new AggregationOptions { MaxGroups = maxGroups },
                Privacy = new AnalyticsPrivacyOptions { DefaultMinGroupSize = minGroupSize }
            }));
        return (service, sql, requests);
    }

    private static AggregationQuery Query() => new(
        TableId,
        GroupBy: ["department"],
        Aggregates: [new AggregateSelection(AggregateFunction.Count, null, "cnt")],
        PreEvaluatedDecision: Decision().AsPdpEvaluated());

    [Fact]
    public async Task Aggregation_SqlTable_Over100kRows_UsesPlanner_CountIs100001()
    {
        var executor = new CountingExecutor(100_000, DataSourceType.Sql);
        var (service, sql, _) = Create([SqlRow("A", 100_001)], executor);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Groups.Single().Aggregates["cnt"].ShouldBe(100_001L);
        executor.Calls.ShouldBe(0);
        await sql.Received(1).ExecuteQueryBufferedAsync(
            Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Aggregation_NonSqlSource_StillUsesTheExecutor_EvenWithASqlService()
    {
        var executor = new CountingExecutor(3, DataSourceType.HttpDeclarative);
        var (service, sql, _) = Create([SqlRow("A", 99)], executor, type: DataSourceType.HttpDeclarative);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        executor.Calls.ShouldBe(1);
        result.Groups.Single().Aggregates["cnt"].ShouldBe(3L);
        await sql.DidNotReceiveWithAnyArgs().ExecuteQueryBufferedAsync(default!, default!, default);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Trait("Category", "Security")]
    public async Task Aggregation_NonSqlSource_WithARowPolicyThatNeedsADatabase_IsRefusedBeforeTheRead(bool mandatory)
    {
        var executor = new CountingExecutor(3, DataSourceType.HttpDeclarative);
        var keySource = Policy.Enforcement.EffectiveTablePolicyTests.KeySourcePolicy();
        var decision = mandatory ? Decision().WithMandatoryPredicate(keySource, ["vf_keys"]) : Decision().WithAdditionalRowPolicy(keySource);
        var (service, _, _) = Create([], executor, type: DataSourceType.HttpDeclarative);

        await Should.ThrowAsync<Autheris.Domain.Exceptions.GatewayForbiddenException>(() => service.ExecuteAggregationAsync(Principal(), Query() with { PreEvaluatedDecision = decision.AsPdpEvaluated() }));

        executor.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task Aggregation_PlannerCutsGroups_SetsTruncated()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create([SqlRow("A", 5), SqlRow("B", 4), SqlRow("C", 3)], executor, maxGroups: 2);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Metadata.Truncated.ShouldBeTrue();
        result.Groups.Count.ShouldBe(2);
        requests.Single().Sql.ShouldEndWith("LIMIT 3");
    }

    [Fact]
    public async Task Aggregation_PlannerReturnsExactlyTheLimit_IsNotTruncated()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create([SqlRow("A", 5), SqlRow("B", 4)], executor, maxGroups: 2);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Metadata.Truncated.ShouldBeFalse();
        result.Groups.Count.ShouldBe(2);
        requests.Single().Sql.ShouldEndWith("LIMIT 3");
    }

    private static IReadOnlyDictionary<string, object?> RawRow(string dept, decimal amount) => new Dictionary<string, object?>
    {
        ["department"] = dept,
        ["amount"] = amount
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_SqlResultTruncatedWithinLimit_SetsMetadataTruncated()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, _) = Create([SqlRow("A", 5), SqlRow("B", 4)], executor, maxGroups: 1000, truncated: true);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Metadata.Truncated.ShouldBeTrue();
        result.Groups.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_SqlResultTruncatedAndSurplusRow_ReturnsAtMostLimitGroupsAndTruncated()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, _) = Create([SqlRow("A", 5), SqlRow("B", 4), SqlRow("C", 3)], executor, maxGroups: 2, truncated: true);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Metadata.Truncated.ShouldBeTrue();
        result.Groups.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_SqlResultNotTruncatedExactLimit_IsNotTruncated()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, _) = Create([SqlRow("A", 5), SqlRow("B", 4)], executor, maxGroups: 2, truncated: false);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Metadata.Truncated.ShouldBeFalse();
        result.Groups.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_FallbackRowsSqlResultTruncated_ThrowsRowCapExceeded()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, _) = Create([RawRow("A", 1m), RawRow("B", 2m)], executor, truncated: true);

        var ex = await Should.ThrowAsync<AggregationRowCapExceededException>(() => service.ExecuteAggregationAsync(Principal(), Query()));

        ex.Message.ShouldBe(AggregationRowCapExceededException.FixedMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_FallbackRowsSqlResultNotTruncated_StillAggregates()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, _) = Create([RawRow("A", 1m), RawRow("A", 2m), RawRow("B", 3m)], executor, truncated: false);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Metadata.Truncated.ShouldBeFalse();
        result.Groups.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_TruncatedSourceWithSmallGroups_DoesNotWeakenSuppression()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, _) = Create([SqlRow("A", 50), SqlRow("B", 1), SqlRow("C", 2)], executor, minGroupSize: 5, truncated: true);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Metadata.Truncated.ShouldBeTrue();
        (result.Metadata.Suppressed || result.Metadata.MergedIntoOther).ShouldBeTrue();
        result.Groups.ShouldNotContain(g => Equals(g.GroupKey.GetValueOrDefault("department"), "B") && !g.IsMergedOther);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_FallbackTruncated_DoesNotRecordAllowedAudit()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var audit = new NullAudit();
        var (service, _, _) = Create([RawRow("A", 1m)], executor, truncated: true, audit: audit);

        await Should.ThrowAsync<AggregationRowCapExceededException>(() => service.ExecuteAggregationAsync(Principal(), Query()));

        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_TypedWhere_SendsGatewayParameters_NotClientParameters()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create([SqlRow("A", 5)], executor);
        var where = TreeFilterClauseBuilder.Build(
            new TreeComparison("department", TreeFilterOperator.Eq, "north"),
            _ => new ColumnRef("department", ColumnValueKind.String));

        await service.ExecuteAggregationAsync(Principal(), Query() with { Where = where });

        var request = requests.Single();
        request.Parameters.ShouldBeNull();
        request.PlannedTableRead.ShouldBeTrue();
        request.Sql.ShouldNotContain("north");
        request.GatewayParameters.ShouldNotBeNull();
        request.GatewayParameters.Keys.ShouldNotBeEmpty();
        request.GatewayParameters.Keys.ShouldAllBe(k => k.TrimStart('@').StartsWith("__gql_tf_", StringComparison.Ordinal));
        request.GatewayParameters.Values.ShouldContain("north");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_PdpPreEvaluatedDecision_IsHandedToThePlannedRead_ForThatTableOnly()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create([SqlRow("A", 5)], executor);
        var query = Query();

        await service.ExecuteAggregationAsync(Principal(), query);

        var planned = requests.Single().PlannedTableDecisions.ShouldNotBeNull();
        planned.Keys.ShouldBe([TableId]);
        planned[TableId].ShouldBeSameAs(query.PreEvaluatedDecision);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_DecisionWithoutPdpProvenance_IsNeverHandedToThePlannedRead()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create([SqlRow("A", 5)], executor);

        await Should.ThrowAsync<Exception>(() => service.ExecuteAggregationAsync(Principal(), Query() with { PreEvaluatedDecision = Decision() }));

        requests.ShouldAllBe(r => r.PlannedTableDecisions == null);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Aggregation_WithoutWhere_SendsNoGatewayParameters()
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create([SqlRow("A", 5)], executor);

        await service.ExecuteAggregationAsync(Principal(), Query());

        requests.Single().GatewayParameters.ShouldBeNull();
        requests.Single().Parameters.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task I398_T_05_MaxKey_MinGroupSize_SuppressesSmallGroups_And_OtherBucketNotReidentifying()
    {
        // A (max) text key goes through the same min-group-size suppression as any key; the groups below k are never returned singly.
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create(
            [SqlRow("big", 50), SqlRow("medium", 20), SqlRow("tiny-1", 1), SqlRow("tiny-2", 2)], executor,
            sourceType: "sqlserver", deptType: "nvarchar(max)", minGroupSize: 5);

        var result = await service.ExecuteAggregationAsync(Principal(), Query());

        result.Groups.Select(g => g.GroupKey["department"]).ShouldNotContain("tiny-1");
        result.Groups.Select(g => g.GroupKey["department"]).ShouldNotContain("tiny-2");
        result.Groups.Select(g => g.GroupKey["department"]).ShouldContain("big");
        requests.Single().ResultByteBudget.ShouldNotBeNull();
        requests.Single().Sql.ToUpperInvariant().ShouldNotContain("CAST");
    }

    /// <summary>Supported SQL dialects read expression columns with chunked string buffering enabled.</summary>
    [Theory]
    [InlineData("PostgreSQL", true)]
    [InlineData("SqlServer", true)]
    public async Task Aggregation_ResultByteBudget_ChunkedReadOnlyOffSqlite(string sourceType, bool chunked)
    {
        var executor = new CountingExecutor(0, DataSourceType.Sql);
        var (service, _, requests) = Create([SqlRow("A", 5)], executor, sourceType: sourceType);

        await service.ExecuteAggregationAsync(Principal(), Query());

        requests.Single().ResultByteBudget!.ChunkedStringRead.ShouldBe(chunked);
    }
}
