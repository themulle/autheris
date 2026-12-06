namespace Autheris.Tests.Unit.DataApi;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

/// <summary>Total count and keyset paging of the REST data API (<c>count=true</c>, <c>after</c>, <c>nextCursor</c>).</summary>
public sealed class GovernedDataQueryServiceCountKeysetTests
{
    private static readonly TableIdentifier Customers = new("sales", "dbo", "customers");

    private readonly KeysetCursorEncoder _encoder = new(Enumerable.Repeat((byte)7, 48).ToArray());
    private readonly List<GovernedSqlQueryRequest> _executed = [];
    private int _federatedCalls;

    private static readonly ClaimsPrincipal User = new(new ClaimsIdentity(
        [new Claim("sub", "user-1"), new Claim(ClaimTypes.Sid, "user-1"), new Claim("tenant", "default")], "TestAuth"));

    private static readonly RequestContext Context = new(User, new TenantId("default"));

    private static TableMetadata Metadata(DataSourceType sourceType = DataSourceType.Sql, string[]? requiredFilters = null) =>
        new()
        {
            Identifier = Customers,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "sales",
                SchemaName = "dbo",
                TableName = "customers",
                DataSourceType = sourceType,
                IsActive = true,
                RequiredFilterColumns = [.. requiredFilters ?? []]
            },
            Columns =
            [
                new() { ColumnName = "id", DataType = "int" },
                new() { ColumnName = "name", DataType = "varchar" },
                new() { ColumnName = "region", DataType = "varchar" }
            ],
            PrimaryKeyColumns = ["id"]
        };

    private static TableAccessDecision Decision(ColumnAccessLevel idAccess = ColumnAccessLevel.Clear) =>
        TableAccessDecision.Allowed(
            Customers,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = idAccess,
                ["name"] = ColumnAccessLevel.Clear,
                ["region"] = ColumnAccessLevel.Clear
            },
            hasUnconstrainedColumnAllow: true);

    private GovernedDataQueryService Service(TableMetadata metadata, TableAccessDecision decision, int pageRows = 3, long total = 42) =>
        new(
            new FixedMetadataRepository(metadata),
            new FixedPdp(decision),
            new RecordingSqlService(_executed, pageRows, total),
            new CountingFederatedService(() => _federatedCalls++),
            new NoopMasking(),
            cursorEncoder: _encoder);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Count_UsesGovernedCountStatementWithClientFilter()
    {
        var service = Service(Metadata(), Decision());

        var page = await service.ExecuteQueryAsync(
            new DatasetQueryRequest(Customers, FilterExpression: "region eq 'eu'", Limit: 2) { IncludeTotalCount = true }, Context);

        page.TotalCount.ShouldBe(42);
        var count = _executed.Single(r => r.Sql.Contains("COUNT(*)", StringComparison.Ordinal));
        count.PlannedTableRead.ShouldBeTrue();
        count.Sql.ShouldContain("region");
        count.Sql.ShouldContain("'eu'");
        count.Sql.ShouldNotContain("@cursor", Case.Insensitive);
        _federatedCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Count_NotRequested_RunsNoCountStatement()
    {
        var service = Service(Metadata(), Decision());

        var page = await service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2), Context);

        page.TotalCount.ShouldBeNull();
        _executed.ShouldAllBe(r => !r.Sql.Contains("COUNT(*)", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Count_CrossSource_FailsClosed()
    {
        var service = Service(Metadata(DataSourceType.LakehouseIceberg), Decision());

        await Should.ThrowAsync<TotalCountUnavailableException>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2) { IncludeTotalCount = true }, Context));

        _executed.ShouldBeEmpty();
        _federatedCalls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Count_DeniedTable_NeverCounts()
    {
        var service = Service(Metadata(), TableAccessDecision.Denied(Customers, "no grant"));

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2) { IncludeTotalCount = true }, Context));

        _executed.ShouldBeEmpty();
    }

    [Fact]
    public async Task NextCursor_IssuedInKeyOrder_AndContinuesWithSeek()
    {
        var service = Service(Metadata(), Decision());

        var first = await service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2), Context);
        first.HasMore.ShouldBeTrue();
        first.NextCursor.ShouldNotBeNullOrWhiteSpace();

        _executed.Clear();
        await service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2) { After = first.NextCursor }, Context);

        var page = _executed.Single();
        page.Sql.ShouldContain("\"id\" > @cursor_0");
        page.Parameters!["@cursor_0"].ShouldBe(2L);
    }

    [Fact]
    public async Task NextCursor_NotIssuedForExplicitOrderOrLastPage()
    {
        var service = Service(Metadata(), Decision());

        (await service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, OrderBy: "name", Limit: 2), Context)).NextCursor.ShouldBeNull();
        (await service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 5), Context)).NextCursor.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task After_ForgedCursor_FailsClosedWithoutReading()
    {
        var service = Service(Metadata(), Decision());
        var forged = new KeysetCursorEncoder(Enumerable.Repeat((byte)9, 48).ToArray()).EncodeCursor(
            new Dictionary<string, object?> { ["id"] = 0 },
            KeysetCursorContextFactory.ForDataApi("default", Metadata(), ["id"], "user-1", null, null));

        foreach (var cursor in new[] { "garbage", forged })
        {
            await Should.ThrowAsync<InvalidCursorException>(() =>
                service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2) { After = cursor }, Context));
        }

        _executed.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task After_CursorOfOtherFilterOrCaller_FailsClosed()
    {
        var service = Service(Metadata(), Decision());
        var first = await service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, FilterExpression: "region eq 'eu'", Limit: 2), Context);
        _executed.Clear();

        await Should.ThrowAsync<InvalidCursorException>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, FilterExpression: "region eq 'us'", Limit: 2) { After = first.NextCursor }, Context));

        var otherCaller = new RequestContext(
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "user-2")], "TestAuth")),
            new TenantId("default"));
        await Should.ThrowAsync<InvalidCursorException>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, FilterExpression: "region eq 'eu'", Limit: 2) { After = first.NextCursor }, otherCaller));

        _executed.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task After_CursorOfOtherTableTenantProjectionOrSurface_FailsClosed()
    {
        var metadata = Metadata();
        var service = Service(metadata, Decision());
        var values = new Dictionary<string, object?> { ["id"] = 1 };
        var orders = metadata with { Identifier = new TableIdentifier("sales", "dbo", "orders") };

        var foreign = new[]
        {
            _encoder.EncodeCursor(values, KeysetCursorContextFactory.ForDataApi("default", orders, ["id"], "user-1", null, null)),
            _encoder.EncodeCursor(values, KeysetCursorContextFactory.ForDataApi("other-tenant", metadata, ["id"], "user-1", null, null)),
            _encoder.EncodeCursor(values, KeysetCursorContextFactory.ForDataApi("default", metadata, ["id"], "user-1", null, ["id", "region"])),
            _encoder.EncodeCursor(values, KeysetCursorContextFactory.ForBulkStream("default", metadata, ["id"], "user-1", new BulkTableStreamRequest())),
            _encoder.EncodeCursor(values, KeysetCursorContextFactory.ForGraphQl("default", metadata, ["id"], "user-1", null, null))
        };

        foreach (var cursor in foreign)
        {
            await Should.ThrowAsync<InvalidCursorException>(() =>
                service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2) { After = cursor }, Context));
        }

        _executed.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Count_FilterOnMaskedColumn_IsRejectedWithoutCounting()
    {
        var decision = TableAccessDecision.Allowed(
            Customers,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["name"] = ColumnAccessLevel.Clear,
                ["region"] = ColumnAccessLevel.Mask
            },
            hasUnconstrainedColumnAllow: true);
        var service = Service(Metadata(), decision);

        await Should.ThrowAsync<ArgumentException>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, FilterExpression: "region eq 'eu'", Limit: 2) { IncludeTotalCount = true }, Context));

        _executed.ShouldNotContain(r => r.Sql.Contains("COUNT(*)", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task After_SeekDoesNotSatisfyRequiredFilter()
    {
        var metadata = Metadata(requiredFilters: ["id"]);
        var service = Service(metadata, Decision());
        var cursor = _encoder.EncodeCursor(
            new Dictionary<string, object?> { ["id"] = 5 },
            KeysetCursorContextFactory.ForDataApi("default", metadata, ["id"], "user-1", null, null));

        var ex = await Should.ThrowAsync<Exception>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2) { After = cursor }, Context));

        ex.GetType().Name.ShouldBe("RequiredFilterColumnMissingException");
        _executed.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task After_MaskedKey_KeysetUnavailable()
    {
        var service = Service(Metadata(), Decision(ColumnAccessLevel.Mask));

        (await service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, SelectColumns: ["name"], Limit: 2), Context)).NextCursor.ShouldBeNull();
        _executed.Clear();

        await Should.ThrowAsync<KeysetStreamingUnavailableException>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, Limit: 2) { After = "x" }, Context));
        _executed.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(5, null)]
    [InlineData(0, "name")]
    public async Task After_CombinedWithOffsetOrOrderBy_IsInvalid(int offset, string? orderBy)
    {
        var service = Service(Metadata(), Decision());

        var ex = await Should.ThrowAsync<ArgumentException>(() =>
            service.ExecuteQueryAsync(new DatasetQueryRequest(Customers, OrderBy: orderBy, Limit: 2, Offset: offset) { After = "x" }, Context));

        ex.ShouldNotBeOfType<InvalidCursorException>();
        _executed.ShouldBeEmpty();
    }

    [Fact]
    public void StepUpPayload_UnchangedWithoutCountOrAfter_AndBindsThemWhenSet()
    {
        var plain = new DatasetQueryRequest(Customers, Limit: 2);
        var baseline = GovernedDataQueryService.BuildDataQueryStepUpPayload(plain);

        baseline.ShouldNotContain("|count=");
        baseline.ShouldNotContain("|after=");
        GovernedDataQueryService.BuildDataQueryStepUpPayload(plain with { IncludeTotalCount = true }).ShouldBe(baseline + "|count=1");
        GovernedDataQueryService.BuildDataQueryStepUpPayload(plain with { After = "c1" })
            .ShouldNotBe(GovernedDataQueryService.BuildDataQueryStepUpPayload(plain with { After = "c2" }));
    }

    private sealed class FixedMetadataRepository(TableMetadata metadata) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier identifier, CancellationToken ct = default) => Task.FromResult<TableMetadata?>(metadata);
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>([metadata]);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata m, CancellationToken ct = default) => Task.FromResult(m);
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(TableIdentifier t, IReadOnlyList<string> pk, IReadOnlyList<TableIndexDefinition> idx, IReadOnlyList<KeyColumnDirection>? dir = null, CancellationToken ct = default) => Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class FixedPdp(TableAccessDecision decision) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) => ValueTask.FromResult(decision);
        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) => throw new NotSupportedException();
        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    /// <summary>Records every governed statement; answers a count statement with <c>total</c> and a page with <c>pageRows</c> rows.</summary>
    private sealed class RecordingSqlService(List<GovernedSqlQueryRequest> executed, int pageRows, long total) : IGovernedSqlExecutionService
    {
        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, Func<System.Data.Common.DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            executed.Add(request);
            if (request.Sql.Contains("COUNT(*)", StringComparison.Ordinal))
            {
                var countRow = new Dictionary<string, object?> { [GovernedTableReadPlanner.CountColumnAlias] = total };
                return Task.FromResult(new GovernedSqlResult(request.Sql, [GovernedTableReadPlanner.CountColumnAlias], [countRow], 1, 1));
            }

            var rows = Enumerable.Range(1, pageRows)
                .Select(i => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?> { ["id"] = i, ["name"] = "n" + i, ["region"] = "eu" })
                .ToList();
            return Task.FromResult(new GovernedSqlResult(request.Sql, ["id", "name", "region"], rows, rows.Count, 1));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class CountingFederatedService(Action onCall) : IFederatedQueryExecutionService
    {
        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            onCall();
            return Task.FromResult(new GovernedSqlResult(request.Sql, [], [], 0, 1));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class NoopMasking : IColumnMaskingProvider
    {
        public object? MaskValue(string columnName, object? rawValue, MaskingRule rule) => rawValue;
    }
}
