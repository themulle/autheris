namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>A changed governance epoch does not fail a poll by itself: each read table is decided again against the policy the statement ran under.</summary>
public sealed partial class WebSqlStatementManagerTests
{
    private readonly TableInvalidationLog _tableEpochs = new();

    private static readonly TableIdentifier BigTable = new("default", "dbo", "big_table");

    private static TableMetadata BigTableMeta(bool active = true) => new()
    {
        Table = new Table { SourceType = "SqlServer", SourceName = "default", SchemaName = "dbo", TableName = "big_table", IsActive = active },
        Identifier = BigTable,
        Columns = [new TableColumn { ColumnName = "id" }, new TableColumn { ColumnName = "name" }]
    };

    private static readonly TableIdentifier OtherTable = new("default", "dbo", "other_table");

    private static TableMetadata OtherTableMeta() => new()
    {
        Table = new Table { SourceType = "SqlServer", SourceName = "default", SchemaName = "dbo", TableName = "other_table", IsActive = true },
        Identifier = OtherTable,
        Columns = [new TableColumn { ColumnName = "id" }]
    };

    private static AsyncJobTablePolicySnapshot SnapshotOf(TableMetadata meta) =>
        StoredResultGate.Capture(meta, TableAccessDecision.Allowed(meta.Identifier, meta.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear)));

    private const string JoinSql = "SELECT a.id FROM default.dbo.big_table a JOIN default.dbo.other_table b ON a.id = b.id";

    private void ServeTables(Func<TableMetadata, TableAccessDecision> decide)
    {
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(new CountingDecisionPoint(decide));
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(BigTableMeta(), OtherTableMeta()));
    }

    private static TableAccessDecision AllowOnly(TableMetadata meta, TableIdentifier revoked) =>
        meta.Identifier == revoked
            ? TableAccessDecision.Denied(meta.Identifier, "NO_GRANT")
            : TableAccessDecision.Allowed(meta.Identifier, meta.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear));

    private static Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> BothTables() =>
        new() { [BigTable] = SnapshotOf(BigTableMeta()), [OtherTable] = SnapshotOf(OtherTableMeta()) };

    private static TableAccessDecision Decision(string? rowFilter = null, ColumnAccessLevel name = ColumnAccessLevel.Clear) =>
        TableAccessDecision.Allowed(
            BigTable,
            new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear, ["name"] = name },
            rowFilter,
            hasUnconstrainedColumnAllow: false);

    private async Task<(string Id, StubEpochStore Store, Autheris.Application.Governance.Caching.GovernanceEpochProvider Provider, CountingDecisionPoint Pdp)> RunAndChangeEpochAsync(
        Func<TableAccessDecision> current, bool active = true, bool captured = true, TableAccessDecision? executed = null)
    {
        var meta = BigTableMeta();
        var snapshots = captured
            ? new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = StoredResultGate.Capture(meta, executed ?? Decision()) }
            : null;
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), snapshots);
        var pdp = new CountingDecisionPoint(current);
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(pdp);
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(BigTableMeta(active)));
        store.Epoch = 2;
        provider.InvalidateAll();
        return (id, store, provider, pdp);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnrelatedEpochChange_StillServesTheRows_AndDecidesOnlyOnce()
    {
        var (id, _, _, pdp) = await RunAndChangeEpochAsync(() => Decision());

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");

        pdp.Calls.ShouldBe(1);
    }

    private void ShowTables(params string[] names)
    {
        var tables = names.Select(n => Wp0.Table("sales", n, columns: ["id"])).ToArray();
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(tables);
        var repository = Wp0.Tables(tables);
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(repository);
        _serviceProvider.GetService(typeof(Autheris.Application.Catalog.Discovery.IDiscoveryService)).Returns(visibility.Discovery);
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(visibility.DecisionPoint);
    }

    /// <summary>A grant that ends by its date writes nothing: the answer is asked again after the same time as the rows of a table.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task Metadata_answer_ends_with_a_grant_that_ends_by_its_date()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        _serviceProvider.GetService(typeof(TimeProvider)).Returns(time);
        using var governance = new Autheris.Application.Governance.Caching.GovernanceEpochProvider(new StubEpochStore());
        _serviceProvider.GetService(typeof(Autheris.Application.Governance.Caching.GovernanceEpochProvider)).Returns(governance);
        _serviceProvider.GetService(typeof(IEpochValidationService)).Returns(_tableEpochs);
        ShowTables("t1", "t2");
        var request = new GovernedSqlQueryRequest("SELECT TABLE_NAME FROM system.jdbc.tables", Transport: SqlTransports.Trino);
        var id = (await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TimeSpan.FromSeconds(10))).StatementId;
        async Task<string> StateAsync() => (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(10))).State;

        time.Advance(WebSqlStatementBinding.RecheckInterval);
        (await StateAsync()).ShouldBe("FINISHED");
        ShowTables("t1");
        (await StateAsync()).ShouldBe("FINISHED", "the pages of one fetch share a check");
        time.Advance(WebSqlStatementBinding.RecheckInterval);
        (await StateAsync()).ShouldBe("FAILED");
    }

    /// <summary>The statement is asked again with everything the first answer depended on: the session of the client, its parameters and the described output.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT TABLE_NAME FROM jdbc.tables", false, "t1,t2", true)]
    [InlineData("SELECT TABLE_NAME FROM jdbc.tables", false, "t2", false)]
    [InlineData("SELECT TABLE_NAME FROM system.jdbc.tables WHERE TABLE_NAME = @name", false, "t1", true)]
    [InlineData("SELECT TABLE_NAME FROM system.jdbc.tables WHERE TABLE_NAME = @name", false, "t2", false)]
    [InlineData("SELECT TABLE_NAME FROM jdbc.tables", true, "t1,t2,t3", true)]
    [InlineData("SELECT TABLE_NAME FROM jdbc.tables", true, "t2", false)]
    public async Task Metadata_answer_is_asked_again_with_the_session_and_the_parameters(string sql, bool describeOutput, string visibleNow, bool served)
    {
        using var governance = new Autheris.Application.Governance.Caching.GovernanceEpochProvider(new StubEpochStore());
        _serviceProvider.GetService(typeof(Autheris.Application.Governance.Caching.GovernanceEpochProvider)).Returns(governance);
        _serviceProvider.GetService(typeof(IEpochValidationService)).Returns(_tableEpochs);
        ShowTables("t1", "t2");
        var request = new GovernedSqlQueryRequest(sql, Parameters: new Dictionary<string, object?> { ["name"] = "t1" }, Transport: SqlTransports.Trino)
        {
            TrinoSession = new Autheris.Application.Sql.TrinoSession("system", "jdbc") { DescribeOutput = describeOutput }
        };
        var first = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TimeSpan.FromSeconds(10));
        first.State.ShouldBe("FINISHED", first.Failure?.ToString());
        first.Data!.Count.ShouldBeGreaterThan(0);

        ShowTables(visibleNow.Split(','));
        await _tableEpochs.InvalidateEpochAsync(OtherTable);
        var status = await _manager.GetStatusOrWaitAsync(first.StatementId, TestUser, TestOwner, TimeSpan.FromSeconds(10));

        status.State.ShouldBe(served ? "FINISHED" : "FAILED");
        (status.Data?.Count ?? 0).ShouldBe(served ? first.Data.Count : 0);
    }

    /// <summary>
    /// A metadata answer reads no table under a policy. After an epoch change the statement is asked again: the stored rows are served while the
    /// caller may still see each of them, whether or not others were added.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("t1,t2", true)]
    [InlineData("t1,t2,t3", true)]
    [InlineData("t1", false)]
    [InlineData("", false)]
    public async Task Metadata_answer_is_served_after_an_epoch_change_while_its_rows_are_still_visible(string visibleNow, bool served)
    {
        var store = new StubEpochStore();
        using var provider = new Autheris.Application.Governance.Caching.GovernanceEpochProvider(store);
        _serviceProvider.GetService(typeof(Autheris.Application.Governance.Caching.GovernanceEpochProvider)).Returns(provider);
        ShowTables("t1", "t2");
        var request = new GovernedSqlQueryRequest("SELECT TABLE_NAME FROM system.jdbc.tables", Transport: SqlTransports.Trino);
        var id = (await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TimeSpan.FromSeconds(10))).StatementId;

        ShowTables(visibleNow.Split(',', StringSplitOptions.RemoveEmptyEntries));
        store.Epoch = 2;
        provider.InvalidateAll();
        var status = await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(10));

        status.State.ShouldBe(served ? "FINISHED" : "FAILED");
        (status.Data?.Count ?? 0).ShouldBe(served ? 2 : 0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("changed", false)]
    [InlineData("revoked", false)]
    [InlineData("other table", true)]
    [InlineData("same access", true)]
    public async Task GrantWrite_RaisesOnlyTheTableEpoch_AndTheRowsAreServedOnlyWithTheSameAccess(string write, bool served)
    {
        var current = Decision();
        var pdp = new CountingDecisionPoint(() => current);
        var snapshots = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = StoredResultGate.Capture(BigTableMeta(), Decision()) };
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), snapshots);
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(pdp);
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(BigTableMeta()));
        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        pdp.Calls.ShouldBe(0, "nothing was written since the execution");

        // the governance epoch stays the same
        current = write switch
        {
            "changed" => Decision(name: ColumnAccessLevel.Mask),
            "revoked" => TableAccessDecision.Denied(BigTable, "NO_GRANT"),
            _ => current
        };
        await _tableEpochs.InvalidateEpochAsync(write == "other table" ? OtherTable : BigTable);

        if (served)
        {
            (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        }
        else
        {
            await AssertNoRowsAsync(id);
        }

        pdp.Calls.ShouldBe(write == "other table" ? 0 : 1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GrantThatEndsByItsDate_WritesNothing_AndTheRowsAreNotServedAnyLonger()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        _serviceProvider.GetService(typeof(TimeProvider)).Returns(time);
        var end = time.GetUtcNow().AddMinutes(1);
        var snapshots = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = StoredResultGate.Capture(BigTableMeta(), Decision()) };
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), snapshots);
        var pdp = new CountingDecisionPoint(() => time.GetUtcNow() < end ? Decision() : TableAccessDecision.Denied(BigTable, "NO_GRANT"));
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(pdp);
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(BigTableMeta()));

        time.Advance(WebSqlStatementBinding.RecheckInterval);
        for (var page = 0; page < 20; page++)
        {
            (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        }

        pdp.Calls.ShouldBe(1, "the pages of one fetch share a check");
        time.Advance(TimeSpan.FromMinutes(1));
        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableWithoutARecordedPolicy_DoesNotKeepTheOthersFromBeingCheckedByTime()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        _serviceProvider.GetService(typeof(TimeProvider)).Returns(time);
        var onlyFirst = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = StoredResultGate.Capture(BigTableMeta(), Decision()) };
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), onlyFirst, JoinSql);
        var current = Decision();
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(new CountingDecisionPoint(() => current));
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(BigTableMeta()));

        time.Advance(WebSqlStatementBinding.RecheckInterval);
        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");

        current = TableAccessDecision.Denied(BigTable, "NO_GRANT"); // the grant ended by its date
        time.Advance(WebSqlStatementBinding.RecheckInterval);
        await AssertNoRowsAsync(id);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task StatementWithoutAPolicyPerTable_IsServedOnlyWhileNothingIsWritten(bool written, bool served)
    {
        // metadata statements and procedure calls: there is no table decision to compare
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>());
        if (written)
        {
            await _tableEpochs.InvalidateEpochAsync(OtherTable);
        }

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe(served ? "FINISHED" : "FAILED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnreadableInvalidationLog_DecidesAgainOnEveryPoll()
    {
        var pdp = new CountingDecisionPoint(() => Decision());
        _tableEpochs.IsReadable = false;
        var snapshots = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = StoredResultGate.Capture(BigTableMeta(), Decision()) };
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), snapshots);
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(pdp);
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(BigTableMeta()));

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        var first = pdp.Calls;
        first.ShouldBeGreaterThan(0);
        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");

        pdp.Calls.ShouldBeGreaterThan(first);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("EU", true)]
    [InlineData("US", false)]
    public async Task RowScopeWithAnotherValueAfterAnEpochChange_ServesNoRows(string current, bool served)
    {
        // The filter has the same text and the same parameter name for every value.
        static TableAccessDecision Scoped(string region)
        {
            var namer = new Autheris.Application.Sql.Policy.PolicyParameterNamer();
            var predicate = TrinoSqlEngine.Governance.PolicyPredicate.Create(
                new TrinoSqlEngine.Ast.Nodes.BinaryExpression(
                    Autheris.Application.Sql.Policy.PolicyParameterNamer.Column("name"),
                    TrinoSqlEngine.Ast.Nodes.BinaryOperator.Equal,
                    namer.Add(new TrinoSqlEngine.Governance.PolicyValue(region, TrinoSqlEngine.Ast.Emit.SqlParameterType.String))),
                namer.Values);
            return Decision().WithAdditionalRowPolicy(new Autheris.Application.Policy.PolicyPredicateRowPolicy(
                predicate, TrinoSqlEngine.TargetSqlDialect.SqlServer, new Autheris.Application.Sql.Policy.PolicyPredicateRenderer()));
        }

        var (id, _, _, _) = await RunAndChangeEpochAsync(() => Scoped(current), executed: Scoped("EU"));

        if (served)
        {
            (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        }
        else
        {
            await AssertNoRowsAsync(id);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RevokedGrantAfterAnEpochChange_ServesNoRows()
    {
        var (id, _, _, _) = await RunAndChangeEpochAsync(() => TableAccessDecision.Denied(BigTable, "NO_GRANT"));

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NewMaskAfterAnEpochChange_ServesNoRows()
    {
        var (id, _, _, _) = await RunAndChangeEpochAsync(() => Decision(name: ColumnAccessLevel.Mask));

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ChangedRowFilterAfterAnEpochChange_ServesNoRows()
    {
        var (id, _, _, _) = await RunAndChangeEpochAsync(() => Decision(rowFilter: "\"id\" = 1"));

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeactivatedTableAfterAnEpochChange_ServesNoRows()
    {
        var (id, _, _, _) = await RunAndChangeEpochAsync(() => Decision(), active: false);

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NoPolicyCapturedForTheStatement_ServesNoRowsAfterAnEpochChange()
    {
        var (id, _, _, _) = await RunAndChangeEpochAsync(() => Decision(), captured: false);

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DecisionThatThrowsAfterAnEpochChange_ServesNoRows()
    {
        var (id, _, _, _) = await RunAndChangeEpochAsync(() => throw new InvalidOperationException("unavailable"));

        await AssertNoRowsAsync(id);
    }

    /// <summary>A store that fails for a moment is asked once more; the log names the reason and the table, never the text of the exception.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("exception", 1, true)]
    [InlineData("exception", 2, false)]
    [InlineData("transient denial", 1, true)]
    [InlineData("transient denial", 2, false)]
    public async Task ShortFailureOfTheDecision_IsAskedOnceMore_AndNeverServesTheRowsByItself(string failure, int failures, bool served)
    {
        using var logs = new Autheris.Tests.Unit.ConsentRequests.CapturingLoggerProvider();
        using var factory = new Microsoft.Extensions.Logging.LoggerFactory([logs]);
        _serviceProvider.GetService(typeof(Microsoft.Extensions.Logging.ILoggerFactory)).Returns(factory);
        var calls = 0;
        var (id, _, _, _) = await RunAndChangeEpochAsync(() => ++calls > failures ? Decision()
            : failure == "exception" ? throw new InvalidOperationException("secret value")
            : TableAccessDecision.Denied(BigTable, "store") with { IsTransientFailure = true, Reasons = [new DecisionReason(DecisionStep.DefaultDeny, "STORE_UNAVAILABLE", "Store", null)] });

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe(served ? "FINISHED" : "FAILED");

        calls.ShouldBe(2);
        var lines = logs.Entries.Select(static e => $"{e.Message} {e.Exception}").Where(static l => l.Contains("stored result", StringComparison.Ordinal)).ToList();
        lines.Count.ShouldBe(served ? 0 : 1);
        lines.ShouldAllBe(l => l.Contains(failure == "exception" ? "InvalidOperationException" : "Denied STORE_UNAVAILABLE", StringComparison.Ordinal) && !l.Contains("secret", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CrossSourceStatement_WithOnlyTheSecondGrantRevoked_ServesNoRowsAfterAnEpochChange()
    {
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), BothTables(), JoinSql);
        ServeTables(meta => AllowOnly(meta, OtherTable));
        store.Epoch = 2;
        provider.InvalidateAll();

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CrossSourceStatement_WithBothGrantsUnchanged_ServesTheRowsAfterAnEpochChange()
    {
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), BothTables(), JoinSql);
        ServeTables(meta => AllowOnly(meta, new TableIdentifier("x", "y", "z")));
        store.Epoch = 2;
        provider.InvalidateAll();

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PathThatOmitsAReferencedTable_ServesNoRowsAfterAnEpochChange()
    {
        // the statement references two tables; the path reports only the first and does not know about the second
        var onlyFirst = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = SnapshotOf(BigTableMeta()) };
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), onlyFirst, JoinSql);
        ServeTables(meta => AllowOnly(meta, new TableIdentifier("x", "y", "z")));
        store.Epoch = 2;
        provider.InvalidateAll();

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PathThatResolvedMoreTablesThanItReported_ServesNoRowsAfterAnEpochChange()
    {
        var onlyFirst = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = SnapshotOf(BigTableMeta()) };
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), onlyFirst, "SELECT * FROM default.dbo.big_table", [BigTable, OtherTable]);
        ServeTables(meta => AllowOnly(meta, new TableIdentifier("x", "y", "z")));
        store.Epoch = 2;
        provider.InvalidateAll();

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ConcurrentStatements_NeverCollectEachOthersTables()
    {
        var (idA, store, provider) = await SubmitRunningStatementAsync(
            new TaskCompletionSource<GovernedSqlResult>(),
            new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = SnapshotOf(BigTableMeta()) });
        var idB = await SubmitStatementAsync(
            new TaskCompletionSource<GovernedSqlResult>(),
            new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [OtherTable] = SnapshotOf(OtherTableMeta()) },
            "SELECT * FROM default.dbo.other_table", null);
        ServeTables(meta => AllowOnly(meta, OtherTable));
        store.Epoch = 2;
        provider.InvalidateAll();

        (await _manager.GetStatusOrWaitAsync(idA, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        await AssertNoRowsAsync(idB);
    }

    private static readonly TableIdentifier NoTable = new("x", "y", "z");

    /// <summary>What happens to a product between the statement and the next request for its rows.</summary>
    public enum ProductEvent
    {
        UnrelatedWrite, GrantRevoked, DefinitionChanged, SourceMaskChanged, BaseColumnClassified, BaseColumnMasked, BaseObjectInactive, Retired
    }

    /// <summary>
    /// A statement names a product by its short name; its policy is recorded under the catalog identity. The rows are served while a new read
    /// would return rows of the same state of the product: a class or mask of a base column counts before the next load stores it.
    /// </summary>
    [Theory]
    [InlineData(ProductEvent.UnrelatedWrite, true)]
    [InlineData(ProductEvent.GrantRevoked, false)]
    [InlineData(ProductEvent.DefinitionChanged, false)]
    [InlineData(ProductEvent.SourceMaskChanged, false)]
    [InlineData(ProductEvent.BaseColumnClassified, false)]
    [InlineData(ProductEvent.BaseColumnMasked, false)]
    [InlineData(ProductEvent.BaseObjectInactive, false)]
    [InlineData(ProductEvent.Retired, false)]
    [Trait("Category", "Security")]
    public async Task ProductStatement_FollowsTheProductAfterAnEpochChange(ProductEvent change, bool served)
    {
        var baseTable = new TableIdentifier("sales", "dbo", "orders");
        var executed = new DataProduct(
            Guid.NewGuid(), "shared", "orders", DataProductKind.View, "select 1", "h1", [baseTable],
            [new DataProductColumn("id", "int", ProductColumnClass.NonPii, [new ColumnLineage(baseTable, "id")], null, null)],
            new Sid("S-1-5-21-1-1"), ProductCreatorAuthority.BaseOwner, DataProductStatus.Active, null, new LoadSettings(LoadMode.Live), ProductLimits.Default, null);
        var now = change switch
        {
            ProductEvent.DefinitionChanged => executed with { DefinitionHash = "h2" },
            ProductEvent.SourceMaskChanged => executed with { Columns = [executed.Columns[0] with { SourceProtection = "m1" }] },
            ProductEvent.Retired => executed with { Status = DataProductStatus.Retired },
            _ => executed
        };
        var baseColumn = new CatalogColumnInfo("id", "int", change == ProductEvent.BaseColumnClassified)
        {
            Protection = change == ProductEvent.BaseColumnMasked ? "HASH" : null
        };
        var product = BigTableMeta() with { Identifier = ProductSource.ObjectOf("shared", "orders") };
        TableAccessDecision DecisionOf(DataProduct state) =>
            AllowOnly(product, NoTable) with { ProductBinding = ProductResultBinding.Of(state) };
        var snapshots = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [product.Identifier] = StoredResultGate.Capture(product, DecisionOf(executed)) };
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), snapshots, "SELECT id FROM products.shared.orders");
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(new CountingDecisionPoint(
            (TableMetadata _) => change == ProductEvent.GrantRevoked ? AllowOnly(product, product.Identifier) : DecisionOf(now)));
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(product));
        ServeProduct(now, baseColumn, baseActive: change != ProductEvent.BaseObjectInactive);
        store.Epoch = 2;
        provider.InvalidateAll();

        if (served)
        {
            (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
        }
        else
        {
            await AssertNoRowsAsync(id);
        }
    }

    private void ServeProduct(DataProduct product, CatalogColumnInfo baseColumn, bool baseActive)
    {
        _serviceProvider.GetService(typeof(IDataProductRepository)).Returns(Autheris.Tests.Unit.Security.NullFake.Create<IDataProductRepository>((m, _) =>
            m.Name == nameof(IDataProductRepository.GetProductAsync) ? Task.FromResult<DataProduct?>(product) : Autheris.Tests.Unit.Security.NullFake.UseDefault));
        _serviceProvider.GetService(typeof(IProductBaseObjectCheck)).Returns(new BaseObjects(baseActive));
        _serviceProvider.GetService(typeof(IProductCatalogColumns)).Returns(new BaseColumns(baseColumn));
    }

    private const string SemanticSql = "SELECT * FROM semantic.orders_model";
    private static readonly TableIdentifier SemanticModel = SemanticVirtualTables.IdentifierFor("orders_model");
    private static readonly Autheris.Domain.Model.DbtMetric Revenue = new("revenue", "simple", null, null, null, null, [], ["amount"], new Dictionary<string, string>());
    private static readonly Autheris.Domain.Model.DbtMetric Cost = new("cost", "simple", null, null, null, null, [], ["cost"], new Dictionary<string, string>());

    private static Autheris.Application.Analytics.SemanticModelRead ModelOver(TableMetadata table, bool byMetricGrant = false) =>
        new("orders_model", table.Identifier, [Revenue], [Cost], SnapshotOf(table), Autheris.Application.Analytics.SemanticGroupSizeBasis.Of(table, byMetricGrant));

    private static IReadOnlyList<Autheris.Application.Analytics.SemanticModelRead> BothModels() => [ModelOver(BigTableMeta()), ModelOver(OtherTableMeta())];

    private static Consent GrantOn(TableIdentifier name, ConsentEffect effect) => new()
    {
        Id = Guid.NewGuid(), TableIdentifier = name, Effect = effect, GranteeSid = new Sid("user-abc"),
        ValidFrom = DateTimeOffset.UtcNow.AddMinutes(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(1)
    };

    private void ServeConsents(params Consent[] consents) =>
        _serviceProvider.GetService(typeof(IConsentRepository)).Returns(Autheris.Tests.Unit.Security.NullFake.Create<IConsentRepository>((m, _) => m.Name switch
        {
            nameof(IConsentRepository.GetAllActiveConsentsForSubjectsAsync) => Task.FromResult<IReadOnlyList<Consent>>(consents),
            nameof(IConsentRepository.GetActiveConsentsForSubjectsAsync) => Task.FromResult<IReadOnlyList<Consent>>([]),
            _ => Autheris.Tests.Unit.Security.NullFake.UseDefault
        }));

    [Theory]
    [InlineData(SemanticSql)]
    [InlineData("SELECT * FROM semantic.dbo.orders_model")]
    [InlineData("SELECT region, revenue FROM semantic.metrics GROUP BY region")]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_WithBackingTablesUnchanged_ServesTheRowsAfterAnEpochChange(string sql)
    {
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), BothTables(), sql, models: BothModels());
        ServeTables(meta => AllowOnly(meta, NoTable));
        ServeConsents();
        store.Epoch = 2;
        provider.InvalidateAll();

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
    }

    /// <summary>A Deny on the model, a metric or an input metric ends the result; one on another metric does not.</summary>
    [Theory]
    [InlineData("model", false)]
    [InlineData("revenue", false)]
    [InlineData("cost", false)]
    [InlineData("margin", true)]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_FollowsADenyOnTheModelAndItsMetrics(string denied, bool served)
    {
        var name = denied == "model" ? SemanticModel : new TableIdentifier("metric", "default", $"metric:{denied}");
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), BothTables(), SemanticSql, models: BothModels());
        ServeTables(meta => AllowOnly(meta, NoTable));
        ServeConsents(GrantOn(name, ConsentEffect.Deny));

        // A grant record raises the epoch of its own object only, which is none of the tables the statement read.
        await _tableEpochs.InvalidateEpochAsync(name);

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe(served ? "FINISHED" : "FAILED");
    }

    /// <summary>A caller whose only grant is one on the metric keeps the result; the backing table alone would refuse him.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_WithAGrantOnTheMetricOnly_FollowsThatGrant(bool granted)
    {
        var table = BigTableMeta();
        var tables = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [table.Identifier] = SnapshotOf(table) };
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), tables, SemanticSql, models: [ModelOver(table, byMetricGrant: true)]);
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(new CountingDecisionPoint((AccessRequest request) =>
            request.SupplementalConsents is { Count: > 0 }
                ? AllowOnly(request.Object, NoTable)
                : TableAccessDecision.Denied(request.Object.Identifier, "NO_GRANT") with { DenialKind = TableAccessDenialKind.ConsentMissing }));
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(table));
        ServeConsents(granted ? [GrantOn(new TableIdentifier("metric", "default", "metric:revenue"), ConsentEffect.Allow)] : []);
        store.Epoch = 2;
        provider.InvalidateAll();

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe(granted ? "FINISHED" : "FAILED");
    }

    /// <summary>A new query would leave out more groups, so the finished result with the small groups ends.</summary>
    [Theory]
    [InlineData(null, false, true)]
    [InlineData(20, false, false)]
    [InlineData(null, true, false)]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_FollowsTheMinimumGroupSize(int? minimumNow, bool onlyAMetricGrantNow, bool served)
    {
        var table = BigTableMeta();
        var tables = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [table.Identifier] = SnapshotOf(table) };
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), tables, SemanticSql, models: [ModelOver(table)]);
        _serviceProvider.GetService(typeof(IAccessDecisionPoint)).Returns(new CountingDecisionPoint((AccessRequest request) =>
            onlyAMetricGrantNow && request.SupplementalConsents is not { Count: > 0 }
                ? TableAccessDecision.Denied(request.Object.Identifier, "NO_GRANT") with { DenialKind = TableAccessDenialKind.ConsentMissing }
                : AllowOnly(request.Object, NoTable)));
        _serviceProvider.GetService(typeof(ITableMetadataRepository)).Returns(new InMemoryTableMetadataRepository(table with { MinGroupSize = minimumNow }));
        ServeConsents(GrantOn(new TableIdentifier("metric", "default", "metric:revenue"), ConsentEffect.Allow));
        store.Epoch = 2;
        provider.InvalidateAll();

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe(served ? "FINISHED" : "FAILED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_WithOneBackingTableRevoked_ServesNoRowsAfterAnEpochChange()
    {
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), BothTables(), SemanticSql, models: BothModels());
        ServeTables(meta => AllowOnly(meta, OtherTable));
        ServeConsents();
        store.Epoch = 2;
        provider.InvalidateAll();

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_WithAnUnreportedBackingTable_ServesNoRowsAfterAnEpochChange()
    {
        var onlyFirst = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = SnapshotOf(BigTableMeta()) };
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), onlyFirst, SemanticSql, [BigTable, OtherTable], [ModelOver(BigTableMeta())]);
        ServeTables(meta => AllowOnly(meta, NoTable));
        ServeConsents();
        store.Epoch = 2;
        provider.InvalidateAll();

        await AssertNoRowsAsync(id);
    }

    private async Task AssertNoRowsAsync(string id)
    {
        var status = await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30));

        status.State.ShouldBe("FAILED");
        status.Data.ShouldBeNull();
    }

    private sealed class CountingDecisionPoint(Func<AccessRequest, TableAccessDecision> decideRequest) : IAccessDecisionPoint
    {
        public CountingDecisionPoint(Func<TableMetadata, TableAccessDecision> decideTable) : this((AccessRequest request) => decideTable(request.Object)) { }

        public CountingDecisionPoint(Func<TableAccessDecision> decide) : this((AccessRequest _) => decide()) { }

        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(decideRequest(request));
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class BaseObjects(bool active) : IProductBaseObjectCheck
    {
        public Task<bool> AllActiveAsync(IReadOnlyList<TableIdentifier> baseObjects, CancellationToken ct = default) => Task.FromResult(active);
    }

    private sealed class BaseColumns(CatalogColumnInfo column) : IProductCatalogColumns
    {
        public Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogColumnInfo>?>([column]);
    }

    /// <summary>The table epochs of one node with their invalidation log.</summary>
    private sealed class TableInvalidationLog : IEpochValidationService
    {
        private readonly Autheris.Application.Policy.Services.PolicyInvalidationLog _log = new();

        public bool IsReadable { get; set; } = true;

        public long? InvalidationGeneration => IsReadable ? _log.Generation : null;

        public IReadOnlySet<string>? GetInvalidatedSince(long generation) => _log.InvalidatedSince(generation);

        public ValueTask<long?> GetClusterInvalidationSequenceAsync(CancellationToken ct = default) => ValueTask.FromResult<long?>(0);

        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default)
        {
            _log.Append(table.ToString().ToLowerInvariant());
            return Task.CompletedTask;
        }

        public Task<bool> IsEpochValidAsync(TableIdentifier table, long cachedEpoch, CancellationToken ct = default) => Task.FromResult(true);

        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(1L);

        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.ToDictionary(static t => t, static _ => 1L));
    }
}
