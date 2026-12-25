namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>A changed governance epoch does not fail a poll by itself: each read table is decided again against the policy the statement ran under.</summary>
public sealed partial class WebSqlStatementManagerTests
{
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
        TablePolicySnapshots.Capture(meta, TableAccessDecision.Allowed(meta.Identifier, meta.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear)));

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
            ? new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = TablePolicySnapshots.Capture(meta, executed ?? Decision()) }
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

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(2))).State.ShouldBe("FINISHED");
        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(2))).State.ShouldBe("FINISHED");

        pdp.Calls.ShouldBe(1);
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
            (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(2))).State.ShouldBe("FINISHED");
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

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(2))).State.ShouldBe("FINISHED");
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

        (await _manager.GetStatusOrWaitAsync(idA, TestUser, TestOwner, TimeSpan.FromSeconds(2))).State.ShouldBe("FINISHED");
        await AssertNoRowsAsync(idB);
    }

    private const string SemanticSql = "SELECT * FROM semantic.dbo.orders_model";
    private static readonly TableIdentifier SemanticModel = new("semantic", "dbo", "orders_model");

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_WithBackingTablesUnchanged_ServesTheRowsAfterAnEpochChange()
    {
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), BothTables(), SemanticSql, composedOf: [SemanticModel]);
        ServeTables(meta => AllowOnly(meta, new TableIdentifier("x", "y", "z")));
        store.Epoch = 2;
        provider.InvalidateAll();

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(2))).State.ShouldBe("FINISHED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_WithOneBackingTableRevoked_ServesNoRowsAfterAnEpochChange()
    {
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), BothTables(), SemanticSql, composedOf: [SemanticModel]);
        ServeTables(meta => AllowOnly(meta, OtherTable));
        store.Epoch = 2;
        provider.InvalidateAll();

        await AssertNoRowsAsync(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStatement_WithAnUnreportedBackingTable_ServesNoRowsAfterAnEpochChange()
    {
        var onlyFirst = new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = SnapshotOf(BigTableMeta()) };
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>(), onlyFirst, SemanticSql, [BigTable, OtherTable], [SemanticModel]);
        ServeTables(meta => AllowOnly(meta, new TableIdentifier("x", "y", "z")));
        store.Epoch = 2;
        provider.InvalidateAll();

        await AssertNoRowsAsync(id);
    }

    private async Task AssertNoRowsAsync(string id)
    {
        var status = await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        status.Data.ShouldBeNull();
    }

    private sealed class CountingDecisionPoint(Func<TableMetadata, TableAccessDecision> decideTable) : IAccessDecisionPoint
    {
        public CountingDecisionPoint(Func<TableAccessDecision> decide) : this(_ => decide()) { }

        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(decideTable(request.Object));
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
