namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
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

    private static TableAccessDecision Decision(string? rowFilter = null, ColumnAccessLevel name = ColumnAccessLevel.Clear) =>
        TableAccessDecision.Allowed(
            BigTable,
            new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear, ["name"] = name },
            rowFilter,
            hasUnconstrainedColumnAllow: false);

    private async Task<(string Id, StubEpochStore Store, Autheris.Application.Governance.Caching.GovernanceEpochProvider Provider, CountingDecisionPoint Pdp)> RunAndChangeEpochAsync(
        Func<TableAccessDecision> current, bool active = true, bool captured = true)
    {
        var meta = BigTableMeta();
        var snapshots = captured
            ? new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [BigTable] = TablePolicySnapshots.Capture(meta, Decision()) }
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

    private async Task AssertNoRowsAsync(string id)
    {
        var status = await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        status.Data.ShouldBeNull();
    }

    private sealed class CountingDecisionPoint(Func<TableAccessDecision> decide) : IAccessDecisionPoint
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(decide());
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
