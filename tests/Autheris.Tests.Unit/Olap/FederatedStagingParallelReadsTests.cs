namespace Autheris.Tests.Unit.Olap;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Olap;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Analysis;
using Xunit;

/// <summary>
/// #2005: cross-source staging reads run concurrently up to <see cref="FederationBudget.MaxParallelSourceReads"/>. The
/// concurrency is bounded, 1 is the sequential path, the first failure cancels the sibling reads and fails the staging closed,
/// and audit records and staged tables keep source order whatever the completion order.
/// </summary>
public sealed class FederatedStagingParallelReadsTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);
    private static readonly string[] Sources = ["ms", "dbx", "pg", "crm", "erp"];

    private delegate Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ReadBehavior(ConnectorSessionContext session, CancellationToken ct);

    [Fact]
    public async Task StageAsync_ConcurrentReads_AreBoundedByMaxParallelSourceReads()
    {
        var fixture = new Fixture();
        var gate = NewGate();
        foreach (var source in Sources)
        {
            fixture.Add(source, async (_, ct) =>
            {
                await gate.Task.WaitAsync(ct);
                return Rows(1);
            });
        }

        var staging = fixture.StageAsync(Budget(parallel: 2));

        (await Eventually.WaitAsync(() => fixture.Probe.InFlight == 2, Timeout)).ShouldBeTrue();
        fixture.Probe.Started.ShouldBe(2, "a third read must wait for a free slot");
        gate.SetResult();
        var staged = await staging.WaitAsync(Timeout);

        fixture.Probe.MaxInFlight.ShouldBe(2);
        staged.Select(s => s.StagingTableName).ShouldBe(fixture.StagingNames);
    }

    [Fact]
    public async Task StageAsync_MaxParallelSourceReadsOne_ReadsSequentiallyAndAuditsEachReadBeforeTheNext()
    {
        var fixture = new Fixture();
        foreach (var source in Sources.Take(3))
        {
            fixture.Add(source, async (_, _) =>
            {
                await Task.Yield();
                return Rows(1);
            });
        }

        var staged = await fixture.StageAsync(Budget(parallel: 1)).WaitAsync(Timeout);

        fixture.Probe.MaxInFlight.ShouldBe(1);
        fixture.Probe.StartOrder.ShouldBe(["ms", "dbx", "pg"]);
        fixture.Probe.AuditsAtStart.ShouldBe([0, 1, 2], "each read starts only after the audit record of the previous read");
        staged.Select(s => s.StagingTableName).ShouldBe(fixture.StagingNames);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StageAsync_SEC1_TotalRowBudgetBreach_CancelsTheSiblingReadsAndFailsClosed()
    {
        var fixture = new Fixture();
        var cancelled = new ConcurrentBag<string>();
        foreach (var source in new[] { "ms", "dbx" })
        {
            fixture.Add(source, async (_, ct) =>
            {
                await WaitForCancellationAsync(source, cancelled, ct);
                return Rows(1);
            });
        }

        fixture.Add("pg", async (_, _) =>
        {
            (await Eventually.WaitAsync(() => fixture.Probe.Started == 3, Timeout)).ShouldBeTrue();
            return Rows(3);
        });

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => fixture.StageAsync(Budget(parallel: 3, maxTotalRows: 2)).WaitAsync(Timeout));

        ex.ErrorCode.ShouldBe("TOTAL_ROW_LIMIT_EXCEEDED");
        cancelled.Order(StringComparer.Ordinal).ShouldBe(["dbx", "ms"]);
        fixture.Audit.Entries.ShouldBeEmpty("no read completed within the budget, so nothing was staged or audited as read");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StageAsync_SEC1_SourceFailure_CancelsTheSiblingReadsAndFailsTheWholeStaging()
    {
        var fixture = new Fixture();
        var cancelled = new ConcurrentBag<string>();
        fixture.Add("ms", async (_, ct) =>
        {
            await WaitForCancellationAsync("ms", cancelled, ct);
            return Rows(1);
        });
        fixture.Add("dbx", async (_, _) =>
        {
            (await Eventually.WaitAsync(() => fixture.Probe.Started == 3, Timeout)).ShouldBeTrue();
            throw new InvalidOperationException("source dbx unavailable");
        });
        fixture.Add("pg", async (_, ct) =>
        {
            await WaitForCancellationAsync("pg", cancelled, ct);
            return Rows(1);
        });

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => fixture.StageAsync(Budget(parallel: 3)).WaitAsync(Timeout));

        ex.Message.ShouldBe("source dbx unavailable");
        cancelled.Order(StringComparer.Ordinal).ShouldBe(["ms", "pg"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StageAsync_SEC1_CompletedSiblingOfAFailedRead_IsAuditedButNeverStaged()
    {
        var fixture = new Fixture();
        var msDone = NewGate();
        fixture.Add("ms", async (_, _) =>
        {
            await Task.Yield();
            msDone.SetResult();
            return Rows(1);
        });
        fixture.Add("dbx", async (_, _) =>
        {
            await msDone.Task;
            throw new InvalidOperationException("source dbx unavailable");
        });

        await Should.ThrowAsync<InvalidOperationException>(() => fixture.StageAsync(Budget(parallel: 2)).WaitAsync(Timeout));

        // The completed read left its source and is audited; the staging as a whole fails, so no staged table is ever queried.
        fixture.Audit.Entries.Select(e => e.TargetTable).ShouldBe([fixture.Identifier("ms").ToString()]);
    }

    [Fact]
    public async Task StageAsync_ConcurrentFailures_ReportTheErrorOfTheFirstSourceInSourceOrder()
    {
        var fixture = new Fixture();
        var dbxFailed = NewGate();
        fixture.Add("ms", async (_, _) =>
        {
            // ignores the sibling cancellation: fails on its own, after the later source failed first
            await dbxFailed.Task;
            throw new InvalidOperationException("source ms unavailable");
        });
        fixture.Add("dbx", async (_, _) =>
        {
            await Task.Yield();
            dbxFailed.SetResult();
            throw new InvalidOperationException("source dbx unavailable");
        });

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => fixture.StageAsync(Budget(parallel: 2)).WaitAsync(Timeout));

        ex.Message.ShouldBe("source ms unavailable");
    }

    [Fact]
    public async Task StageAsync_ReversedCompletionOrder_KeepsAuditRecordsAndStagedTablesInSourceOrder()
    {
        var fixture = new Fixture();
        var completed = new ConcurrentQueue<string>();
        var pgDone = NewGate();
        var dbxDone = NewGate();
        fixture.Add("ms", async (_, ct) =>
        {
            await dbxDone.Task.WaitAsync(ct);
            completed.Enqueue("ms");
            return Rows(1);
        });
        fixture.Add("dbx", async (_, ct) =>
        {
            await pgDone.Task.WaitAsync(ct);
            completed.Enqueue("dbx");
            dbxDone.SetResult();
            return Rows(2);
        });
        fixture.Add("pg", async (_, _) =>
        {
            await Task.Yield();
            completed.Enqueue("pg");
            pgDone.SetResult();
            return Rows(3);
        });

        var staged = await fixture.StageAsync(Budget(parallel: 3)).WaitAsync(Timeout);

        completed.ShouldBe(["pg", "dbx", "ms"]);
        fixture.Audit.Entries.Select(e => e.TargetTable).ShouldBe(Sources.Take(3).Select(s => fixture.Identifier(s).ToString()));
        staged.Select(s => s.StagingTableName).ShouldBe(fixture.StagingNames);
        staged.Select(s => s.GovernedRows.Count).ShouldBe([1, 2, 3]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StageAsync_SEC2_ConcurrentReads_EachUseTheirOwnDecisionAndWriteTheirOwnAuditRecord()
    {
        var fixture = new Fixture();
        var gate = NewGate();
        var sessions = new ConcurrentDictionary<string, ConnectorSessionContext>();
        foreach (var source in Sources)
        {
            fixture.Add(source, async (session, ct) =>
            {
                sessions.TryAdd(source, session).ShouldBeTrue("one session per source read");
                await gate.Task.WaitAsync(ct);
                return Rows(1);
            });
        }

        var staging = fixture.StageAsync(Budget(parallel: Sources.Length));
        (await Eventually.WaitAsync(() => fixture.Probe.InFlight == Sources.Length, Timeout)).ShouldBeTrue();
        gate.SetResult();
        await staging.WaitAsync(Timeout);

        foreach (var request in fixture.Requests)
        {
            var source = request.Metadata.Identifier.Domain;
            sessions[source].AccessDecision.ShouldBeSameAs(request.Decision);
        }

        sessions.Values.Distinct().Count().ShouldBe(Sources.Length, "no session is shared across source reads");
        fixture.Audit.Entries.Select(e => e.TargetTable).ShouldBe(fixture.Requests.Select(r => r.Metadata.Identifier.ToString()));
    }

    [Fact]
    public async Task StageAsync_KeySetDrivenTable_StartsAfterItsDrivingTableIsStaged_WhileIndependentReadsRunConcurrently()
    {
        var fixture = new Fixture();
        fixture.Add("ms", async (_, _) =>
        {
            // the driving table waits until the independent read runs alongside it
            (await Eventually.WaitAsync(() => fixture.Probe.StartOrder.Contains("pg"), Timeout)).ShouldBeTrue();
            return Rows(2);
        });
        fixture.Add("pg", async (_, _) =>
        {
            await Task.Yield();
            return Rows(1);
        });
        fixture.Add("dbx", async (_, _) =>
        {
            await Task.Yield();
            return Rows(1);
        }, keySet: new KeySetPlanInfo(fixture.StagingName("ms"), fixture.Identifier("ms"), "id", "id"));

        // source order: the driving table, an independent table, then the driven table
        var staged = await fixture.StageAsync(Budget(parallel: 4)).WaitAsync(Timeout);

        fixture.Probe.StartOrder.ShouldBe(["ms", "pg", "dbx"]);
        fixture.Probe.AuditsAtStart[2].ShouldBe(2, "the driven read starts after the batch with its driving table is staged and audited");
        staged.Select(s => s.StagingTableName).ShouldBe([fixture.StagingName("ms"), fixture.StagingName("pg"), fixture.StagingName("dbx")]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StageAsync_CallerCancellation_StillAuditsTheReadsThatCompleted()
    {
        var fixture = new Fixture();
        using var caller = new CancellationTokenSource();
        var cancelled = new ConcurrentBag<string>();
        fixture.Add("ms", (_, _) => Task.FromResult(Rows(1)));
        fixture.Add("pg", async (_, ct) =>
        {
            await Eventually.WaitAsync(() => fixture.Probe.Started == 2, Timeout);
            await caller.CancelAsync();
            await WaitForCancellationAsync("pg", cancelled, ct);
            return Rows(1);
        });

        await Should.ThrowAsync<OperationCanceledException>(() => fixture.StageAsync(Budget(parallel: 2), caller.Token).WaitAsync(Timeout));

        fixture.Audit.Entries.ShouldNotBeEmpty("the read of ms left its source and is audited although the caller cancelled");
    }

    private static async Task WaitForCancellationAsync(string source, ConcurrentBag<string> cancelled, CancellationToken ct)
    {
        try
        {
            await NewGate().Task.WaitAsync(ct);
        }
        catch (OperationCanceledException)
        {
            cancelled.Add(source);
            throw;
        }
    }

    private static TaskCompletionSource NewGate() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows(int count) =>
        Enumerable.Range(1, count).Select(i => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?> { ["id"] = i }).ToList();

    private static FederationBudget Budget(int parallel, int maxTotalRows = 5000) =>
        new(10, 1000, maxTotalRows, 32 * 1024 * 1024, 128 * 1024 * 1024, 30, parallel);

    /// <summary>Counts the reads in flight, their start order and the audit records written before each start.</summary>
    private sealed class ReadProbe
    {
        private readonly object _gate = new();
        private readonly List<string> _started = [];
        private readonly List<int> _auditsAtStart = [];
        private int _inFlight;
        private int _maxInFlight;

        public int InFlight { get { lock (_gate) { return _inFlight; } } }

        public int MaxInFlight { get { lock (_gate) { return _maxInFlight; } } }

        public int Started { get { lock (_gate) { return _started.Count; } } }

        public IReadOnlyList<string> StartOrder { get { lock (_gate) { return _started.ToArray(); } } }

        public IReadOnlyList<int> AuditsAtStart { get { lock (_gate) { return _auditsAtStart.ToArray(); } } }

        public void Enter(string source, int audits)
        {
            lock (_gate)
            {
                _started.Add(source);
                _auditsAtStart.Add(audits);
                _maxInFlight = Math.Max(_maxInFlight, ++_inFlight);
            }
        }

        public void Exit()
        {
            lock (_gate)
            {
                _inFlight--;
            }
        }
    }

    /// <summary>One SQL table per source, each with its own connector, decision and staging name.</summary>
    private sealed class Fixture
    {
        private readonly Dictionary<TableIdentifier, IAutherisConnector> _connectors = [];

        public ReadProbe Probe { get; } = new();

        public InMemoryAuditLogRepository Audit { get; } = new();

        public List<StagingTableRequest> Requests { get; } = [];

        public IReadOnlyList<string> StagingNames => Requests.Select(r => r.StagingName).ToList();

        public TableIdentifier Identifier(string source) => new(source, "main", "orders");

        public string StagingName(string source) => "s_" + source;

        public void Add(string source, ReadBehavior behavior, KeySetPlanInfo? keySet = null)
        {
            var id = Identifier(source);
            var tableId = Guid.NewGuid();
            var metadata = new TableMetadata
            {
                Identifier = id,
                Table = new Table
                {
                    Id = tableId,
                    TableName = "orders",
                    SchemaName = "main",
                    SourceType = "SqlServer",
                    SourceName = source,
                    DataSourceType = DataSourceType.Sql,
                    IsActive = true
                },
                Columns = [new TableColumn { TableId = tableId, ColumnName = "id", DataType = "integer" }]
            };

            _connectors[id] = new StubAutherisConnector(source, readBatch: async (_, session, ct) =>
            {
                Probe.Enter(source, Audit.Entries.Count);
                try
                {
                    return await behavior(session, ct);
                }
                finally
                {
                    Probe.Exit();
                }
            });

            Requests.Add(new StagingTableRequest(
                new TableAccessTarget(null, "main", "orders", "orders", "main.orders"),
                metadata,
                TableAccessDecision.Allowed(id, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
                StagingName(source),
                ["id"],
                KeySetPlan: keySet));
        }

        public Task<IReadOnlyList<OlapTableSource>> StageAsync(FederationBudget budget, CancellationToken ct = default)
        {
            var service = new FederatedStagingService(
                new TableConnectorRegistry(_connectors),
                new PassThroughMasking(),
                Audit,
                Options.Create(new GatewayOptions { DataSources = new SqlDataSourceOptions { Allowlist = [.. Sources] } }),
                NullLogger<FederatedStagingService>.Instance);
            return service.StageAsync(Requests, PlannerTestIdentity.User, budget, ct);
        }
    }

    private sealed class TableConnectorRegistry(Dictionary<TableIdentifier, IAutherisConnector> connectors) : IAutherisConnectorRegistry
    {
        public void RegisterConnector(string catalogName, IAutherisConnector connector) { }

        public void RegisterFactory(IAutherisConnectorFactory factory) { }

        public IAutherisConnector? GetConnector(string catalogName) => null;

        public IReadOnlyCollection<IAutherisConnector> GetAllConnectors() => connectors.Values;

        public bool TryGetConnectorForTable(TableIdentifier table, out IAutherisConnector? connector) =>
            connectors.TryGetValue(table, out connector);
    }

    private sealed class PassThroughMasking : IColumnMaskingProvider
    {
        public object? MaskValue(string columnName, object? rawValue, MaskingRule rule) => rawValue;
    }
}
