using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Autheris.Tests.Unit.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

/// <summary>
/// The real purge worker, a real anchor store and a repository that shares that store: the purge completes, a verification during or
/// after an interrupted purge accepts the rows that are not deleted yet below the signed checkpoint, tampering is still found, and the
/// next cycle finishes the interrupted purge. The repository applies the production anchoring step and chain verification of
/// <c>GovernanceRepository</c>; only the row storage is in memory.
/// </summary>
[Trait("Category", "Security")]
public sealed class AuditPurgeWorkerChainTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-purge-worker-" + Guid.NewGuid().ToString("N"));

    public AuditPurgeWorkerChainTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, true);
        }
        catch (IOException)
        {
        }
    }

    public static TheoryData<string> Stores() => new() { "memory", "file" };

    private IAuditChainAnchorStore CreateStore(string kind) => kind == "file"
        ? new FileAuditChainAnchorStore(Path.Combine(_dir, "anchor.json"))
        : new InMemoryAuditChainAnchorStore();

    private AuditRetentionPurgeWorker CreateWorker(ChainRepository repo, IAuditChainAnchorStore store, IAuditWriter? writer = null)
    {
        var services = new ServiceCollection().AddSingleton(repo.Substitute).BuildServiceProvider();
        return new AuditRetentionPurgeWorker(
            services.GetRequiredService<IServiceScopeFactory>(),
            NullFake.Create<IDistributedClusterStateProvider>(),
            NullFake.Create<IOptionsMonitor<AuditRetentionOptions>>(),
            writer ?? NullFake.Create<IAuditWriter>(),
            store,
            NullLogger<AuditRetentionPurgeWorker>.Instance,
            new FixedKeyProvider(_key),
            null,
            new FakeTimeProvider(Now));
    }

    private static AuditRetentionOptions PurgeOptions() => new()
    {
        Enabled = true,
        RetentionDays = 90,
        SecurityDays = 90,
        DataAccessDays = 90,
        OperationsDays = 90,
        AggregatedDays = 90,
        BatchSize = 2,
        InterBatchDelay = TimeSpan.Zero
    };

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task Purge_with_the_shared_store_completes_and_the_chain_verifies(string kind)
    {
        var store = CreateStore(kind);
        var repo = new ChainRepository(_key, store, rowCount: 10, oldRows: 6);

        await CreateWorker(repo, store).ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None);

        repo.Rows.Select(r => r.Seq).ShouldBe([7L, 8, 9, 10]);
        store.LoadPurgeCheckpoint()!.FirstSurvivingSequence.ShouldBe(7);
        repo.Persisted.ShouldHaveSingleItem();
        (await repo.Verify()).ShouldBeTrue(string.Join("; ", repo.Violations));
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task Verification_during_the_purge_accepts_the_rows_that_are_not_deleted_yet(string kind)
    {
        var store = CreateStore(kind);
        var repo = new ChainRepository(_key, store, rowCount: 10, oldRows: 6);
        var duringPurge = new List<bool>();
        repo.AfterBatch = async () => duringPurge.Add(await repo.Verify());

        await CreateWorker(repo, store).ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None);

        duringPurge.Count.ShouldBeGreaterThan(1);
        duringPurge.ShouldAllBe(ok => ok, string.Join("; ", repo.Violations));
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task An_interrupted_purge_verifies_and_the_next_cycle_finishes_it(string kind)
    {
        var store = CreateStore(kind);
        var repo = new ChainRepository(_key, store, rowCount: 10, oldRows: 6) { FailAfterBatches = 1 };
        var worker = CreateWorker(repo, store);

        await Should.ThrowAsync<IOException>(() => worker.ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None));

        repo.Rows.Select(r => r.Seq).ShouldBe([3L, 4, 5, 6, 7, 8, 9, 10]);
        (await repo.Verify()).ShouldBeTrue(string.Join("; ", repo.Violations));

        repo.FailAfterBatches = -1;
        await worker.ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None);

        repo.Rows.Select(r => r.Seq).ShouldBe([7L, 8, 9, 10]);
        (await repo.Verify()).ShouldBeTrue(string.Join("; ", repo.Violations));
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task A_resumed_purge_writes_its_retention_purge_entry(string kind)
    {
        var store = CreateStore(kind);
        var repo = new ChainRepository(_key, store, rowCount: 10, oldRows: 6) { FailAfterBatches = 1 };
        var entries = new List<AuditLogEntry>();
        var writer = NullFake.Create<IAuditWriter>((method, args) =>
        {
            if (method.Name == nameof(IAuditWriter.RecordRequiredAsync) && args![0] is AuditLogEntry entry)
            {
                entries.Add(entry);
                return Task.CompletedTask;
            }

            return NullFake.UseDefault;
        });
        var worker = CreateWorker(repo, store, writer);
        await Should.ThrowAsync<IOException>(() => worker.ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None));
        entries.ShouldBeEmpty();

        repo.FailAfterBatches = -1;
        await worker.ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None);

        repo.Rows.Select(r => r.Seq).ShouldBe([7L, 8, 9, 10]);
        var entry = entries.ShouldHaveSingleItem();
        entry.EventType.ShouldBe(AuditEventTypes.AuditRetentionPurge);
        entry.DetailsJson.ShouldContain("\"resumed\":true");
        entry.DetailsJson.ShouldContain("\"purgedCount\":");
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task A_cycle_that_ended_before_the_checkpoint_row_was_stored_is_finished_by_the_next_one(string kind)
    {
        var store = CreateStore(kind);
        var repo = new ChainRepository(_key, store, rowCount: 10, oldRows: 6) { FailNextCheckpointRow = true };
        var worker = CreateWorker(repo, store);
        await Should.ThrowAsync<IOException>(() => worker.ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None));
        repo.Persisted.ShouldBeEmpty();
        store.LoadPurgeCheckpoint().ShouldNotBeNull();

        await worker.ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None);

        repo.Persisted.ShouldHaveSingleItem().FirstSurvivingSequence.ShouldBe(7);
        repo.Rows.Select(r => r.Seq).ShouldBe([7L, 8, 9, 10]);
        (await repo.Verify()).ShouldBeTrue(string.Join("; ", repo.Violations));
    }

    [Theory]
    [InlineData("below-hash")]
    [InlineData("below-gap")]
    [InlineData("above-hash")]
    [InlineData("above-link")]
    [InlineData("above-gap")]
    public async Task Tampering_is_found_below_and_above_the_checkpoint_of_an_interrupted_purge(string tamper)
    {
        var store = CreateStore("memory");
        var repo = new ChainRepository(_key, store, rowCount: 10, oldRows: 6) { FailAfterBatches = 1 };
        await Should.ThrowAsync<IOException>(() => CreateWorker(repo, store).ExecutePurgeCycleAsync(PurgeOptions(), CancellationToken.None));
        (await repo.Verify()).ShouldBeTrue();

        switch (tamper)
        {
            case "below-hash": repo.Rows.Single(r => r.Seq == 4).Details = "{\"x\":1}"; break;
            case "below-gap": repo.Rows.RemoveAll(r => r.Seq == 5); break;
            case "above-hash": repo.Rows.Single(r => r.Seq == 8).Details = "{\"x\":1}"; break;
            case "above-link": repo.Rows.Single(r => r.Seq == 9).PrevHash = "forged"; break;
            case "above-gap": repo.Rows.RemoveAll(r => r.Seq == 9); break;
        }

        (await repo.Verify()).ShouldBeFalse();
    }

    private sealed class Row(long seq, string id, DateTimeOffset occurredAt, string prevHash, string hash)
    {
        public long Seq { get; } = seq;
        public string Id { get; } = id;
        public DateTimeOffset OccurredAt { get; } = occurredAt;
        public string PrevHash { get; set; } = prevHash;
        public string Hash { get; set; } = hash;
        public string Details { get; set; } = "{}";
    }

    private sealed class ChainRepository
    {
        private readonly byte[] _key;
        private readonly IAuditChainAnchorStore _store;
        public List<Row> Rows { get; } = [];
        public List<AuditPurgeCheckpoint> Persisted { get; } = [];
        public int FailAfterBatches { get; set; } = -1;
        public bool FailNextCheckpointRow { get; set; }
        public int Batches { get; private set; }
        public Func<Task>? AfterBatch { get; set; }
        public IAuditLogRepository Substitute { get; }

        public ChainRepository(byte[] key, IAuditChainAnchorStore store, int rowCount, int oldRows)
        {
            _key = key;
            _store = store;
            var prev = AuditSqlCore.AuditGenesisHash;
            for (long i = 1; i <= rowCount; i++)
            {
                var occurred = i <= oldRows ? Now.AddDays(-400 + i) : Now.AddDays(-10 + i);
                var id = Guid.NewGuid().ToString("D");
                var hash = AuditSqlCore.ComputeAuditEntryHash(key, i, id, prev, occurred, "T", "actor", "tbl", null, "ALLOW", "trace", "{}");
                Rows.Add(new Row(i, id, occurred, prev, hash));
                prev = hash;
            }

            Substitute = NullFake.Create<IAuditLogRepository>((m, args) => m.Name switch
            {
                nameof(IAuditLogRepository.PlanPurgePrefixAsync) => Task.FromResult(Plan((DateTimeOffset)args![0]!)),
                nameof(IAuditLogRepository.SavePurgeCheckpointAsync) => SaveCheckpoint((AuditPurgeCheckpoint)args![0]!),
                nameof(IAuditLogRepository.GetLatestPurgeCheckpointAsync) => Task.FromResult(Persisted.LastOrDefault()),
                nameof(IAuditLogRepository.ExecutePurgeBatchAsync) => ExecuteBatchAsync((long)args![0]!, (int)args[1]!),
                nameof(IAuditLogRepository.VerifyAuditHashChainAsync) => Verify(),
                _ => NullFake.UseDefault
            });
        }

        private Task SaveCheckpoint(AuditPurgeCheckpoint checkpoint)
        {
            var anchored = AuditSqlCore.AnchorPurgeCheckpoint(_store, checkpoint);
            if (FailNextCheckpointRow)
            {
                FailNextCheckpointRow = false;
                return Task.FromException(new IOException("simulated database outage"));
            }

            Persisted.Add(anchored);
            return Task.CompletedTask;
        }

        private async Task<int> ExecuteBatchAsync(long maxSequence, int batchSize)
        {
            if (Persisted.Count == 0)
            {
                throw new InvalidOperationException("audit purge refused: no purge checkpoint"); // like the database routine
            }

            if (FailAfterBatches >= 0 && Batches >= FailAfterBatches)
            {
                throw new IOException("simulated interruption");
            }

            var doomed = Rows.Where(r => r.Seq <= maxSequence).Take(batchSize).ToList();
            foreach (var r in doomed)
            {
                Rows.Remove(r);
            }

            Batches++;
            if (doomed.Count > 0 && AfterBatch != null)
            {
                await AfterBatch();
            }

            return doomed.Count;
        }

        private (long, long, string, long)? Plan(DateTimeOffset threshold)
        {
            if (Rows.Count == 0 || Rows[0].OccurredAt >= threshold)
            {
                return null;
            }

            var surviving = Rows.FirstOrDefault(r => r.OccurredAt >= threshold) ?? Rows[^1];
            var max = Rows.Where(r => r.Seq < surviving.Seq).Max(r => r.Seq);
            return (max, surviving.Seq, surviving.PrevHash, surviving.Seq - 1);
        }

        public Task<bool> Verify()
        {
            var ring = AuditHmacKeyRing.Single(_key);
            var checkpoint = AuditSqlCore.TryLoadVerifiedPurgeCheckpoint(_store, ring, null, out var invalid, out var checkpointKey);
            if (invalid)
            {
                return Task.FromResult(false);
            }

            var table = new DataTable();
            foreach (var column in new[] { "id", "occurred_at", "event_type", "actor_sid", "target_table", "target_column", "decision", "trace_id", "details_json", "prev_hash", "entry_hash" })
            {
                table.Columns.Add(column, typeof(string));
            }

            table.Columns.Add("seq", typeof(long));
            foreach (var r in Rows)
            {
                table.Rows.Add(r.Id, r.OccurredAt.ToString("O"), "T", "actor", "tbl", DBNull.Value, "ALLOW", "trace", r.Details, r.PrevHash, r.Hash, r.Seq);
            }

            using var reader = table.CreateDataReader();
            var violations = new List<string>();
            var result = AuditSqlCore.VerifyAuditRowsAsync(
                reader, checkpoint, null, 0, string.Empty, ring, violations.Add, CancellationToken.None, null, null, checkpointKey).GetAwaiter().GetResult();
            Violations.AddRange(violations);
            return Task.FromResult(result.Success);
        }

        public List<string> Violations { get; } = [];
    }

    private sealed class FixedKeyProvider(byte[] key) : IAuditPurgeKeyProvider
    {
        public byte[] GetAuditHmacKey() => key;
    }
}
