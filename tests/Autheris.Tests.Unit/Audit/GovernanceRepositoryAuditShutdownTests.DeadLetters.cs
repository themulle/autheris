using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

public sealed partial class GovernanceRepositoryAuditShutdownTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task Replayed_dead_letter_keeps_chain_valid()
    {
        var db = new FakeAuditStore();
        int failInserts = 0;
        db.FailAuditInsert = _ => Volatile.Read(ref failInserts) == 1
            ? new FakeSqlDbException("temporary outage", "08001")
            : null;

        var logger = new RecordingLogger();
        await using var repo = CreateRepository("PostgreSql", db, logger);

        await repo.RecordAuditEventAsync(CreateTierAEntry("chain-1"));

        Volatile.Write(ref failInserts, 1);
        await repo.RecordAuditEventAsync(CreateTierBEntry("dl-entry-2"));
        await WaitHelper.WaitUntil(() => db.DeadLetters.Count == 1, TimeSpan.FromSeconds(30));

        Volatile.Write(ref failInserts, 0);
        await repo.RecordAuditEventAsync(CreateTierAEntry("chain-3"));

        int replayedBatches = await repo.ReplayAuditDeadLettersAsync();
        replayedBatches.ShouldBe(1);

        db.DeadLetters.ShouldBeEmpty();
        db.PersistedTraces.ShouldContain("chain-1");
        db.PersistedTraces.ShouldContain("chain-3");
        db.PersistedTraces.ShouldContain("dl-entry-2");
        db.PersistedEntriesCount.ShouldBe(3);

        (await repo.VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Pipeline_recovers_without_a_restart_and_appends_its_dead_letters()
    {
        var db = new FakeAuditStore();
        var down = false;
        db.FailAuditInsert = _ => Volatile.Read(ref down) ? new FakeSqlDbException("temporary outage", "08001") : null;
        await using var repo = CreateRepository("PostgreSql", db);
        repo.DeadLetterRetryInterval = TimeSpan.FromMilliseconds(50);

        Volatile.Write(ref down, true);
        await repo.RecordAuditEventAsync(CreateTierBEntry("lost-1"));
        await WaitHelper.WaitUntil(() => db.DeadLetters.Count == 1 && repo.IsAuditPipelineFaulted, TimeSpan.FromSeconds(5));
        await Should.ThrowAsync<AuditUnavailableException>(() => repo.RecordAuditEventAsync(CreateTierBEntry("refused")));

        Volatile.Write(ref down, false);
        await WaitHelper.WaitUntil(() => !repo.IsAuditPipelineFaulted, TimeSpan.FromSeconds(5));

        db.DeadLetters.ShouldBeEmpty();
        await repo.RecordAuditEventAsync(CreateTierBEntry("after"));
        await repo.FlushAuditChannelAsync();
        await WaitHelper.WaitUntil(() => db.PersistedTraces.Contains("after"), TimeSpan.FromSeconds(5));
        db.PersistedTraces.ShouldBe(["lost-1", "after"]);
        (await repo.VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("PostgreSql", "22001", null)]
    [InlineData("SqlServer", null, 2628)]
    [InlineData("SqlServer", null, 8152)]
    [InlineData("SqlServer", null, 515)]
    [InlineData("SqlServer", null, 547)]
    public async Task Dead_letter_that_the_store_refuses_stays_stored_and_blocks_neither_the_others_nor_the_pipeline(string provider, string? sqlState, int? number)
    {
        var db = new FakeAuditStore();
        var down = true;
        db.FailAuditInsert = rows => Volatile.Read(ref down)
            ? new FakeSqlDbException("temporary outage", "08001")
            : rows.Any(r => r.TraceId == "bad") ? new FakeSqlDbException("value too long", sqlState, number) : null;
        await using (var first = CreateRepository(provider, db))
        {
            await first.RecordAuditEventAsync(CreateTierBEntry("bad"));
            await WaitHelper.WaitUntil(() => db.DeadLetters.Count == 1, TimeSpan.FromSeconds(5));
        }

        await using (var second = CreateRepository(provider, db))
        {
            await second.RecordAuditEventAsync(CreateTierBEntry("good"));
            await WaitHelper.WaitUntil(() => db.DeadLetters.Count == 2, TimeSpan.FromSeconds(5));
        }

        Volatile.Write(ref down, false);
        await using var repo = CreateRepository(provider, db);

        (await repo.ReplayAuditDeadLettersAsync()).ShouldBe(1);

        db.PersistedTraces.ShouldBe(["good"]);
        db.DeadLetters.ShouldHaveSingleItem().BatchJson.ShouldContain("bad");
        (await repo.ReplayAuditDeadLettersAsync()).ShouldBe(0);
    }

    [Theory]
    [InlineData("PostgreSql", "22001", null)]
    [InlineData("SqlServer", null, 2628)]
    [Trait("Category", "Security")]
    public async Task Refused_entry_does_not_keep_the_rest_of_its_batch_out_of_the_chain(string provider, string? sqlState, int? number)
    {
        var db = new FakeAuditStore { FailAuditInsert = rows => rows.Any(r => r.TraceId == "bad") ? new FakeSqlDbException("value too long", sqlState, number) : null };
        db.AddDeadLetter(new DeadLetterRow("batch", AuditDeadLetterSerializer.SerializeBatch([CreateTierBEntry("one"), CreateTierBEntry("bad"), CreateTierBEntry("two")]), "outage", "2026-01-01"));
        await using var repo = CreateRepository(provider, db);

        (await repo.ReplayAuditDeadLettersAsync()).ShouldBe(2);
        (await repo.ReplayAuditDeadLettersAsync()).ShouldBe(0);

        db.PersistedTraces.ShouldBe(["one", "two"]);
        AuditDeadLetterSerializer.DeserializeBatch(db.DeadLetters.ShouldHaveSingleItem().BatchJson).ShouldHaveSingleItem().TraceId.ShouldBe("bad");
    }

    /// <summary>One refused batch in front does not end a run after its first hundred, so nothing waits for the next fault.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task Replay_CountsOnlyWhatItAppended()
    {
        var db = new FakeAuditStore { FailAuditInsert = rows => rows.Any(r => r.TraceId == "bad") ? new FakeSqlDbException("value too long", "22001") : null };
        foreach (var trace in new[] { "bad", "one", "two", "three" })
        {
            db.AddDeadLetter(new DeadLetterRow(trace, AuditDeadLetterSerializer.SerializeBatch([CreateTierBEntry(trace)]), "outage", "2026-01-01"));
        }

        await using var repo = CreateRepository("PostgreSql", db);

        (await repo.ReplayAuditDeadLettersAsync(maxBatches: 2)).ShouldBe(2);
        (await repo.ReplayAuditDeadLettersAsync(maxBatches: 2)).ShouldBe(1);

        db.PersistedTraces.ShouldBe(["one", "two", "three"]);
        db.DeadLetters.ShouldHaveSingleItem().Id.ShouldBe("bad");
    }
}
