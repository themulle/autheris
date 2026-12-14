using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using FluentAssertions;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Issue #1786: the consent event sequence stays monotonic across the retention purge and stale cursors expire explicitly. Since the
/// governance base v3 (issue #1785) the sequence continues from CONSENT_EVENT_HEADS, so the purge removes every event older than the cutoff.
/// </summary>
public abstract partial class ConsentWorkflowEventsContract
{
    /// <summary>
    /// Issue #1786: a purge that removes every event never lets the sequence restart (the head row survives it), and a
    /// consumer holding the last cursor receives the next event.
    /// </summary>
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Purge_of_every_event_never_reuses_a_sequence_number()
    {
        if (!Store.IsAvailable) return;

        var seqs = await AppendEventsAsync(3, FixedNow);
        var cutoff = FixedNow.AddDays(1);

        (await Store.ConsentEventOutbox.PurgeExpiredEventsAsync(cutoff)).Should().Be(3);
        (await Store.ConsentEventOutbox.ReadFeedAsync(0, 50)).Events.Should().BeEmpty();
        (await Store.ConsentEventOutbox.ReadFeedAsync(seqs[^1], 50, retentionCutoff: cutoff)).CursorExpired
            .Should().BeFalse("a cursor at the head of an emptied log is current");

        var next = await AppendEventAsync(FixedNow.AddDays(2));
        next.Should().Be(seqs[^1] + 1);

        var feed = await Store.ConsentEventOutbox.ReadFeedAsync(seqs[^1], 50, retentionCutoff: cutoff);
        feed.CursorExpired.Should().BeFalse();
        feed.Events.Select(e => e.Seq).Should().Equal(next);
    }

    /// <summary>Issue #1786: a cursor older than the oldest retained event gets the explicit expired answer, never a silent skip.</summary>
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Stale_cursor_after_purge_is_expired()
    {
        if (!Store.IsAvailable) return;

        var observer = NewSystem("observer-stale-cursor", ExternalWorkflowSystemRole.Observer);
        await Store.ConsentWorkflowAdmin.UpsertExternalWorkflowSystemAsync(observer, null);
        var seqs = await AppendEventsAsync(4, FixedNow);
        var cutoff = FixedNow.AddDays(1);
        await Store.ConsentEventOutbox.PurgeExpiredEventsAsync(cutoff);

        // Every event is purged: a cursor below the head now points into a gap that no read can fill.
        (await Store.ConsentEventOutbox.ReadFeedAsync(seqs[0], 50, retentionCutoff: cutoff)).CursorExpired.Should().BeTrue();

        var next = await AppendEventAsync(FixedNow.AddDays(2));
        var stale = await Store.ConsentEventOutbox.ReadFeedAsync(seqs[0], 50, retentionCutoff: cutoff);
        stale.CursorExpired.Should().BeTrue();
        stale.Events.Should().BeEmpty();
        (await Store.ConsentEventOutbox.ReadFeedAsync(seqs[0], 50, observer.Id, cutoff)).CursorExpired.Should().BeTrue();

        var adjacent = await Store.ConsentEventOutbox.ReadFeedAsync(seqs[^1], 50, observer.Id, cutoff);
        adjacent.CursorExpired.Should().BeFalse();
        adjacent.Events.Select(e => e.Seq).Should().Equal(next);
    }

    /// <summary>Issue #1786: a cursor beyond the head (or any cursor against an empty log) belongs to another sequence history.</summary>
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Cursor_beyond_the_head_is_expired()
    {
        if (!Store.IsAvailable) return;

        (await Store.ConsentEventOutbox.ReadFeedAsync(1, 50)).CursorExpired.Should().BeTrue("a cursor against a log that never had an event is foreign");
        (await Store.ConsentEventOutbox.ReadFeedAsync(0, 50)).CursorExpired.Should().BeFalse();

        var seqs = await AppendEventsAsync(2, FixedNow);

        var ahead = await Store.ConsentEventOutbox.ReadFeedAsync(seqs[^1] + 5, 50);
        ahead.CursorExpired.Should().BeTrue();
        ahead.Events.Should().BeEmpty();

        var atHead = await Store.ConsentEventOutbox.ReadFeedAsync(seqs[^1], 50);
        atHead.CursorExpired.Should().BeFalse();
        atHead.Events.Should().BeEmpty();
        atHead.NextSince.Should().Be(seqs[^1]);
        (await Store.ConsentEventOutbox.ReadFeedAsync(0, 50)).CursorExpired.Should().BeFalse();
    }

    /// <summary>Issue #1786: a purge removes only the events older than the cutoff; newer events stay readable, a cursor at the last purged
    /// event stays current, a cursor below it expires, and the sequence continues after the head.</summary>
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Purge_keeps_newer_events_and_continues_the_sequence()
    {
        if (!Store.IsAvailable) return;

        var old = await AppendEventsAsync(4, FixedNow);
        var newer = await AppendEventAsync(FixedNow.AddDays(10));
        var cutoff = FixedNow.AddDays(5);

        (await Store.ConsentEventOutbox.PurgeExpiredEventsAsync(cutoff)).Should().Be(4);

        (await Store.ConsentEventOutbox.ReadFeedAsync(0, 50)).Events.Select(e => e.Seq).Should().Equal(newer);
        (await Store.ConsentEventOutbox.ReadFeedAsync(old[^1], 50, retentionCutoff: cutoff)).CursorExpired.Should().BeFalse();
        (await Store.ConsentEventOutbox.ReadFeedAsync(old[0], 50, retentionCutoff: cutoff)).CursorExpired.Should().BeTrue();
        (await AppendEventAsync(FixedNow.AddDays(11))).Should().Be(newer + 1);
    }

    private async Task<List<long>> AppendEventsAsync(int count, DateTimeOffset createdAt)
    {
        var seqs = new List<long>(count);
        for (var i = 0; i < count; i++)
        {
            seqs.Add(await AppendEventAsync(createdAt.AddSeconds(i)));
        }

        return seqs;
    }

    private Task<long> AppendEventAsync(DateTimeOffset createdAt) =>
        Store.ConsentEventOutbox.AppendAsync(new ConsentEventWrite(
            Guid.NewGuid(), ConsentEventTypes.RequestUpdated, "req-" + Guid.NewGuid().ToString("N"), "{}", createdAt, null));
}
