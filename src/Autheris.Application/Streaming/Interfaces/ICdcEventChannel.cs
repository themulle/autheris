namespace Autheris.Application.Streaming.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>An event reached the subscribers of this replica but not the other replicas; the sender has to send it again.</summary>
public sealed class CdcBroadcastFailedException(string message, Exception? innerException = null) : Exception(message, innerException);

public interface ICdcEventChannel
{
    /// <summary>
    /// Delivers the event to the subscribers of every replica, at most once per call. Throws <see cref="CdcBroadcastFailedException"/> when only
    /// this replica got it: webhook subscriptions are partitioned across the replicas, so others would miss it without a sign. A repeated event
    /// has the same id, and webhook deliveries are unique per event id.
    /// </summary>
    ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default);
    IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, CancellationToken ct = default);
}

public interface ICdcEventIngestionService
{
    ValueTask PublishEventAsync(CdcEvent cdcEvent, CancellationToken ct = default);
}
