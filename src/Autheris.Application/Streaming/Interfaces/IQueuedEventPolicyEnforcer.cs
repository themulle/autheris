namespace Autheris.Application.Streaming.Interfaces;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Judges change events that were stored after an earlier decision, before they are handed out.</summary>
public interface IQueuedEventPolicyEnforcer
{
    /// <summary>The current policy of a subscriber on a table, for any number of stored events of both.</summary>
    ValueTask<QueuedEventPolicy> ResolveAsync(TableIdentifier table, IReadOnlyCollection<string> columns, ClaimsPrincipal subscriber, CancellationToken ct = default);
}

/// <summary>The current policy for stored events.</summary>
public sealed class QueuedEventPolicy(Func<string?, IReadOnlyDictionary<string, object?>, StreamSecurityDecision> judge)
{
    /// <param name="stamp"><see cref="StreamSecurityDecision.PolicyStamp"/> of the stored payload; null when it has none.</param>
    /// <param name="payload">The stored payload, as it was masked then.</param>
    /// <returns>The payload to deliver now, or the denial.</returns>
    public StreamSecurityDecision Judge(string? stamp, IReadOnlyDictionary<string, object?> payload) => judge(stamp, payload);
}
