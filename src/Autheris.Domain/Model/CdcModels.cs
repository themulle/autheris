namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;

public enum CdcOperation
{
    Insert = 1,
    Update = 2,
    Delete = 3,
    Snapshot = 4
}

public sealed record CdcEvent(
    string EventId,
    TableIdentifier Table,
    CdcOperation Operation,
    IReadOnlyDictionary<string, object?>? Before,
    IReadOnlyDictionary<string, object?>? After,
    DateTimeOffset Timestamp,
    IReadOnlyDictionary<string, string>? Metadata = null
);

public sealed record StreamSecurityDecision(
    bool IsAllowed,
    IReadOnlyDictionary<string, object?>? MaskedPayload,
    string? FilterReason = null
)
{
    /// <summary>Filter reason of an event refused by the data source transport policy.</summary>
    public const string TransportDeniedReason = "Transport not allowed";

    public static StreamSecurityDecision Denied(string reason) => new(false, null, reason);

    /// <summary>A denial that concerns the subscriber's identity or token (not one table): no later event can be delivered either.</summary>
    public static StreamSecurityDecision IdentityDenied(string reason) => new(false, null, reason) { IsIdentityDenied = true };

    /// <summary>True when the denial concerns the subscriber's identity or token and not a single table.</summary>
    public bool IsIdentityDenied { get; init; }

    /// <summary>
    /// A denial because the row rules of the subscriber cannot be evaluated on a change event of this table: no later event of the table is
    /// delivered either while the rules stay.
    /// </summary>
    public static StreamSecurityDecision NotEnforceable(string reason) => new(false, null, reason) { IsNotEnforceable = true };

    /// <summary>True when the row rules cannot be evaluated on change events of the table, whatever the event contains.</summary>
    public bool IsNotEnforceable { get; init; }

    /// <summary>A denial because the decision could not be made now (a store is not available): a later attempt can have another answer.</summary>
    public static StreamSecurityDecision Unavailable(string reason) => new(false, null, reason) { IsUnavailable = true };

    /// <summary>True when the decision could not be made now.</summary>
    public bool IsUnavailable { get; init; }

    /// <summary>A denial of a stored payload: a column is masked now, and nothing tells whether the stored value is masked already.</summary>
    public static StreamSecurityDecision MaskUnknown(string reason) => new(false, null, reason) { IsMaskUnknown = true };

    /// <summary>True when the stored payload holds a value of a masked column that may be masked already or not.</summary>
    public bool IsMaskUnknown { get; init; }

    /// <summary>
    /// For a delivered payload: names the policy it was made under without its values, and the masked columns with their masks. A payload that is kept for later
    /// is delivered with it unchanged while the policy is the same (<c>IQueuedEventPolicyEnforcer</c>). Opaque.
    /// </summary>
    public string? PolicyStamp { get; init; }

    public static StreamSecurityDecision TransportDenied() => Denied(TransportDeniedReason);

    /// <summary>True when the denial came from the data source transport policy.</summary>
    public bool IsTransportDenied => !IsAllowed && string.Equals(FilterReason, TransportDeniedReason, StringComparison.Ordinal);
    public static StreamSecurityDecision Allowed(IReadOnlyDictionary<string, object?> payload) => new(true, payload);
}

public sealed record StreamCdcEvent(
    string EventId,
    string Table,
    string Operation,
    string PayloadJson,
    DateTimeOffset Timestamp
)
{
    public TableIdentifier? TableIdentifier => Autheris.Domain.Common.TableIdentifier.TryParse(Table, out var tid) ? tid : null;

    public StreamCdcEvent(
        string eventId,
        TableIdentifier table,
        string operation,
        string payloadJson,
        DateTimeOffset timestamp)
        : this(eventId, table.ToString(), operation, payloadJson, timestamp)
    {
    }
}
