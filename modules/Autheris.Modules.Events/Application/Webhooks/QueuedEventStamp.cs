namespace Autheris.Application.Webhooks;

using System;

/// <summary>
/// The policy stamp of a queued change event travels as the first attribute of its CloudEvent (an extension attribute), so it needs no column of its
/// own. It is taken off before the event is sent.
/// </summary>
internal static class QueuedEventStamp
{
    private const string Prefix = "{\"autherispolicy\":\"";

    /// <param name="payload">The serialized CloudEvent.</param>
    /// <param name="stamp">Base64 text, which needs no escaping.</param>
    public static string Attach(string payload, string? stamp) => stamp is null ? payload : string.Concat(Prefix, stamp, "\",", payload.AsSpan(1));

    public static (string Payload, string? Stamp) Detach(string payload)
    {
        if (!payload.StartsWith(Prefix, StringComparison.Ordinal) || payload.IndexOf('"', Prefix.Length) is var end && end < 0)
        {
            return (payload, null);
        }

        return (string.Concat("{", payload.AsSpan(end + 2)), payload[Prefix.Length..end]);
    }
}
