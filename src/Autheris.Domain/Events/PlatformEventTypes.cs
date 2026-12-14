namespace Autheris.Domain.Events;

using System;

/// <summary>
/// Classifies platform events: events that do not stem from a governed operation of the governance domain (startup and configuration
/// findings, node lifecycle). Their event type starts with <see cref="Prefix"/>. A webhook subscription receives them only when it sets
/// <c>IncludePlatformEvents</c>; the classification is derived from the event type alone, so a queued delivery is re-checked identically.
/// </summary>
public static class PlatformEventTypes
{
    public const string Prefix = "platform.";

    public static bool IsPlatformEvent(string? eventType) =>
        eventType is not null && eventType.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);
}
