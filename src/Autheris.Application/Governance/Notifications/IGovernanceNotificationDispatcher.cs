namespace Autheris.Application.Governance.Notifications;

using Microsoft.Extensions.Logging;

/// <summary>
/// Outbound governance notification payload emitted on security-sensitive governance or identity events.
/// </summary>
public sealed record GovernanceNotificationMessage(
    string EventType,
    string RealmId,
    string SubjectOrGroupId,
    string Summary,
    DateTimeOffset OccurredAtUtc,
    string? ObjectName = null,
    string? Justification = null);

/// <summary>
/// Dispatches outbound governance notifications (e.g. webhooks). Default DI registration is a no-op until webhook delivery is configured.
/// </summary>
public interface IGovernanceNotificationDispatcher
{
    Task DispatchAsync(GovernanceNotificationMessage message, CancellationToken ct = default);
}

/// <summary>
/// Default no-op <see cref="IGovernanceNotificationDispatcher"/> used when external notification dispatch is disabled or not yet wired.
/// </summary>
public sealed class NoOpGovernanceNotificationDispatcher : IGovernanceNotificationDispatcher
{
    public static readonly NoOpGovernanceNotificationDispatcher Instance = new();

    public Task DispatchAsync(GovernanceNotificationMessage message, CancellationToken ct = default) => Task.CompletedTask;
}

/// <summary>Delivery of a notice about a change that is already committed.</summary>
public static class GovernanceNotificationDispatcherExtensions
{
    /// <summary>A failing delivery never turns a committed change into an error: the failure is logged only. A null dispatcher sends nothing.</summary>
    public static async Task DispatchBestEffortAsync(
        this IGovernanceNotificationDispatcher? dispatcher, GovernanceNotificationMessage message, ILogger? logger, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (dispatcher is null)
        {
            return;
        }

        try
        {
            await dispatcher.DispatchAsync(message, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger?.LogWarning(ex, "Governance notification {EventType} could not be delivered.", message.EventType);
        }
    }
}
