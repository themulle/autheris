namespace Autheris.Application.Governance.Caching;

/// <summary>Notification describing a committed governance or identity mutation, or a full cache invalidation signal.</summary>
public sealed record GovernanceChangeEvent(
    long Epoch,
    Guid? TableId,
    DateTimeOffset OccurredAtUtc,
    string? SubjectKey = null,
    string? GroupId = null,
    string? RealmId = null,
    bool IsFullInvalidation = false)
{
    /// <summary>
    /// A full invalidation of every cache (<see cref="IsFullInvalidation"/>). A governance mutation without it still invalidates the
    /// governance caches of the single domain; the identity caches react only to full events and to identity events.
    /// </summary>
    public static GovernanceChangeEvent All(DateTimeOffset occurredAtUtc) =>
        new(0, null, occurredAtUtc, IsFullInvalidation: true);

    public static GovernanceChangeEvent ForIdentity(
        string realmId,
        DateTimeOffset occurredAtUtc,
        string? subjectKey = null,
        string? groupId = null) =>
        new(0, null, occurredAtUtc, subjectKey, groupId, realmId);
}

/// <summary>Broadcasts governance mutation notifications locally and across cluster replicas.</summary>
public interface IGovernanceChangeNotifier
{
    Task NotifyAsync(GovernanceChangeEvent change, CancellationToken ct = default);
    IDisposable Subscribe(Action<GovernanceChangeEvent> handler);
}

/// <summary>Target cache capable of full invalidation.</summary>
public interface IGovernanceCacheInvalidator
{
    void InvalidateAll();
}
