namespace Autheris.Application.Common;

/// <summary>
/// Thrown by a bounded idempotency store when a new reservation is refused because the store holds its maximum number of live entries.
/// Existing entries stay readable and finalizable; only new reservations are refused (fail closed, never evict live entries).
/// </summary>
public sealed class IdempotencyStoreCapacityException : InvalidOperationException
{
    public IdempotencyStoreCapacityException()
        : base("The idempotency store is at capacity.")
    {
    }
}
