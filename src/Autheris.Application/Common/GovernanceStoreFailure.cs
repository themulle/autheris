namespace Autheris.Application.Common;

/// <summary>
/// Marks a failure to connect to the governance database, so that the request answers a typed, retryable
/// <c>503 GOVERNANCE_STORE_UNAVAILABLE</c> instead of a generic error. The governance database is shared by all replicas: its outage
/// never fails readiness, every request that needs it fails closed per request instead. The mark is a flag in
/// <see cref="Exception.Data"/>; the exception itself propagates unchanged (callers that catch provider exceptions keep working).
/// </summary>
public static class GovernanceStoreFailure
{
    private const string DataKey = "autheris.governance_store_unavailable";

    /// <summary>Marks <paramref name="exception"/> and returns false, for use in an exception filter that never catches.</summary>
    public static bool Mark(Exception exception)
    {
        if (exception is null or OperationCanceledException)
        {
            return false;
        }

        try
        {
            exception.Data[DataKey] = true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            // a read-only or restricted Data dictionary: the request still fails closed, only without the specific code
        }

        return false;
    }

    /// <summary>Whether <paramref name="exception"/> or one of its inner exceptions was marked by <see cref="Mark"/>.</summary>
    public static bool IsMarked(Exception? exception)
    {
        var depth = 0;
        for (var current = exception; current is not null && depth++ < 32; current = current.InnerException)
        {
            if (current.Data.Contains(DataKey))
            {
                return true;
            }

            if (current is AggregateException aggregate)
            {
                foreach (var inner in aggregate.InnerExceptions)
                {
                    if (IsMarked(inner))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }
}
