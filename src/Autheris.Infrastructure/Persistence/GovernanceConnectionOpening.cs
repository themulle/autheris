using System.Data.Common;
using Autheris.Application.Common;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Opens a governance database connection and marks a failure with <see cref="GovernanceStoreFailure"/>, so the request answers
/// <c>503 GOVERNANCE_STORE_UNAVAILABLE</c> (Retry-After) instead of a generic error. The exception propagates unchanged.
/// </summary>
internal static class GovernanceConnectionOpening
{
    public static async Task OpenGovernanceAsync(this DbConnection connection, CancellationToken ct)
    {
        try
        {
            await connection.OpenAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (GovernanceStoreFailure.Mark(ex))
        {
            throw; // never reached: the filter only marks
        }
    }

    public static void OpenGovernance(this DbConnection connection)
    {
        try
        {
            connection.Open();
        }
        catch (Exception ex) when (GovernanceStoreFailure.Mark(ex))
        {
            throw; // never reached: the filter only marks
        }
    }
}
