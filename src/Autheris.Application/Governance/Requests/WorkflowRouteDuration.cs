namespace Autheris.Application.Governance.Requests;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Routing;

internal static class WorkflowRouteDuration
{
    /// <summary>True when a finite validity runs longer than the maximum duration of the route.</summary>
    public static bool Exceeds(ConsentWorkflowRouteResolution route, DateTimeOffset validFrom, DateTimeOffset validTo) =>
        validTo != default && validTo < DateTimeOffset.MaxValue.AddDays(-1) &&
        route.MaxDurationDays > 0 && route.MaxDurationDays < int.MaxValue &&
        validTo > validFrom.AddDays(route.MaxDurationDays);

    /// <summary>Refuses an approval whose validity runs longer than the maximum duration of the workflow route of the table.</summary>
    public static async Task EnsureWithinMaximumDurationAsync(
        this IConsentWorkflowRouter? router, TableIdentifier table, DateTimeOffset validFrom, DateTimeOffset validTo, CancellationToken ct)
    {
        if (router is null || validTo == default || validTo >= DateTimeOffset.MaxValue.AddDays(-1))
        {
            return;
        }

        var resolution = await router.ResolveForTableAsync(table, ct).ConfigureAwait(false);
        if (Exceeds(resolution, validFrom, validTo))
        {
            throw new ConsentDecisionException(
                ConsentDecisionErrorCodes.ValidityExceedsMaximum,
                $"The validity exceeds the maximum of {resolution.MaxDurationDays} days of the workflow route.",
                422);
        }
    }
}
