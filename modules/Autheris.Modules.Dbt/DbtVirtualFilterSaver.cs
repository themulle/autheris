namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>Saves the virtual filters and access profiles of a governance import as the calling user and counts what was saved.</summary>
internal static class DbtVirtualFilterSaver
{
    internal readonly record struct Outcome(int Filters, int Profiles, int Failed);

    internal static async Task<Outcome> SaveAsync(
        VirtualFilterAdministrationService? admin,
        IReadOnlyList<VirtualFilter> filters,
        IReadOnlyList<VirtualFilterAccessProfile> profiles,
        VirtualFilterActor actor,
        List<string> warnings,
        ILogger logger,
        CancellationToken ct)
    {
        if (admin is null)
        {
            if (filters.Count + profiles.Count > 0)
            {
                warnings.Add("Virtual filters and access profiles cannot be saved on this deployment.");
            }

            return new Outcome(0, 0, filters.Count + profiles.Count);
        }

        int savedFilters = 0, savedProfiles = 0, failed = 0;
        foreach (var filter in filters)
        {
            try
            {
                await admin.SaveFilterAsync(filter, actor, ct: ct).ConfigureAwait(false);
                savedFilters++;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to import virtual filter '{FilterName}'", filter.Name);
                warnings.Add($"Failed to import virtual filter '{filter.Name}'.");
                failed++;
            }
        }

        foreach (var profile in profiles)
        {
            try
            {
                await admin.SaveProfileAsync(profile, actor, ct: ct).ConfigureAwait(false);
                savedProfiles++;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to import access profile '{ProfileName}'", profile.Name);
                warnings.Add($"Failed to import access profile '{profile.Name}'.");
                failed++;
            }
        }

        return new Outcome(savedFilters, savedProfiles, failed);
    }
}
