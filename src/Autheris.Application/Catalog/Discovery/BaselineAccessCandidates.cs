namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// The tables the access status filter has to send to the decision point: the grant candidates and the tables the protection baseline can
/// allow without a consent (effective class at most Internal).
/// </summary>
internal static class BaselineAccessCandidates
{
    /// <summary>Splits the undecided tables into grant candidates and tables without a consent target.</summary>
    public static (List<TableMetadata> Candidates, List<TableMetadata> WithoutGrant) Split(
        IEnumerable<TableMetadata> tables, Func<TableMetadata, bool> isDecided, Func<TableMetadata, bool> isCandidate)
    {
        List<TableMetadata> candidates = [];
        List<TableMetadata> withoutGrant = [];
        foreach (var table in tables)
        {
            if (!isDecided(table))
            {
                (isCandidate(table) ? candidates : withoutGrant).Add(table);
            }
        }

        return (candidates, withoutGrant);
    }

    /// <summary>The tables of <paramref name="withoutGrant"/> that the baseline can allow. Without a protection provider none is added.</summary>
    public static async Task<List<TableMetadata>> BaselineAsync(
        IProtectionSnapshotProvider? provider, IReadOnlyList<TableMetadata> withoutGrant, CancellationToken ct)
    {
        if (provider is null || withoutGrant.Count == 0)
        {
            return [];
        }

        var protections = await provider.ResolveManyAsync(withoutGrant, ct).ConfigureAwait(false);
        var result = new List<TableMetadata>();
        foreach (var table in withoutGrant)
        {
            if (!protections.TryGetValue(table.Identifier, out var protection))
            {
                continue;
            }

            var effective = protection.TableClass.NormalizeOrConfidential();
            foreach (var column in protection.Columns.Values)
            {
                effective = ProtectionClassExtensions.Max(effective, column.EffectiveClass.NormalizeOrConfidential());
            }

            if (!effective.IsStricterThan(ProtectionClass.Internal))
            {
                result.Add(table);
            }
        }

        return result;
    }
}
