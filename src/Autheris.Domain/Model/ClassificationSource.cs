namespace Autheris.Domain.Model;

using System;

/// <summary>
/// Provenance of a column classification row (codes and protection alike) and the precedence rank derived from it. Manual decisions
/// (<see cref="Admin"/>, <see cref="Owner"/>) outrank an approved proposal, which outranks automated ingestion. An unknown or missing
/// value is treated as a manual decision (fail closed), so an unrecognised row can never be overwritten by a lower-ranked writer.
/// </summary>
public static class ClassificationSource
{
    public const string Admin = "ADMIN";
    public const string Owner = "OWNER";
    public const string Proposal = "PROPOSAL";
    public const string Ingestion = "INGESTION";

    public const int IngestionRank = 1;
    public const int ProposalRank = 2;
    public const int ManualRank = 3;

    /// <summary>Precedence rank: INGESTION = 1, PROPOSAL = 2, everything else (ADMIN, OWNER, unknown, null) = 3.</summary>
    public static int Rank(string? source) => source switch
    {
        Ingestion => IngestionRank,
        Proposal => ProposalRank,
        _ => ManualRank
    };

    /// <summary>True for the four persisted source values.</summary>
    public static bool IsKnown(string? source) => source is Admin or Owner or Proposal or Ingestion;

    /// <summary>
    /// Normalises the provenance carried by a catalog or ingestion write to one of the four persisted values. A missing value or a
    /// legacy automated label (INGEST, SEED) is ingestion; a known value is kept; any other label is treated as a manual decision
    /// (fail closed), matching the backfill of the provenance migration.
    /// </summary>
    public static string ForIngestionWrite(string? source)
    {
        if (string.IsNullOrWhiteSpace(source))
        {
            return Ingestion;
        }

        var trimmed = source.Trim();
        if (trimmed.Equals("INGEST", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("SEED", StringComparison.OrdinalIgnoreCase))
        {
            return Ingestion;
        }

        foreach (var known in KnownValues)
        {
            if (trimmed.Equals(known, StringComparison.OrdinalIgnoreCase))
            {
                return known;
            }
        }

        return Admin;
    }

    private static readonly string[] KnownValues = [Admin, Owner, Proposal, Ingestion];
}
