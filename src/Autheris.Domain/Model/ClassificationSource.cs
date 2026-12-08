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
    /// Ingestion-path label for product projections. <see cref="ForIngestionWrite"/> persists it as <see cref="Owner"/>: a product
    /// projection is an owner declaration.
    /// </summary>
    public const string Product = "PRODUCT";

    /// <summary>
    /// Normalises the provenance carried by a catalog or ingestion write to a persisted value. An ingestion-path writer can never
    /// claim <see cref="Admin"/>: the product label is an owner declaration (<see cref="Owner"/>), PROPOSAL and INGESTION are kept,
    /// and every other label (blank, INGEST, SEED, OPENAPI, DATACATALOG, MANUAL, ADMIN, OWNER, any unknown value) is ingestion, so
    /// an automated sync never writes a manual-ranked row that would block proposals and later ingestion.
    /// </summary>
    public static string ForIngestionWrite(string? source)
    {
        if (string.IsNullOrWhiteSpace(source))
        {
            return Ingestion;
        }

        var trimmed = source.Trim();
        if (trimmed.Equals(Product, StringComparison.OrdinalIgnoreCase))
        {
            return Owner;
        }

        return trimmed.Equals(Proposal, StringComparison.OrdinalIgnoreCase) ? Proposal : Ingestion;
    }
}
