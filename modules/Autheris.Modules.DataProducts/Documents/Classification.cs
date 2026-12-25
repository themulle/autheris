namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using Autheris.Domain.Security;

/// <summary>The data categories accepted in <c>classification</c>.</summary>
public enum DataCategory
{
    Pii,
    PiiSpecial,
    Financial,
    Credentials,
}

/// <summary>
/// The <c>classification</c> of a property. It names either a data category or a protection class, never both and never a synonym. A property that has
/// both puts the category here and its class into <c>autheris_columnProtectionClass</c>.
/// </summary>
public sealed record DocumentClassification(DataCategory? Category, ProtectionClass? ProtectionClass)
{
    /// <summary>The canonical spelling.</summary>
    public string Code => Category switch
    {
        DataCategory.Pii => "PII",
        DataCategory.PiiSpecial => "PII_SPECIAL",
        DataCategory.Financial => "FINANCIAL",
        DataCategory.Credentials => "CREDENTIALS",
        _ => ProtectionClass!.Value.ToString().ToUpperInvariant(),
    };
}

/// <summary>The classification vocabulary. Matching ignores case, allows no surrounding space and knows no synonyms.</summary>
public static class DocumentClassifications
{
    /// <summary>The protection classes a control accepts, from the lowest to the highest.</summary>
    public static IReadOnlyList<string> ProtectionClassCodes { get; } = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"];

    /// <summary>Every value <c>classification</c> accepts: the data categories and the protection classes.</summary>
    public static IReadOnlyList<string> Codes { get; } = ["PII", "PII_SPECIAL", "FINANCIAL", "CREDENTIALS", .. ProtectionClassCodes];

    /// <summary>Parses one value; false for anything outside the vocabulary.</summary>
    public static bool TryParse(string? value, out DocumentClassification classification)
    {
        classification = null!;
        if (value is null)
        {
            return false;
        }

        if (value.Equals("PII", StringComparison.OrdinalIgnoreCase))
        {
            classification = new DocumentClassification(DataCategory.Pii, null);
        }
        else if (value.Equals("PII_SPECIAL", StringComparison.OrdinalIgnoreCase))
        {
            classification = new DocumentClassification(DataCategory.PiiSpecial, null);
        }
        else if (value.Equals("FINANCIAL", StringComparison.OrdinalIgnoreCase))
        {
            classification = new DocumentClassification(DataCategory.Financial, null);
        }
        else if (value.Equals("CREDENTIALS", StringComparison.OrdinalIgnoreCase))
        {
            classification = new DocumentClassification(DataCategory.Credentials, null);
        }
        else if (TryParseProtectionClass(value, out var protection))
        {
            classification = new DocumentClassification(null, protection);
        }
        else
        {
            return false;
        }

        return true;
    }

    /// <summary>Parses a protection class by exact name (any case); false for anything else.</summary>
    public static bool TryParseProtectionClass(string? value, out ProtectionClass protectionClass)
    {
        protectionClass = ProtectionClass.Confidential;
        if (value is null)
        {
            return false;
        }

        foreach (var candidate in new[] { ProtectionClass.Public, ProtectionClass.Internal, ProtectionClass.Confidential, ProtectionClass.Secret })
        {
            if (value.Equals(candidate.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                protectionClass = candidate;
                return true;
            }
        }

        return false;
    }
}
