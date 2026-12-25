namespace Autheris.Application.Common.Yaml;

using System;

/// <summary>
/// Limits that <see cref="StrictYamlReader"/> enforces. The caller supplies them; every value must be positive and the document size
/// can never exceed <see cref="AbsoluteMaxDocumentBytes"/>, so a misconfigured caller cannot switch a limit off.
/// </summary>
public sealed record StrictYamlLimits
{
    /// <summary>Hard ceiling for <see cref="MaxDocumentBytes"/>.</summary>
    public const int AbsoluteMaxDocumentBytes = 32 * 1024 * 1024;

    /// <summary>Largest document in UTF-8 bytes.</summary>
    public int MaxDocumentBytes { get; init; } = 8 * 1024 * 1024;

    /// <summary>Deepest nesting of mappings and sequences (the root mapping has depth 1).</summary>
    public int MaxDepth { get; init; } = 24;

    /// <summary>Largest number of mappings plus sequences in the document.</summary>
    public int MaxObjects { get; init; } = 2000;

    /// <summary>Largest number of keys of one mapping and of items of one sequence.</summary>
    public int MaxPropertiesPerObject { get; init; } = 2000;

    /// <summary>Largest number of parser events in the document, scalars included.</summary>
    public int MaxEvents { get; init; } = 2_000_000;

    /// <summary>Longest scalar in UTF-16 code units.</summary>
    public int MaxScalarLength { get; init; } = 32 * 1024;

    /// <summary>Throws <see cref="ArgumentOutOfRangeException"/> when a limit is not positive or the document ceiling is exceeded.</summary>
    public void Validate()
    {
        Positive(MaxDocumentBytes, nameof(MaxDocumentBytes));
        if (MaxDocumentBytes > AbsoluteMaxDocumentBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxDocumentBytes), "The document size limit exceeds the absolute ceiling.");
        }

        Positive(MaxDepth, nameof(MaxDepth));
        Positive(MaxObjects, nameof(MaxObjects));
        Positive(MaxPropertiesPerObject, nameof(MaxPropertiesPerObject));
        Positive(MaxEvents, nameof(MaxEvents));
        Positive(MaxScalarLength, nameof(MaxScalarLength));
    }

    private static void Positive(int value, string name)
    {
        if (value <= 0)
        {
            throw new ArgumentOutOfRangeException(name, "A YAML limit must be positive.");
        }
    }
}
