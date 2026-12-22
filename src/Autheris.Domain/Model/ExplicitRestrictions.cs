namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Interfaces;

/// <summary>
/// The restrictions the consent stage derived from explicit DENY consents, kept apart from the decision trace: hard-denied columns,
/// masked columns, deny row filters, and whether a deny could not be evaluated. A later stage that has to apply the restrictions
/// of an explicit DENY on a table without an allow grant reads this member and nothing else. The decision cache persists it as is.
/// </summary>
public sealed record ExplicitRestrictions
{
    private static readonly IReadOnlySet<string> EmptyColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>No explicit restriction.</summary>
    public static ExplicitRestrictions None { get; } = new();

    /// <summary>Columns with an explicit column DENY.</summary>
    public IReadOnlySet<string> DeniedColumns { get; init; } = EmptyColumns;

    /// <summary>Columns with an explicit column MASK rule (a column that is also denied is not listed here).</summary>
    public IReadOnlySet<string> MaskedColumns { get; init; } = EmptyColumns;

    /// <summary>The row filters of every DENY consent that has filters, one list per consent.</summary>
    public IReadOnlyList<IReadOnlyList<ConsentRowFilter>> DenyRowFilters { get; init; } = [];

    /// <summary>True when a DENY could not be evaluated (for example a stored deny row filter cannot be rendered): the decision must stay denied.</summary>
    public bool DenyNotEvaluable { get; init; }

    /// <summary>True when nothing restricts the caller explicitly.</summary>
    public bool IsEmpty => DeniedColumns.Count == 0 && MaskedColumns.Count == 0 && DenyRowFilters.Count == 0 && !DenyNotEvaluable;

    /// <summary>Builds the member; a masked column that is also denied stays denied.</summary>
    public static ExplicitRestrictions Create(
        IEnumerable<string> deniedColumns,
        IEnumerable<string> maskedColumns,
        IEnumerable<IReadOnlyList<ConsentRowFilter>> denyRowFilters,
        bool denyNotEvaluable = false)
    {
        var denied = new HashSet<string>(deniedColumns, StringComparer.OrdinalIgnoreCase);
        var masked = new HashSet<string>(maskedColumns.Where(c => !denied.Contains(c)), StringComparer.OrdinalIgnoreCase);
        return new ExplicitRestrictions
        {
            DeniedColumns = denied,
            MaskedColumns = masked,
            DenyRowFilters = denyRowFilters.ToList(),
            DenyNotEvaluable = denyNotEvaluable
        };
    }

    /// <summary>The restricted columns as column access levels (Deny wins over Mask).</summary>
    public Dictionary<string, ColumnAccessLevel> ToColumnAccess()
    {
        var result = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in MaskedColumns)
        {
            result[column] = ColumnAccessLevel.Mask;
        }

        foreach (var column in DeniedColumns)
        {
            result[column] = ColumnAccessLevel.Deny;
        }

        return result;
    }

    private sealed class Dto
    {
        public List<string>? DeniedColumns { get; set; }
        public List<string>? MaskedColumns { get; set; }
        public List<List<ConsentRowFilter>>? DenyRowFilters { get; set; }
        public bool? DenyNotEvaluable { get; set; }
    }

    public string ToJson() => JsonSerializer.Serialize(new Dto
    {
        DeniedColumns = [.. DeniedColumns.OrderBy(static c => c, StringComparer.Ordinal)],
        MaskedColumns = [.. MaskedColumns.OrderBy(static c => c, StringComparer.Ordinal)],
        DenyRowFilters = DenyRowFilters.Select(static f => f.ToList()).ToList(),
        DenyNotEvaluable = DenyNotEvaluable
    });

    /// <summary>Fail closed: anything that is not a complete, well-formed value is rejected (the cache entry is then a miss).</summary>
    public static bool TryParse(string? json, out ExplicitRestrictions? restrictions)
    {
        restrictions = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            var dto = JsonSerializer.Deserialize<Dto>(json);
            if (dto?.DeniedColumns is null || dto.MaskedColumns is null || dto.DenyRowFilters is null || dto.DenyNotEvaluable is null
                || dto.DeniedColumns.Any(static c => string.IsNullOrWhiteSpace(c))
                || dto.MaskedColumns.Any(static c => string.IsNullOrWhiteSpace(c))
                || dto.DenyRowFilters.Any(static f => f is null || f.Any(static x => x is null)))
            {
                return false;
            }

            restrictions = Create(
                dto.DeniedColumns,
                dto.MaskedColumns,
                dto.DenyRowFilters.Select(static f => (IReadOnlyList<ConsentRowFilter>)f),
                dto.DenyNotEvaluable.Value);
            return true;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or ArgumentException)
        {
            return false;
        }
    }
}
