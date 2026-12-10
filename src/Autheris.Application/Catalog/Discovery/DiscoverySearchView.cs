namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The caller's view of one catalog search candidate: what a search verifies and ranks by (which columns are visible, which column texts
/// are withheld, the table and column texts in the requested language, tags and source text). It answers exactly what the projected
/// search view (<see cref="DiscoveryAccessMapper.MapSearchView"/>) answers, without building a <see cref="DiscoveryObject"/> per candidate:
/// the per-caller part is one flag byte per column, and only for a table that hides something from the caller; every text is read from
/// the catalog table and sanitized as the projection sanitizes it when a field is enumerated. A full projection memoized for the request
/// is used as is (<see cref="FromProjected"/>).
/// </summary>
internal sealed class DiscoverySearchView
{
    // Per-column flags of a restricted table; a column without Projected is discovery-hidden (never projected).
    internal const byte Projected = 1;
    internal const byte Visible = 2;
    internal const byte TextWithheld = 4;

    // The projection withholds texts by column name: a visible column whose (case-insensitive) namesake has its text withheld lists no text either.
    internal const byte TextSkipped = 8;

    private static readonly DiscoverySearchView UnrestrictedView = new(restricted: false, projection: null, columnFlags: null, language: null, procedureDescription: null);

    private DiscoverySearchView(bool restricted, DiscoveryObject? projection, byte[]? columnFlags, string? language, string? procedureDescription)
    {
        IsRestricted = restricted;
        Projection = projection;
        ColumnFlags = columnFlags;
        Language = language;
        ProcedureDescription = procedureDescription;
    }

    /// <summary>True when the caller sees less than the table holds: a column removed (no access, or discovery-hidden) or a column text withheld.</summary>
    public bool IsRestricted { get; }

    /// <summary>The full projection this view was taken from, or null for a compact view.</summary>
    internal DiscoveryObject? Projection { get; }

    /// <summary>Per table column (same index) of a restricted compact view: <see cref="Projected"/>, <see cref="Visible"/>, <see cref="TextWithheld"/>.</summary>
    internal byte[]? ColumnFlags { get; }

    internal string? Language { get; }

    /// <summary>The registered description of a procedure product that has no catalog description (what the projection shows instead).</summary>
    internal string? ProcedureDescription { get; }

    /// <summary>The view of a full projection memoized for the request.</summary>
    public static DiscoverySearchView FromProjected(TableMetadata table, DiscoveryObject projected) =>
        new(DiscoveryVisibleTextMatcher.IsRestricted(table, projected), projected, columnFlags: null, language: null, procedureDescription: null);

    /// <summary>
    /// The caller's view of <paramref name="table"/> under the Discover <paramref name="decision"/>, with the column states and withheld
    /// texts <see cref="DiscoveryAccessMapper.Map"/> computes for it. A table with nothing hidden from the caller allocates nothing.
    /// </summary>
    public static DiscoverySearchView Create(
        TableMetadata table,
        TableAccessDecision decision,
        string? language,
        bool hideMaskedTextForRestrictedScopes,
        TenantId tenant,
        IProcedureRegistry? procedureRegistry)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(decision);

        var columns = table.Columns;
        if (!HidesAnything(table, decision, hideMaskedTextForRestrictedScopes))
        {
            var description = ResolveProcedureDescription(table, language, tenant, procedureRegistry);
            return description is null && string.IsNullOrWhiteSpace(language)
                ? UnrestrictedView
                : new DiscoverySearchView(restricted: false, projection: null, columnFlags: null, language, description);
        }

        var flags = new byte[columns.Count];
        var anyTextWithheld = false;
        for (var i = 0; i < columns.Count; i++)
        {
            var column = columns[i];
            if (column.DiscoveryHidden)
            {
                continue;
            }

            var state = DiscoveryAccessMapper.MapColumnState(table, decision, column.ColumnName).State;
            var flag = Projected;
            if (DiscoveryColumnVisibility.IsVisible(state))
            {
                flag |= Visible;
            }

            if (DiscoveryAccessMapper.HidesColumnText(state, table, decision, column.ColumnName, hideMaskedTextForRestrictedScopes))
            {
                flag |= TextWithheld;
            }

            flags[i] = flag;
            anyTextWithheld |= (flag & TextWithheld) != 0;
        }

        if (anyTextWithheld)
        {
            MarkSkippedTexts(columns, flags);
        }

        return new DiscoverySearchView(
            HasRestrictedColumns(columns, flags),
            projection: null,
            flags,
            language,
            ResolveProcedureDescription(table, language, tenant, procedureRegistry));
    }

    // Nothing hidden: every column is projected, visible and keeps its text. Then every table column has a visible projected column of
    // its name and no text is withheld, which is exactly the unrestricted projection.
    private static bool HidesAnything(TableMetadata table, TableAccessDecision decision, bool hideMaskedTextForRestrictedScopes)
    {
        var columns = table.Columns;
        for (var i = 0; i < columns.Count; i++)
        {
            var column = columns[i];
            if (column.DiscoveryHidden)
            {
                return true;
            }

            var state = DiscoveryAccessMapper.MapColumnState(table, decision, column.ColumnName).State;
            if (!DiscoveryColumnVisibility.IsVisible(state) ||
                DiscoveryAccessMapper.HidesColumnText(state, table, decision, column.ColumnName, hideMaskedTextForRestrictedScopes))
            {
                return true;
            }
        }

        return false;
    }

    // The projection's rule (DiscoveryVisibleTextMatcher.IsRestricted): a withheld text of a projected column, or a table column with no
    // visible projected column of the same name (case-insensitive, so a visible namesake counts as the projection lists it by name).
    private static bool HasRestrictedColumns(IReadOnlyList<TableColumn> columns, byte[] flags)
    {
        foreach (var flag in flags)
        {
            if ((flag & (Projected | TextWithheld)) == (Projected | TextWithheld))
            {
                return true;
            }
        }

        for (var i = 0; i < columns.Count; i++)
        {
            if ((flags[i] & (Projected | Visible)) == (Projected | Visible))
            {
                continue;
            }

            var found = false;
            for (var j = 0; j < columns.Count && !found; j++)
            {
                found = j != i &&
                        (flags[j] & (Projected | Visible)) == (Projected | Visible) &&
                        string.Equals(columns[j].ColumnName, columns[i].ColumnName, StringComparison.OrdinalIgnoreCase);
            }

            if (!found)
            {
                return true;
            }
        }

        return false;
    }

    private static void MarkSkippedTexts(IReadOnlyList<TableColumn> columns, byte[] flags)
    {
        for (var i = 0; i < columns.Count; i++)
        {
            for (var j = 0; j < columns.Count; j++)
            {
                if ((flags[j] & (Projected | TextWithheld)) == (Projected | TextWithheld) &&
                    string.Equals(columns[j].ColumnName, columns[i].ColumnName, StringComparison.OrdinalIgnoreCase))
                {
                    flags[i] |= TextSkipped;
                    break;
                }
            }
        }
    }

    // ProcedureProductMetadataResolver.ApplyTo: a procedure without a catalog description shows its registered description or summary.
    private static string? ResolveProcedureDescription(TableMetadata table, string? language, TenantId tenant, IProcedureRegistry? registry)
    {
        if (table.Table.ObjectKind != DiscoveryObjectKind.Procedure || DiscoveryVisibleTextMatcher.ProjectedTableDescription(table, language) is not null)
        {
            return null;
        }

        var definition = ProcedureProductMetadataResolver.TryResolve(registry, table, tenant);
        return DiscoveryTextSanitizer.SanitizeText(definition?.Description ?? definition?.Summary, DiscoveryTextSanitizer.MaxDescriptionRunes);
    }
}
