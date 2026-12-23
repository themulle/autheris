namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Interfaces;

/// <summary>
/// POL-3 / R-POL-11: the column snapshot frozen into a consent when a request is approved (GraphQL approve, ITSM
/// activation in both governance repositories, the data grant applier). A column that is classified or has a masking rule is masked,
/// every other column is clear; with requested target columns every other column is denied. Columns added later are not part of the
/// consent, so they stay denied.
/// </summary>
public static class ConsentColumnSnapshot
{
    public static ColumnAccessLevel AccessLevelFor(bool classified, bool hasMaskingRule) =>
        classified || hasMaskingRule ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear;

    /// <summary>The level of one column: <see cref="ColumnAccessLevel.Deny"/> when target columns were requested and it is not one of them, else <see cref="AccessLevelFor(bool, bool)"/>.</summary>
    public static ColumnAccessLevel AccessLevelFor(string columnName, bool classified, bool hasMaskingRule, IReadOnlyCollection<string>? targetColumns) =>
        targetColumns is { Count: > 0 } && !targetColumns.Contains(columnName, StringComparer.OrdinalIgnoreCase)
            ? ColumnAccessLevel.Deny
            : AccessLevelFor(classified, hasMaskingRule);

    public static IReadOnlyList<ConsentColumnRule> FromMetadata(TableMetadata metadata) =>
        metadata.Columns
            .Select(col => new ConsentColumnRule
            {
                ColumnName = col.ColumnName,
                AccessLevel = AccessLevelFor(ClassificationMetadata.IsColumnSensitive(metadata, col), hasMaskingRule: false)
            })
            .ToList();

    /// <summary>
    /// The column rules of a data consent for an approved request, one rule per column of the table: the requested target columns (all
    /// columns when none were requested) at <see cref="AccessLevelFor(string, bool, bool, IReadOnlyCollection{string}?)"/>, every other
    /// column denied. A write-only request gets no column rules, which keeps the consent write-only.
    /// </summary>
    public static IReadOnlyList<ConsentColumnRule> ForRequest(
        Guid consentId, TableMetadata metadata, IReadOnlyCollection<string>? targetColumns, bool grantReadColumns)
    {
        if (!grantReadColumns)
        {
            return [];
        }

        return metadata.Columns
            .Select(col => new ConsentColumnRule
            {
                Id = Guid.NewGuid(),
                ConsentId = consentId,
                TableColumnId = col.Id,
                ColumnName = col.ColumnName,
                AccessLevel = AccessLevelFor(
                    col.ColumnName, ClassificationMetadata.IsColumnSensitive(metadata, col), hasMaskingRule: false, targetColumns)
            })
            .ToList();
    }
}
