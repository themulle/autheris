namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Applies declared dbt keys (including per-column ASC/DESC directions) per declaration so one invalid or
/// unknown-column unique test does not drop a valid primary key or sibling unique constraints.
/// </summary>
internal static class DbtDeclaredKeysImport
{
    private const int MaxReportedMissingColumns = 10;

    public static TableMetadata Apply(
        TableMetadata metadata,
        DbtDeclaredKeys? declared,
        ILogger logger,
        ICollection<string>? warnings = null)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(logger);

        if (declared is null)
        {
            return CatalogKeyDefinitionImport.Clear(metadata, logger, "dbt");
        }

        var tableDisplay = DbtIdentifierSanitizer.ForLog(metadata.Identifier.ToString());

        // Intended: each key declaration is validated on its own. An invalid one is skipped with a coded warning in the import result and the other valid keys stay.
        // A model that declares no key at all clears its stored keys (the manifest replaces the stored definition); meta.indexes is the explicit override and wins.
        if (declared.Invalid)
        {
            var rule = declared.InvalidRule ?? "INVALID_KEY_DEFINITION";
            logger.LogWarning(
                "{Source} declared an invalid key definition for table {Table} ({Rule}); the definition was dropped and the stored one kept.",
                "dbt",
                metadata.Identifier,
                rule);
            if (!declared.HasParseWarning)
            {
                var reason = declared.IsMetaIndexes ? rule : DbtKeyParseBuilder.MapRuleToReasonCode(rule);
                warnings?.Add($"Table '{tableDisplay}': declared key definition dropped ({DbtIdentifierSanitizer.ForLog(reason)}).");
            }

            return metadata;
        }

        if (declared.IsMetaIndexes || declared.DeclaredIndexes is { Count: > 0 })
        {
            return ApplyAtomicMetaIndexes(metadata, declared, tableDisplay, logger, warnings);
        }

        var collector = new CatalogKeyDefinitionImport.Collector();
        var primaryKeyFailed = false;

        if (declared.PrimaryKey is not null)
        {
            if (!CatalogKeyDefinitionImport.Collector.TryValidatePrimaryKeyCandidate(
                    declared.PrimaryKey,
                    declared.PrimaryKeyDirections,
                    out var pkRule))
            {
                primaryKeyFailed = true;
                var reason = DbtKeyParseBuilder.MapRuleToReasonCode(pkRule);
                logger.LogWarning("dbt skipped primary key declaration for table {Table} ({Reason}).", metadata.Identifier, reason);
                warnings?.Add($"Table '{tableDisplay}': skipped primary key declaration ({reason}).");
            }
            else if (FindMissingColumns(metadata, declared.PrimaryKey) is { Count: > 0 } missingPkCols)
            {
                primaryKeyFailed = true;
                var safeMissing = FormatMissingColumns(missingPkCols);
                logger.LogWarning(
                    "dbt skipped primary key declaration for table {Table} ({Reason}); unknown column(s): {Columns}.",
                    metadata.Identifier,
                    DbtSyncReasonCodes.KeyUnknownColumn,
                    safeMissing);
                warnings?.Add($"Table '{tableDisplay}': skipped primary key declaration ({DbtSyncReasonCodes.KeyUnknownColumn}); unknown column(s): {safeMissing}.");
            }
            else if (HasUndecidedColumn(metadata, declared.PrimaryKey))
            {
                primaryKeyFailed = true;
                warnings?.Add($"Table '{tableDisplay}': skipped primary key declaration ({DbtSyncReasonCodes.KeyUndecidedColumn}).");
            }
            else
            {
                collector.AddPrimaryKey(declared.PrimaryKey, declared.PrimaryKeyDirections);
            }
        }

        var skippedAtApply = AddUniqueKeys(metadata, declared, collector, tableDisplay, logger, warnings);
        if (primaryKeyFailed)
        {
            return metadata;
        }

        if (!collector.HasDeclaration)
        {
            return skippedAtApply > 0 || declared.SkippedInvalidCount > 0
                ? metadata
                : CatalogKeyDefinitionImport.Clear(metadata, logger, "dbt");
        }

        var applied = CatalogKeyDefinitionImport.TryApply(metadata, collector, logger, "dbt", out var applyFailure);
        if (applyFailure is not null)
        {
            var reason = DbtKeyParseBuilder.MapRuleToReasonCode(applyFailure);
            warnings?.Add($"Table '{tableDisplay}': declared key definition dropped ({DbtIdentifierSanitizer.ForLog(reason)}).");
        }

        return applied;
    }

    /// <summary>Adds the unique keys that can be taken over, each on its own; returns how many were skipped with a warning.</summary>
    private static int AddUniqueKeys(
        TableMetadata metadata,
        DbtDeclaredKeys declared,
        CatalogKeyDefinitionImport.Collector collector,
        string tableDisplay,
        ILogger logger,
        ICollection<string>? warnings)
    {
        var skippedAtApply = 0;
        for (var i = 0; i < declared.UniqueConstraints.Count; i++)
        {
            var cols = declared.UniqueConstraints[i];
            var dirs = declared.UniqueDirections is { } uniqueDirs && i < uniqueDirs.Count ? uniqueDirs[i] : null;
            var source = declared.UniqueSources is { } uniqueSources && i < uniqueSources.Count ? uniqueSources[i] : null;
            var safeSource = string.IsNullOrWhiteSpace(source) ? null : DbtIdentifierSanitizer.ForLog(source);
            var sourceLabel = safeSource is null ? string.Empty : $" '{safeSource}'";

            if (!CatalogKeyDefinitionImport.Collector.TryValidateIndexCandidate(cols, dirs, out var shapeRule))
            {
                skippedAtApply++;
                var reason = DbtKeyParseBuilder.MapRuleToReasonCode(shapeRule);
                logger.LogWarning(
                    "dbt skipped unique key '{Source}' for table {Table} ({Reason}).",
                    safeSource ?? "constraint",
                    metadata.Identifier,
                    reason);
                warnings?.Add($"Table '{tableDisplay}': skipped unique key{sourceLabel} ({reason}).");
                continue;
            }

            if (FindMissingColumns(metadata, cols) is { Count: > 0 } missingCols)
            {
                skippedAtApply++;
                var safeMissing = FormatMissingColumns(missingCols);
                logger.LogWarning(
                    "dbt skipped unique key '{Source}' for table {Table} ({Reason}); unknown column(s): {Columns}.",
                    safeSource ?? "constraint",
                    metadata.Identifier,
                    DbtSyncReasonCodes.KeyUnknownColumn,
                    safeMissing);
                warnings?.Add($"Table '{tableDisplay}': skipped unique key{sourceLabel} ({DbtSyncReasonCodes.KeyUnknownColumn}); unknown column(s): {safeMissing}.");
                continue;
            }

            if (HasUndecidedColumn(metadata, cols))
            {
                skippedAtApply++;
                warnings?.Add($"Table '{tableDisplay}': skipped unique key{sourceLabel} ({DbtSyncReasonCodes.KeyUndecidedColumn}).");
                continue;
            }

            if (!collector.TryAddUnique(cols, dirs, out var addRule))
            {
                skippedAtApply++;
                var reason = DbtKeyParseBuilder.MapRuleToReasonCode(addRule);
                logger.LogWarning(
                    "dbt skipped unique key '{Source}' for table {Table} ({Reason}).",
                    safeSource ?? "constraint",
                    metadata.Identifier,
                    reason);
                warnings?.Add($"Table '{tableDisplay}': skipped unique key{sourceLabel} ({reason}).");
            }
        }

        return skippedAtApply;
    }

    private static TableMetadata ApplyAtomicMetaIndexes(
        TableMetadata metadata,
        DbtDeclaredKeys declared,
        string tableDisplay,
        ILogger logger,
        ICollection<string>? warnings)
    {
        IEnumerable<string> keyColumns = [.. declared.PrimaryKey ?? [], .. (declared.DeclaredIndexes ?? []).SelectMany(static i => i.Columns), .. declared.UniqueConstraints.SelectMany(static u => u)];
        if (HasUndecidedColumn(metadata, keyColumns))
        {
            warnings?.Add($"Table '{tableDisplay}': declared meta.indexes key definition dropped ({DbtSyncReasonCodes.KeyUndecidedColumn}).");
            return metadata;
        }

        var collector = new CatalogKeyDefinitionImport.Collector();
        if (declared.PrimaryKey is not null)
        {
            collector.AddPrimaryKey(declared.PrimaryKey, declared.PrimaryKeyDirections);
        }

        if (declared.DeclaredIndexes is { Count: > 0 } declaredIndexes)
        {
            foreach (var index in declaredIndexes)
            {
                collector.AddIndex(index.Columns, index.IsUnique, index.Name, index.Directions);
            }
        }
        else
        {
            for (var i = 0; i < declared.UniqueConstraints.Count; i++)
            {
                collector.AddUnique(
                    declared.UniqueConstraints[i],
                    declared.UniqueDirections is { } unique && i < unique.Count ? unique[i] : null);
            }
        }

        if (!collector.HasDeclaration && !collector.Invalid)
        {
            return CatalogKeyDefinitionImport.Clear(metadata, logger, "dbt");
        }

        var applied = CatalogKeyDefinitionImport.TryApply(metadata, collector, logger, "dbt", out var failureRule);
        if (failureRule is not null)
        {
            warnings?.Add($"Table '{tableDisplay}': declared meta.indexes key definition dropped ({DbtIdentifierSanitizer.ForLog(failureRule)}).");
        }

        return applied;
    }

    /// <summary>A key over a masked column cannot be read by, so a column joins a key only after somebody has decided about it.</summary>
    private static bool HasUndecidedColumn(TableMetadata metadata, IEnumerable<string> columns) =>
        columns.Any(c => metadata.ColumnMaskingRules.TryGetValue(c.Trim(), out var rule) && rule.AwaitingDecision);

    private static List<string>? FindMissingColumns(TableMetadata metadata, IReadOnlyList<string> columns)
    {
        List<string>? missing = null;
        for (var i = 0; i < columns.Count; i++)
        {
            var name = columns[i].Trim();
            if (metadata.GetColumn(name) is null)
            {
                missing ??= [];
                missing.Add(name);
            }
        }

        return missing;
    }

    private static string FormatMissingColumns(IReadOnlyList<string> missingColumns)
    {
        var shown = Math.Min(missingColumns.Count, MaxReportedMissingColumns);
        var formatted = string.Join(", ", missingColumns.Take(shown).Select(DbtIdentifierSanitizer.ForLog));
        var remaining = missingColumns.Count - shown;
        return remaining > 0 ? $"{formatted}, ... (+{remaining} more)" : formatted;
    }
}
