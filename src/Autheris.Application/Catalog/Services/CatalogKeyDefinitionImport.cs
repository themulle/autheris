namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Issue #94 (D-8): the one place where ingestion paths (data catalog sync, OpenMetadata, dbt, OpenAPI) turn a declared
/// primary key / unique constraint of an untrusted source into a table definition. The definition is validated with the
/// <see cref="TableKeyDefinitionValidator"/> and requested for replacement only when the source actually declares keys; an invalid
/// definition is dropped as a whole while the table itself is still ingested (stored definition kept, flag false).
/// </summary>
public static class CatalogKeyDefinitionImport
{
    /// <summary>
    /// Collects the primary key and unique constraints of one untrusted source object. The size caps are applied while adding, before
    /// anything is copied: a violation (empty or oversized column list, second primary key, too many unique constraints) marks the whole
    /// declaration invalid.
    /// </summary>
    public sealed class Collector
    {
        private readonly List<TableIndexDefinition> _indexes = new();
        private readonly HashSet<string> _indexNames = new(StringComparer.OrdinalIgnoreCase);
        private IReadOnlyList<string>? _primaryKey;
        private IReadOnlyList<KeyColumnDirection>? _primaryKeyDirections;

        public bool Invalid { get; private set; }

        public string? InvalidRule { get; private set; }

        public void MarkInvalid(string ruleCode)
        {
            Invalid = true;
            InvalidRule ??= ruleCode;
        }

        public IReadOnlyList<string>? PrimaryKey => Invalid ? null : _primaryKey;

        /// <summary>Directions of <see cref="PrimaryKey"/> (canonical: null when all ascending or undeclared).</summary>
        public IReadOnlyList<KeyColumnDirection>? PrimaryKeyDirections => Invalid ? null : _primaryKeyDirections;

        public IReadOnlyList<TableIndexDefinition>? Indexes => Invalid ? null : _indexes;

        public int IndexCount => _indexes.Count;

        public bool HasDeclaration => !Invalid && (_primaryKey is { Count: > 0 } || _indexes.Count > 0);

        public void AddPrimaryKey(IReadOnlyList<string>? columns, IReadOnlyList<KeyColumnDirection>? directions = null)
        {
            if (_primaryKey is not null)
            {
                MarkInvalid("DUPLICATE_PRIMARY_KEY");
                return;
            }

            if (!TryValidatePrimaryKeyCandidate(columns, directions, out _))
            {
                MarkInvalid("INVALID_PRIMARY_KEY");
                return;
            }

            _primaryKey = columns!.ToArray();
            _primaryKeyDirections = KeyDirections.Canonical(directions?.ToArray());
        }

        public void AddUnique(IReadOnlyList<string>? columns, IReadOnlyList<KeyColumnDirection>? directions = null) =>
            AddIndex(columns, isUnique: true, name: null, directions: directions);

        public void AddIndex(IReadOnlyList<string>? columns, bool isUnique, string? name = null, IReadOnlyList<KeyColumnDirection>? directions = null)
        {
            if (!TryAddIndexCore(columns, isUnique, name, directions, out var ruleCode))
            {
                MarkInvalid(ruleCode!);
            }
        }

        /// <summary>
        /// Validates and adds a single unnamed unique constraint without marking the whole <see cref="Collector"/>
        /// invalid when this declaration fails.
        /// </summary>
        public bool TryAddUnique(
            IReadOnlyList<string>? columns,
            IReadOnlyList<KeyColumnDirection>? directions,
            out string? errorRule)
        {
            if (Invalid)
            {
                errorRule = InvalidRule ?? "INVALID_KEY_DEFINITION";
                return false;
            }

            return TryAddIndexCore(columns, isUnique: true, name: null, directions, out errorRule);
        }

        public static bool TryValidatePrimaryKeyCandidate(
            IReadOnlyList<string>? columns,
            IReadOnlyList<KeyColumnDirection>? directions,
            out string? errorRule)
        {
            if (!CapsHold(columns) || !HasDistinctColumns(columns!))
            {
                errorRule = "INVALID_PRIMARY_KEY";
                return false;
            }

            if (!DirectionsMatch(columns!, directions) || !AllDefinedDirections(directions))
            {
                errorRule = "INVALID_KEY_DIRECTIONS";
                return false;
            }

            errorRule = null;
            return true;
        }

        public static bool TryValidateIndexCandidate(
            IReadOnlyList<string>? columns,
            IReadOnlyList<KeyColumnDirection>? directions,
            out string? errorRule)
        {
            if (!CapsHold(columns) || !HasDistinctColumns(columns!))
            {
                errorRule = "INVALID_INDEX_COLUMNS";
                return false;
            }

            if (!DirectionsMatch(columns!, directions) || !AllDefinedDirections(directions))
            {
                errorRule = "INVALID_INDEX_DIRECTIONS";
                return false;
            }

            errorRule = null;
            return true;
        }

        private bool TryAddIndexCore(
            IReadOnlyList<string>? columns,
            bool isUnique,
            string? name,
            IReadOnlyList<KeyColumnDirection>? directions,
            out string? errorRule)
        {
            if (!TryValidateIndexCandidate(columns, directions, out errorRule))
            {
                return false;
            }

            if (name is not null)
            {
                if (!TableKeyDefinitionValidator.IsValidIndexName(name))
                {
                    errorRule = "INVALID_INDEX_NAME";
                    return false;
                }

                if (_indexNames.Contains(name))
                {
                    errorRule = "DUPLICATE_INDEX_NAME";
                    return false;
                }
            }

            var canonicalDirections = KeyDirections.Canonical(directions?.ToArray());
            if (name is null)
            {
                if (_indexes.Any(i => i.IsUnique == isUnique &&
                                      i.Columns.SequenceEqual(columns!, StringComparer.OrdinalIgnoreCase) &&
                                      KeyDirectionsEqual(i.Directions, canonicalDirections)))
                {
                    errorRule = null;
                    return true;
                }

                if (isUnique && _primaryKey is not null && _primaryKey.SequenceEqual(columns!, StringComparer.OrdinalIgnoreCase) &&
                    KeyDirectionsEqual(_primaryKeyDirections, canonicalDirections))
                {
                    errorRule = null;
                    return true;
                }
            }

            if (_indexes.Count >= TableKeyDefinitionValidator.MaxIndexesPerTable)
            {
                errorRule = "INDEXES_TOO_MANY";
                return false;
            }

            var effectiveName = name ?? NextGeneratedName(isUnique);
            _indexNames.Add(effectiveName);
            _indexes.Add(new TableIndexDefinition(effectiveName, columns!.ToArray(), isUnique, canonicalDirections));
            errorRule = null;
            return true;
        }

        private string NextGeneratedName(bool isUnique)
        {
            var pos = _indexes.Count + 1;
            var candidate = isUnique ? UniqueIndexName(pos) : NonUniqueIndexName(pos);
            while (_indexNames.Contains(candidate))
            {
                pos++;
                candidate = isUnique ? UniqueIndexName(pos) : NonUniqueIndexName(pos);
            }

            return candidate;
        }

        private static bool HasDistinctColumns(IReadOnlyList<string> columns)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var col in columns)
            {
                if (string.IsNullOrWhiteSpace(col) || !seen.Add(col.Trim()))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool KeyDirectionsEqual(IReadOnlyList<KeyColumnDirection>? left, IReadOnlyList<KeyColumnDirection>? right)
        {
            if (left is null && right is null) return true;
            if (left is null || right is null) return false;
            return left.SequenceEqual(right);
        }

        private static bool DirectionsMatch(IReadOnlyList<string> columns, IReadOnlyList<KeyColumnDirection>? directions) =>
            directions is null || directions.Count == columns.Count;

        private static bool AllDefinedDirections(IReadOnlyList<KeyColumnDirection>? directions)
        {
            if (directions is null)
            {
                return true;
            }

            for (var i = 0; i < directions.Count; i++)
            {
                if (!Enum.IsDefined(directions[i]))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool CapsHold(IReadOnlyList<string>? columns) =>
            columns is { Count: > 0 and <= TableKeyDefinitionValidator.MaxColumnsPerKey };
    }

    /// <summary>Applies a <see cref="Collector"/>: nothing declared leaves the table unchanged; an invalid declaration is dropped with a warning.</summary>
    public static TableMetadata Apply(TableMetadata metadata, Collector collector, ILogger logger, string source) =>
        TryApply(metadata, collector, logger, source, out _);

    /// <summary>
    /// Applies a <see cref="Collector"/> and outputs <paramref name="failureRule"/> when the declared key definition was invalid and dropped.
    /// </summary>
    public static TableMetadata TryApply(TableMetadata metadata, Collector collector, ILogger logger, string source, out string? failureRule)
    {
        ArgumentNullException.ThrowIfNull(collector);
        ArgumentNullException.ThrowIfNull(logger);
        if (collector.Invalid)
        {
            failureRule = collector.InvalidRule ?? "INVALID_KEY_DEFINITION";
            logger.LogWarning(
                "{Source} declared an invalid key definition for table {Table} ({Rule}); the definition was dropped and the stored one kept.",
                source, metadata.Identifier, failureRule);
            return metadata;
        }

        return TryApply(metadata, collector.PrimaryKey, collector.Indexes, logger, source, out failureRule, collector.PrimaryKeyDirections);
    }

    /// <summary>Name of the n-th (1-based) unnamed unique constraint of a source, e.g. OpenMetadata <c>UNIQUE</c> or dbt <c>unique</c>.</summary>
    public static string UniqueIndexName(int oneBasedPosition) => $"uq_{oneBasedPosition}";

    /// <summary>Name of the n-th (1-based) unnamed non-unique index of a source.</summary>
    public static string NonUniqueIndexName(int oneBasedPosition) => $"ix_{oneBasedPosition}";

    /// <summary>
    /// Returns <paramref name="metadata"/> carrying the declared definition and <c>ReplaceKeyDefinition = true</c>; or unchanged when the
    /// source declares nothing or the declaration is invalid (Warning with table id and rule, never values).
    /// </summary>
    public static TableMetadata Apply(
        TableMetadata metadata,
        IReadOnlyList<string>? primaryKey,
        IReadOnlyList<TableIndexDefinition>? indexes,
        ILogger logger,
        string source,
        IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null) =>
        TryApply(metadata, primaryKey, indexes, logger, source, out _, primaryKeyDirections);

    private static TableMetadata TryApply(
        TableMetadata metadata,
        IReadOnlyList<string>? primaryKey,
        IReadOnlyList<TableIndexDefinition>? indexes,
        ILogger logger,
        string source,
        out string? failureRule,
        IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(logger);
        failureRule = null;

        var hasKey = primaryKey is { Count: > 0 };
        var hasIndexes = indexes is { Count: > 0 };
        if (!hasKey && !hasIndexes)
        {
            return metadata;
        }

        try
        {
            var validated = TableKeyDefinitionValidator.Validate(metadata with
            {
                PrimaryKeyColumns = primaryKey ?? Array.Empty<string>(),
                PrimaryKeyDirections = primaryKeyDirections ?? Array.Empty<KeyColumnDirection>(),
                Indexes = indexes ?? Array.Empty<TableIndexDefinition>(),
                ReplaceKeyDefinition = true
            });

            logger.LogInformation(
                "{Source} replaces the declared key definition of table {Table} (primary key columns: {PrimaryKeyColumns}, indexes: {Indexes}).",
                source, metadata.Identifier, validated.PrimaryKeyColumns.Count, validated.Indexes.Count);
            return validated;
        }
        catch (TableDefinitionException ex)
        {
            failureRule = ex.RuleCode;
            logger.LogWarning(
                "{Source} declared an invalid key definition for table {Table}; the definition was dropped and the stored one kept: {Rule}",
                source, metadata.Identifier, ex.RuleCode);
            return metadata;
        }
    }

    /// <summary>
    /// Clears any stored primary key, indexes, and legacy column key markers on <paramref name="metadata"/> with
    /// <c>ReplaceKeyDefinition = true</c>. Returns <paramref name="metadata"/> unchanged when nothing is currently stored.
    /// </summary>
    public static TableMetadata Clear(TableMetadata metadata, ILogger logger, string source)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(logger);

        var hasColumnMarkers = metadata.Columns.Any(TableKeyMarkers.HasMarker);
        var hasStoredKeys = metadata.PrimaryKeyColumns.Count > 0 ||
            metadata.PrimaryKeyDirections.Count > 0 ||
            metadata.Indexes.Count > 0 ||
            hasColumnMarkers;
        if (!hasStoredKeys)
        {
            return metadata;
        }

        var updatedColumns = hasColumnMarkers
            ? metadata.Columns.Select(StripKeyMarkers).ToList()
            : metadata.Columns;

        logger.LogInformation(
            "{Source} cleared the declared key definition of table {Table} (previous primary key columns: {PrimaryKeyColumns}, indexes: {Indexes}).",
            source, metadata.Identifier, metadata.PrimaryKeyColumns.Count, metadata.Indexes.Count);

        return metadata with
        {
            Columns = updatedColumns,
            PrimaryKeyColumns = Array.Empty<string>(),
            PrimaryKeyDirections = Array.Empty<KeyColumnDirection>(),
            Indexes = Array.Empty<TableIndexDefinition>(),
            ReplaceKeyDefinition = true
        };
    }

    private static TableColumn StripKeyMarkers(TableColumn column)
    {
        if (!TableKeyMarkers.HasMarker(column))
        {
            return column;
        }

        var cleanedMeta = column.Meta
            .Where(kv => !TableKeyMarkers.IsMarkerEntry(kv.Key, kv.Value))
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);

        return new TableColumn
        {
            Id = column.Id,
            TableId = column.TableId,
            ColumnName = column.ColumnName,
            DisplayName = column.DisplayName,
            DataType = column.DataType,
            Collation = column.Collation,
            LengthSemantics = column.LengthSemantics,
            WriteProtected = column.WriteProtected,
            DiscoveryHidden = column.DiscoveryHidden,
            Role = column.Role,
            Description = column.Description,
            LongDescription = column.LongDescription,
            Texts = column.Texts,
            DocumentationSource = column.DocumentationSource,
            Meta = cleanedMeta
        };
    }
}
