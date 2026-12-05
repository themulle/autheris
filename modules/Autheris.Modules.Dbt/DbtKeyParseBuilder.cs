namespace Autheris.Modules.Dbt;

using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// Collects key declarations for a single dbt model, seed, or source during streaming manifest parsing.
/// Unique declarations are validated individually so one malformed unique test or constraint does not drop
/// a valid primary key or sibling unique declarations.
/// </summary>
internal sealed class DbtKeyParseBuilder
{
    private readonly CatalogKeyDefinitionImport.Collector _collector = new();
    private readonly List<string?> _uniqueSources = [];

    public int SkippedInvalidCount { get; private set; }
    public string? FirstSkippedRule { get; private set; }
    public bool HasParseWarning { get; private set; }

    public void AddPrimaryKey(
        IReadOnlyList<string>? columns,
        IReadOnlyList<KeyColumnDirection>? directions,
        string modelUniqueId,
        RelationCollector warnings)
    {
        var wasInvalid = _collector.Invalid;
        _collector.AddPrimaryKey(columns, directions);
        if (_collector.Invalid && !wasInvalid)
        {
            HasParseWarning = true;
            var rule = _collector.InvalidRule ?? DbtSyncReasonCodes.KeyInvalidColumns;
            warnings.Warn($"Model '{DbtIdentifierSanitizer.ForLog(modelUniqueId)}' declared an invalid primary_key constraint ({rule}); the declaration was dropped.");
        }
    }

    public void TryAddUnique(
        IReadOnlyList<string>? columns,
        IReadOnlyList<KeyColumnDirection>? directions,
        string? sourceTestId,
        string targetId,
        RelationCollector warnings)
    {
        if (!_collector.Invalid)
        {
            var beforeCount = _collector.IndexCount;
            if (_collector.TryAddUnique(columns, directions, out var errorRule))
            {
                if (_collector.IndexCount > beforeCount)
                {
                    _uniqueSources.Add(sourceTestId);
                }

                return;
            }

            RecordSkippedInvalid(MapRuleToReasonCode(errorRule), sourceTestId, targetId, warnings);
            return;
        }

        if (!CatalogKeyDefinitionImport.Collector.TryValidateIndexCandidate(columns, directions, out var candidateRule))
        {
            RecordSkippedInvalid(MapRuleToReasonCode(candidateRule), sourceTestId, targetId, warnings);
        }
    }

    public void RecordSkippedInvalid(
        string reasonCode,
        string? sourceTestId,
        string targetId,
        RelationCollector warnings)
    {
        SkippedInvalidCount++;
        FirstSkippedRule ??= reasonCode;
        HasParseWarning = true;

        var safeTarget = DbtIdentifierSanitizer.ForLog(targetId);
        if (!string.IsNullOrWhiteSpace(sourceTestId))
        {
            warnings.Warn($"Key test '{DbtIdentifierSanitizer.ForLog(sourceTestId)}' on '{safeTarget}' skipped: {reasonCode}");
        }
        else
        {
            warnings.Warn($"Unique constraint on '{safeTarget}' skipped: {reasonCode}");
        }
    }

    public DbtDeclaredKeys? ToDeclaredKeys()
    {
        if (_collector.Invalid)
        {
            return new DbtDeclaredKeys(
                null,
                [],
                Invalid: true,
                InvalidRule: _collector.InvalidRule,
                IsMetaIndexes: false,
                SkippedInvalidCount: SkippedInvalidCount + 1,
                HasParseWarning: HasParseWarning);
        }

        if (_collector.HasDeclaration)
        {
            var indexes = _collector.Indexes!;
            return new DbtDeclaredKeys(
                _collector.PrimaryKey,
                indexes.Select(static i => i.Columns).ToList(),
                Invalid: false,
                _collector.PrimaryKeyDirections,
                indexes.Select(static i => i.Directions).ToList(),
                DeclaredIndexes: null,
                InvalidRule: null,
                UniqueSources: _uniqueSources.ToArray(),
                IsMetaIndexes: false,
                SkippedInvalidCount: SkippedInvalidCount,
                HasParseWarning: HasParseWarning);
        }

        if (SkippedInvalidCount > 0)
        {
            return new DbtDeclaredKeys(
                null,
                [],
                Invalid: true,
                InvalidRule: FirstSkippedRule ?? DbtSyncReasonCodes.KeyInvalidColumns,
                IsMetaIndexes: false,
                SkippedInvalidCount: SkippedInvalidCount,
                HasParseWarning: HasParseWarning);
        }

        return null;
    }

    internal static string MapRuleToReasonCode(string? ruleCode) => ruleCode switch
    {
        "INVALID_INDEX_COLUMNS" or "INVALID_PRIMARY_KEY" or "PK_TOO_WIDE" or "PK_EMPTY_COLUMN" or "PK_DUPLICATE_COLUMN"
            or "INDEX_COLUMNS_INVALID" or "INDEX_EMPTY_COLUMN" or "INDEX_DUPLICATE_COLUMN" => DbtSyncReasonCodes.KeyInvalidColumns,
        "INVALID_INDEX_DIRECTIONS" or "INVALID_KEY_DIRECTIONS" or "PK_DIRECTIONS_MISMATCH" or "INDEX_DIRECTIONS_MISMATCH" => DbtSyncReasonCodes.KeyInvalidDirection,
        "INVALID_INDEX_NAME" or "INDEX_NAME_INVALID" => DbtSyncReasonCodes.KeyInvalidName,
        "DUPLICATE_INDEX_NAME" or "INDEX_NAME_DUPLICATE" => DbtSyncReasonCodes.KeyDuplicateIndex,
        "INDEXES_TOO_MANY" => DbtSyncReasonCodes.KeyTooManyIndexes,
        "PK_UNKNOWN_COLUMN" or "INDEX_UNKNOWN_COLUMN" => DbtSyncReasonCodes.KeyUnknownColumn,
        _ => ruleCode ?? DbtSyncReasonCodes.KeyInvalidColumns
    };
}
