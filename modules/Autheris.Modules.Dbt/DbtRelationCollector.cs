namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// Collects relation definitions and reason-coded warnings with configurable, order-independent limits.
/// Pending relations are held in a bounded max-heap keyed by deterministic unique id so that repeated
/// syncs retain and drop the exact same subset regardless of manifest JSON key ordering while keeping
/// streaming memory bounded.
/// </summary>
internal sealed class RelationCollector
{
    public const int MaxRelations = DbtModuleOptions.DefaultMaxRelationsPerManifest;

    /// <summary>Default total <c>depends_on</c> ids held by pending relations per manifest.</summary>
    public const int MaxPendingDependsOn = DbtModuleOptions.DefaultMaxPendingDependsOn;

    public const int MaxSkippedRelationsReported = 500;
    private const int WarningSampleLimit = 10;

    private readonly int _maxRelations;
    private readonly int _maxPendingDependsOn;
    private readonly List<DbtRelationshipDefinition> _relationships = [];
    private readonly List<string> _warnings = [];
    private readonly PriorityQueue<PendingEntry, string> _pendingQueue = new(ReverseStringComparer.Instance);
    private readonly PriorityQueue<string, string> _skippedSampleQueue = new(ReverseStringComparer.Instance);

    private int _dependsOnUsed;
    private int _warningAttempts;
    private int _skippedRelationsTotal;
    private bool _relationsOverflow;
    private bool _dependsOnOverflow;
    private IReadOnlyList<string>? _skippedRelations;

    public RelationCollector(
        int maxRelations = MaxRelations,
        int maxPendingDependsOn = MaxPendingDependsOn)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxRelations);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxPendingDependsOn);
        _maxRelations = maxRelations;
        _maxPendingDependsOn = maxPendingDependsOn;
    }

    public IReadOnlyList<DbtRelationshipDefinition> Relationships => _relationships;

    public int SkippedRelationsTotal => _skippedRelationsTotal;

    public IReadOnlyList<string> SkippedRelations => _skippedRelations ??= BuildSkippedRelations();

    public bool SkippedRelationsTruncated => _skippedRelationsTotal > SkippedRelations.Count;

    public IReadOnlyList<string> Finish()
    {
        if (_skippedRelationsTotal > 0 && (_relationsOverflow || _dependsOnOverflow))
        {
            var sample = SkippedRelations;
            var shown = Math.Min(sample.Count, WarningSampleLimit);
            var sampleText = string.Join(", ", sample.Take(shown));
            var remaining = _skippedRelationsTotal - shown;
            var detail = remaining > 0
                ? $"{sampleText}, ... (+{remaining} more)"
                : sampleText;
            var reason = _dependsOnOverflow && !_relationsOverflow
                ? $"pending depends_on budget exhausted (limit {_maxPendingDependsOn})"
                : $"limited to {_maxRelations} relations per manifest";
            _warnings.Add(
                $"Relation import {reason}; {_skippedRelationsTotal} relation(s) were skipped [{detail}]: TOO_MANY_RELATIONS");
        }

        return _warnings;
    }

    /// <summary>
    /// Enqueues a pending relation candidate into the bounded deterministic queue. Keeps the lexicographically
    /// smallest <paramref name="sortKey"/> entries within both <see cref="_maxRelations"/> and
    /// <see cref="_maxPendingDependsOn"/>.
    /// </summary>
    public bool TryEnqueuePending(
        string sortKey,
        string displayName,
        int dependsOnCount,
        Func<DbtPendingRelation> createRelation)
    {
        ArgumentException.ThrowIfNullOrEmpty(sortKey);
        ArgumentNullException.ThrowIfNull(createRelation);

        if (dependsOnCount < 0 || dependsOnCount > _maxPendingDependsOn)
        {
            RecordSkipped(displayName, dependsOnOverflow: true);
            return false;
        }

        if (_pendingQueue.Count >= _maxRelations &&
            _pendingQueue.TryPeek(out var largest, out _) &&
            StringComparer.Ordinal.Compare(sortKey, largest.SortKey) >= 0)
        {
            RecordSkipped(displayName, relationsOverflow: true);
            return false;
        }

        while (_dependsOnUsed + dependsOnCount > _maxPendingDependsOn)
        {
            if (!_pendingQueue.TryPeek(out var top, out _) ||
                StringComparer.Ordinal.Compare(sortKey, top.SortKey) >= 0)
            {
                RecordSkipped(displayName, dependsOnOverflow: true);
                return false;
            }

            var evicted = _pendingQueue.Dequeue();
            _dependsOnUsed -= evicted.Relation.DependsOn.Count;
            RecordSkipped(evicted.DisplayName, dependsOnOverflow: true);
        }

        if (_pendingQueue.Count >= _maxRelations)
        {
            var evicted = _pendingQueue.Dequeue();
            _dependsOnUsed -= evicted.Relation.DependsOn.Count;
            RecordSkipped(evicted.DisplayName, relationsOverflow: true);
        }

        var relation = createRelation();
        _dependsOnUsed += relation.DependsOn.Count;
        _pendingQueue.Enqueue(new PendingEntry(sortKey, displayName, relation), sortKey);
        return true;
    }

    /// <summary>Drains all retained pending relations in canonical <see cref="StringComparer.Ordinal"/> key order.</summary>
    public List<DbtPendingRelation> DrainPendingSorted()
    {
        var entries = new List<PendingEntry>(_pendingQueue.Count);
        while (_pendingQueue.TryDequeue(out var entry, out _))
        {
            entries.Add(entry);
        }

        _dependsOnUsed = 0;
        entries.Sort(static (a, b) => StringComparer.Ordinal.Compare(a.SortKey, b.SortKey));

        var result = new List<DbtPendingRelation>(entries.Count);
        foreach (var entry in entries)
        {
            result.Add(entry.Relation);
        }

        return result;
    }

    /// <summary>Adds a reason-coded warning that is not tied to a relation (bounded by <see cref="_maxRelations"/>).</summary>
    public void Warn(string message)
    {
        if (_warningAttempts < _maxRelations)
        {
            _warningAttempts++;
            _warnings.Add(message);
        }
    }

    public void Skip(string name, string child, string parent, string code, bool reserved = false)
    {
        if (!reserved)
        {
            if (_warningAttempts >= _maxRelations)
            {
                return;
            }

            _warningAttempts++;
        }

        AddWarning(name, child, parent, code);
    }

    public void TryAdd(string name, string parent, string child, IReadOnlyList<string> parentColumns, IReadOnlyList<string> childColumns,
        bool reserved = false, string? parentUniqueId = null, string? childUniqueId = null)
    {
        if (!reserved && _relationships.Count >= _maxRelations)
        {
            RecordSkipped(name, relationsOverflow: true);
            return;
        }

        if (!DbtIdentifierSanitizer.IsValidIdentifier(name) || !DbtIdentifierSanitizer.IsValidIdentifier(parent) ||
            !DbtIdentifierSanitizer.IsValidIdentifier(child) || HasInvalid(parentColumns) || HasInvalid(childColumns))
        {
            AddWarning(name, child, parent, "INVALID_IDENTIFIER");
            return;
        }

        var violation = RelationKeyRules.Validate(parentColumns, childColumns);
        if (violation is not null)
        {
            AddWarning(name, child, parent, violation.Value switch
            {
                RelationKeyViolation.MissingColumns => "MISSING_COLUMNS",
                RelationKeyViolation.CountMismatch => "COUNT_MISMATCH",
                RelationKeyViolation.DuplicateColumn => "DUPLICATE_COLUMN",
                RelationKeyViolation.TooWide => "TOO_WIDE",
                _ => "INVALID_IDENTIFIER"
            });
            return;
        }

        _relationships.Add(new DbtRelationshipDefinition(name, parent, child, [.. parentColumns], [.. childColumns], parentUniqueId, childUniqueId));
    }

    private void RecordSkipped(string displayName, bool relationsOverflow = false, bool dependsOnOverflow = false)
    {
        _relationsOverflow |= relationsOverflow;
        _dependsOnOverflow |= dependsOnOverflow;
        _skippedRelationsTotal++;
        _skippedRelations = null;

        var safeName = DbtIdentifierSanitizer.ForLog(displayName);
        if (_skippedSampleQueue.Count < MaxSkippedRelationsReported)
        {
            _skippedSampleQueue.Enqueue(safeName, safeName);
        }
        else if (_skippedSampleQueue.TryPeek(out var largestSample, out _) &&
                 StringComparer.Ordinal.Compare(safeName, largestSample) < 0)
        {
            _skippedSampleQueue.Dequeue();
            _skippedSampleQueue.Enqueue(safeName, safeName);
        }
    }

    private IReadOnlyList<string> BuildSkippedRelations()
    {
        if (_skippedSampleQueue.Count == 0)
        {
            return Array.Empty<string>();
        }

        var items = new string[_skippedSampleQueue.Count];
        var idx = 0;
        while (_skippedSampleQueue.TryDequeue(out var item, out _))
        {
            items[idx++] = item;
        }

        Array.Sort(items, StringComparer.Ordinal);
        return items;
    }

    private static bool HasInvalid(IReadOnlyList<string> columns)
    {
        foreach (var c in columns)
        {
            if (!DbtIdentifierSanitizer.IsValidIdentifier(c))
            {
                return true;
            }
        }

        return false;
    }

    private void AddWarning(string name, string child, string parent, string code) =>
        _warnings.Add($"Relation '{DbtIdentifierSanitizer.ForLog(name)}' ({DbtIdentifierSanitizer.ForLog(child)} -> {DbtIdentifierSanitizer.ForLog(parent)}) skipped: {code}");

    private readonly record struct PendingEntry(
        string SortKey,
        string DisplayName,
        DbtPendingRelation Relation);

    private sealed class ReverseStringComparer : IComparer<string>
    {
        public static readonly ReverseStringComparer Instance = new();

        public int Compare(string? x, string? y) => StringComparer.Ordinal.Compare(y, x);
    }
}
