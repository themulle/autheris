namespace Autheris.Application.DataSources;

using System;
using System.Collections.Generic;

/// <summary>
/// What one import asked its data sources so far. It limits the statements of the import and remembers the sources that are not asked again
/// in it. Not thread-safe: an import asks one question after the other.
/// </summary>
public sealed class SourceColumnProbeRun
{
    /// <summary>Statements of one import over all sources.</summary>
    public const int MaxStatements = 2_000;

    /// <summary>Statements for one table, so columns that its source never knows do not use up those of the other tables.</summary>
    public const int MaxStatementsPerTable = 200;

    /// <summary>After this many tables in a row without an answer in time, the source is not asked again.</summary>
    public const int MaxTimeoutsInARow = 3;

    private readonly HashSet<string> _closed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _timeouts = new(StringComparer.OrdinalIgnoreCase);
    private int _statements;

    /// <summary>The tables with Unity Catalog grants of Autheris per data source, read once per import.</summary>
    internal Dictionary<string, IReadOnlySet<string>> GrantedTables { get; } = new(StringComparer.OrdinalIgnoreCase);

    internal bool TryTakeStatement() => _statements++ < MaxStatements;

    internal bool IsClosed(string source) => _closed.Contains(source);

    /// <summary>A source that cannot be reached is closed at once, one that is only slow after several tables in a row.</summary>
    internal void Record(string source, SourceColumnProbeStatus status)
    {
        if (status == SourceColumnProbeStatus.TimedOut)
        {
            _timeouts[source] = _timeouts.GetValueOrDefault(source) + 1;
            if (_timeouts[source] >= MaxTimeoutsInARow)
            {
                _closed.Add(source);
            }
        }
        else if (status == SourceColumnProbeStatus.Unavailable)
        {
            _closed.Add(source);
        }
        else if (status is SourceColumnProbeStatus.Answered or SourceColumnProbeStatus.Refused)
        {
            _timeouts.Remove(source);
        }
    }
}
