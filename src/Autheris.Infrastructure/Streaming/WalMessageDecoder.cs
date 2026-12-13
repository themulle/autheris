namespace Autheris.Infrastructure.Streaming;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed record WalRelation(
    uint RelationId,
    string Namespace,
    string RelationName,
    IReadOnlyList<string> ColumnNames
)
{
    public string Schema => Namespace;
    public string TableName => RelationName;
    public TableIdentifier TableIdentifier => new("postgresql", Namespace, RelationName);
}

public sealed record WalChange(
    uint RelationId,
    CdcOperation Operation,
    IReadOnlyDictionary<string, object?>? Before,
    IReadOnlyDictionary<string, object?>? After,
    ulong Lsn,
    DateTimeOffset Timestamp
);

/// <summary>
/// F-CDC-03: Decodes PostgreSQL logical replication messages (pgoutput) into gateway CdcEvents.
/// Formats qualified table names and builds before/after states.
/// </summary>
public sealed class WalMessageDecoder
{
    private readonly ConcurrentDictionary<uint, WalRelation> _relations = new();

    public void RegisterRelation(uint relationId, string schema, string table, IReadOnlyList<string> columns)
    {
        _relations[relationId] = new WalRelation(relationId, schema, table, columns);
    }

    public void RegisterRelation(uint relationId, TableIdentifier table, IReadOnlyList<string> columns)
    {
        ArgumentNullException.ThrowIfNull(columns);
        RegisterRelation(relationId, table.Schema, table.TableName, columns);
    }

    public bool TryGetRelation(uint relationId, out WalRelation? relation)
    {
        return _relations.TryGetValue(relationId, out relation);
    }

    public CdcEvent? DecodeChange(WalChange change)
    {
        ArgumentNullException.ThrowIfNull(change);

        if (!_relations.TryGetValue(change.RelationId, out var relation))
        {
            return null;
        }

        var tableId = new TableIdentifier("postgresql", relation.Namespace, relation.RelationName);

        var metadata = new Dictionary<string, string>
        {
            ["lsn"] = change.Lsn.ToString(),
            ["source"] = "pgoutput",
            ["relationId"] = change.RelationId.ToString()
        };

        return new CdcEvent(
            EventId: $"pg_{change.RelationId}_{change.Lsn}",
            Table: tableId,
            Operation: change.Operation,
            Before: change.Before,
            After: change.After,
            Timestamp: change.Timestamp,
            Metadata: metadata
        );
    }
}
