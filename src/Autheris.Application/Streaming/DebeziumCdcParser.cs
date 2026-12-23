namespace Autheris.Application.Streaming;

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;

public static class DebeziumCdcParser
{
    /// <summary>Parses a Debezium event (plain or in a Kafka Connect envelope).</summary>
    public static CdcEvent Parse(string jsonString)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jsonString);

        using var doc = JsonDocument.Parse(jsonString);
        var root = doc.RootElement;

        // Support Kafka Connect envelope: { "schema": {...}, "payload": {...} }
        if (root.TryGetProperty("payload", out var payloadElem) && payloadElem.ValueKind == JsonValueKind.Object)
        {
            root = payloadElem;
        }

        // Operation: 'c' (create), 'u' (update), 'd' (delete), 'r' (read/snapshot)
        var opStr = root.TryGetProperty("op", out var opElem) ? opElem.GetString() : "u";
        var op = opStr switch
        {
            "c" => CdcOperation.Insert,
            "u" => CdcOperation.Update,
            "d" => CdcOperation.Delete,
            "r" => CdcOperation.Snapshot,
            _ => CdcOperation.Update
        };

        // Source: schema, table, db
        var schemaName = "public";
        var tableName = "unknown";
        var serverName = "default";
        var tsMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        if (root.TryGetProperty("source", out var sourceElem) && sourceElem.ValueKind == JsonValueKind.Object)
        {
            // A MySQL event has a database (db) and no schema: the database takes the schema's place, so two databases of one connector
            // never share a table identity.
            if (sourceElem.TryGetProperty("db", out var dbProp) && !string.IsNullOrWhiteSpace(dbProp.GetString())) schemaName = dbProp.GetString()!;
            if (sourceElem.TryGetProperty("schema", out var sProp) && !string.IsNullOrWhiteSpace(sProp.GetString())) schemaName = sProp.GetString()!;
            if (sourceElem.TryGetProperty("table", out var tProp)) tableName = tProp.GetString() ?? tableName;
            if (sourceElem.TryGetProperty("name", out var nProp)) serverName = nProp.GetString() ?? serverName;
            if (sourceElem.TryGetProperty("ts_ms", out var tsProp) && tsProp.TryGetInt64(out var ts)) tsMs = ts;
        }

        var tableIdentifier = new TableIdentifier(serverName, schemaName, tableName);

        // Before & After Payloads
        var before = ExtractRow(root, "before");
        var after = ExtractRow(root, "after");

        var timestamp = DateTimeOffset.FromUnixTimeMilliseconds(tsMs);

        // Deterministic id: the same event ingested twice dedupes, and no row value leaks into the id (it is a hash).
        var eventId = BuildEventId(root, op, serverName, schemaName, tableName);

        return new CdcEvent(
            EventId: eventId,
            Table: tableIdentifier,
            Operation: op,
            Before: before,
            After: after,
            Timestamp: timestamp
        );
    }

    private static readonly string[] PositionKeys = ["lsn", "txId", "pos", "change_lsn", "commit_lsn", "event_serial_no", "file", "sequence"];

    private static string BuildEventId(JsonElement root, CdcOperation op, string server, string schema, string table)
    {
        var key = new StringBuilder();
        var hasPosition = false;
        if (root.TryGetProperty("source", out var source) && source.ValueKind == JsonValueKind.Object)
        {
            foreach (var name in PositionKeys)
            {
                if (source.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null)
                {
                    hasPosition = true;
                    key.Append(name).Append('=').Append(value.GetRawText()).Append('|');
                }
            }
        }

        if (hasPosition)
        {
            // Source coordinates identify the change; the row images (canonical, whitespace-free) separate rows sharing a position.
            if (root.TryGetProperty("source", out var s2) && s2.TryGetProperty("ts_ms", out var ts))
            {
                key.Append("ts_ms=").Append(ts.GetRawText()).Append('|');
            }

            key.Append(op).Append('|').Append(server).Append('|').Append(schema).Append('|').Append(table).Append('|');
            foreach (var image in new[] { "before", "after" })
            {
                key.Append(root.TryGetProperty(image, out var img) ? Canonical(img) : "null").Append('|');
            }
        }
        else
        {
            key.Append(Canonical(root));
        }

        var hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(key.ToString()));
        return "dbz-" + Convert.ToHexStringLower(hash)[..32];
    }

    /// <summary>Whitespace-free re-serialisation (property order preserved), so a reformatted copy of the same event hashes identically.</summary>
    private static string Canonical(JsonElement element)
    {
        using var stream = new System.IO.MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            element.WriteTo(writer);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static IReadOnlyDictionary<string, object?>? ExtractRow(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out var elem) || elem.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var prop in elem.EnumerateObject())
        {
            dict[prop.Name] = ConvertJsonElement(prop.Value);
        }

        return dict;
    }

    private static object? ConvertJsonElement(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number => element.TryGetInt64(out var l) ? l : element.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null => null,
        _ => element.GetRawText()
    };
}
