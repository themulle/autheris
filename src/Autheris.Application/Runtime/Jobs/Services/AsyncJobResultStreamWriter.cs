namespace Autheris.Application.Runtime.Jobs.Services;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;

/// <summary>
/// Streams a <see cref="DbDataReader"/> directly to disk in CSV or JSON format so async query job
/// exports never buffer the full result set in memory.
/// </summary>
internal static class AsyncJobResultStreamWriter
{
    private const int FlushRowInterval = 256;
    private const int JsonFlushByteThreshold = 64 * 1024;
    private const int StreamBufferSize = 64 * 1024;

    public static async Task<int> WriteCsvAsync(
        string filePath,
        DbDataReader reader,
        GovernedResultInfo info,
        CancellationToken ct)
    {
        var columns = ResolveColumnNames(reader, info);
        var fieldCount = columns.Length;

        await using var stream = new FileStream(
            filePath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            StreamBufferSize,
            useAsync: true);
        await using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), StreamBufferSize);

        var line = new StringBuilder(Math.Max(64, fieldCount * 16));
        for (int i = 0; i < fieldCount; i++)
        {
            if (i > 0)
            {
                line.Append(',');
            }

            line.Append(AsyncQueryJobBackgroundWorker.EscapeCsv(columns[i]));
        }

        await writer.WriteLineAsync(line.ToString().AsMemory(), ct).ConfigureAwait(false);

        int rowCount = 0;
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            line.Clear();
            for (int i = 0; i < fieldCount; i++)
            {
                if (i > 0)
                {
                    line.Append(',');
                }

                var raw = reader.IsDBNull(i)
                    ? string.Empty
                    : AsyncQueryJobBackgroundWorker.FormatCsvValue(reader.GetValue(i));
                line.Append(AsyncQueryJobBackgroundWorker.EscapeCsv(raw));
            }

            await writer.WriteLineAsync(line.ToString().AsMemory(), ct).ConfigureAwait(false);
            rowCount++;
        }

        await writer.FlushAsync(ct).ConfigureAwait(false);
        return rowCount;
    }

    public static async Task<int> WriteJsonAsync(
        string filePath,
        DbDataReader reader,
        GovernedResultInfo info,
        CancellationToken ct)
    {
        var columns = ResolveColumnNames(reader, info);
        var encodedNames = new JsonEncodedText[columns.Length];
        for (int i = 0; i < columns.Length; i++)
        {
            encodedNames[i] = JsonEncodedText.Encode(columns[i]);
        }

        await using var stream = new FileStream(
            filePath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            StreamBufferSize,
            useAsync: true);
        await using var writer = new Utf8JsonWriter(stream);

        writer.WriteStartArray();
        int rowCount = 0;
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            writer.WriteStartObject();
            for (int i = 0; i < encodedNames.Length; i++)
            {
                writer.WritePropertyName(encodedNames[i]);
                if (reader.IsDBNull(i))
                {
                    writer.WriteNullValue();
                }
                else
                {
                    WriteJsonValue(writer, reader.GetValue(i));
                }
            }

            writer.WriteEndObject();
            rowCount++;

            if (rowCount % FlushRowInterval == 0 || writer.BytesPending >= JsonFlushByteThreshold)
            {
                await writer.FlushAsync(ct).ConfigureAwait(false);
            }
        }

        writer.WriteEndArray();
        await writer.FlushAsync(ct).ConfigureAwait(false);
        return rowCount;
    }

    private static string[] ResolveColumnNames(DbDataReader reader, GovernedResultInfo info)
    {
        var fieldCount = reader.FieldCount;
        var names = new string[fieldCount];
        for (int i = 0; i < fieldCount; i++)
        {
            names[i] = i < info.Columns.Count ? info.Columns[i].Name : reader.GetName(i);
        }

        return names;
    }

    private static void WriteJsonValue(Utf8JsonWriter writer, object value)
    {
        switch (value)
        {
            case string s:
                writer.WriteStringValue(s);
                break;
            case bool b:
                writer.WriteBooleanValue(b);
                break;
            case int i:
                writer.WriteNumberValue(i);
                break;
            case long l:
                writer.WriteNumberValue(l);
                break;
            case double d when double.IsFinite(d):
                writer.WriteNumberValue(d);
                break;
            case float f when float.IsFinite(f):
                writer.WriteNumberValue(f);
                break;
            case decimal m:
                writer.WriteNumberValue(m);
                break;
            case short s:
                writer.WriteNumberValue(s);
                break;
            case byte b:
                writer.WriteNumberValue(b);
                break;
            case Guid g:
                writer.WriteStringValue(g);
                break;
            case DateTime dt:
                writer.WriteStringValue(dt);
                break;
            case DateTimeOffset dto:
                writer.WriteStringValue(dto);
                break;
            case DateOnly dOnly:
                writer.WriteStringValue(dOnly.ToString("O"));
                break;
            case TimeOnly tOnly:
                writer.WriteStringValue(tOnly.ToString("O"));
                break;
            default:
                JsonSerializer.Serialize(writer, value, value.GetType());
                break;
        }
    }
}
