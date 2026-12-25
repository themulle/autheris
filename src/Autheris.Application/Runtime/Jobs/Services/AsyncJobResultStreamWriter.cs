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
/// exports never buffer the full result set in memory. Each value is read against the streaming per-value limit
/// (<see cref="ResultByteBudget.StreamingValueDefault"/>) and every byte written is charged to the job's
/// <see cref="AsyncJobScratchAllowance"/>; either limit fails the write with <c>SqlLimitKind.ResultBytes</c>.
/// </summary>
internal static class AsyncJobResultStreamWriter
{
    private const int FlushRowInterval = 256;
    private const int JsonFlushByteThreshold = 64 * 1024;
    private const int StreamBufferSize = 64 * 1024;

    /// <summary>A result file readable by the service account only (mode 0600 where the platform has file modes).</summary>
    internal static FileStream CreateOwnerOnlyFile(string filePath)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = StreamBufferSize,
            Options = FileOptions.Asynchronous
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(filePath, options);
    }

    public static async Task<int> WriteCsvAsync(
        string filePath,
        DbDataReader reader,
        GovernedResultInfo info,
        AsyncJobScratchAllowance allowance,
        CancellationToken ct)
    {
        var columns = ResolveColumnNames(reader, info);
        var fieldCount = columns.Length;

        ArgumentNullException.ThrowIfNull(allowance);
        await using var stream = new AllowanceStream(
            CreateOwnerOnlyFile(filePath),
            allowance);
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

                var raw = AsyncQueryJobBackgroundWorker.FormatCsvValue(ResultByteBudget.StreamingValueDefault.ReadBoundedValue(reader, i));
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
        AsyncJobScratchAllowance allowance,
        CancellationToken ct)
    {
        var columns = ResolveColumnNames(reader, info);
        var encodedNames = new JsonEncodedText[columns.Length];
        for (int i = 0; i < columns.Length; i++)
        {
            encodedNames[i] = JsonEncodedText.Encode(columns[i]);
        }

        ArgumentNullException.ThrowIfNull(allowance);
        await using var stream = new AllowanceStream(
            CreateOwnerOnlyFile(filePath),
            allowance);
        await using var writer = new Utf8JsonWriter(stream);

        writer.WriteStartArray();
        int rowCount = 0;
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            writer.WriteStartObject();
            for (int i = 0; i < encodedNames.Length; i++)
            {
                writer.WritePropertyName(encodedNames[i]);
                if (ResultByteBudget.StreamingValueDefault.ReadBoundedValue(reader, i) is { } value)
                {
                    WriteJsonValue(writer, value);
                }
                else
                {
                    writer.WriteNullValue();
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

    /// <summary>
    /// Charges every write to the job's allowance before it reaches the file. After a refused write, later writes (the buffered tail
    /// flushed while the writers are disposed) are dropped: the job fails and its partial file is deleted.
    /// </summary>
    private sealed class AllowanceStream(Stream inner, AsyncJobScratchAllowance allowance) : Stream
    {
        private bool _refused;

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => inner.Length;

        public override long Position
        {
            get => inner.Position;
            set => throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (Charge(buffer.Length))
            {
                inner.Write(buffer);
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            Charge(buffer.Length) ? inner.WriteAsync(buffer, cancellationToken) : ValueTask.CompletedTask;

        public override void Flush()
        {
            if (!_refused)
            {
                inner.Flush();
            }
        }

        public override Task FlushAsync(CancellationToken cancellationToken) =>
            _refused ? Task.CompletedTask : inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }

        private bool Charge(int count)
        {
            if (_refused)
            {
                return false;
            }

            try
            {
                allowance.Consume(count);
                return true;
            }
            catch
            {
                _refused = true;
                throw;
            }
        }
    }
}
