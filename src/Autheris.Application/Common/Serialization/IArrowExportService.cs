namespace Autheris.Application.Common.Serialization;

using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Apache.Arrow;

/// <summary>
/// F-DATA-04: High-performance columnar export service converting governed tabular rows into Apache Arrow IPC streaming format.
/// </summary>
public interface IArrowExportService
{
    public const string ArrowStreamContentType = "application/vnd.apache.arrow.stream";
    public const string ArrowFileContentType = "application/vnd.apache.arrow.file";

    ValueTask ExportToStreamAsync(
        IEnumerable<IReadOnlyDictionary<string, object?>> rows,
        Stream outputStream,
        CancellationToken ct = default);

    ValueTask<byte[]> ExportToBytesAsync(
        IEnumerable<IReadOnlyDictionary<string, object?>> rows,
        CancellationToken ct = default);

    RecordBatch BuildRecordBatch(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows);

    /// <summary>
    /// Derives the stream schema from the result's column CLR types (nullable fields, in the given order), so every record batch of a
    /// stream shares one schema whatever values a batch happens to carry.
    /// </summary>
    Schema BuildSchema(IReadOnlyList<KeyValuePair<string, System.Type>> columns);

    /// <summary>Builds a record batch against a fixed <paramref name="schema"/>; a row without a field's key yields NULL.</summary>
    RecordBatch BuildRecordBatch(
        Schema schema,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows);
}
