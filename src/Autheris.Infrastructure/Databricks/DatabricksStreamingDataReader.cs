namespace Autheris.Infrastructure.Databricks;

using System.Collections;
using System.Collections.ObjectModel;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using Apache.Arrow;

/// <summary>
/// Forward-only reader over a <see cref="DatabricksResultStream"/> (#2006). It holds one Arrow record batch at a time and disposes
/// it before the next one is fetched, so the full result is never buffered. Values, field types and <see cref="GetColumnSchema"/>
/// match <see cref="DatabricksDataReader"/> for the same manifest. The first batch is fetched when the reader is opened, so link,
/// budget and protocol failures of the first chunk surface from the execute call. The synchronous <see cref="Read"/> blocks only
/// when the current batch is exhausted (ADO.NET consumers that read synchronously keep working).
/// </summary>
[SuppressMessage("Design", "CA1010", Justification = "A DbDataReader enumerates records as non-generic IEnumerable by contract.")]
internal sealed class DatabricksStreamingDataReader : DbDataReader, IDbColumnSchemaGenerator
{
    private readonly DatabricksResultStream _stream;
    private readonly DatabricksColumn[] _columns;
    private readonly string[] _names;
    private readonly Type[] _types;
    private readonly ReadOnlyCollection<DbColumn> _schema;
    private RecordBatch? _batch;
    private int _row = -1;
    private bool _closed;
    private bool _hasRows;

    private DatabricksStreamingDataReader(DatabricksResultStream stream, IReadOnlyList<(string Name, DatabricksColumn Column, Type ClrType)> columns)
    {
        _stream = stream;
        _columns = new DatabricksColumn[columns.Count];
        _names = new string[columns.Count];
        _types = new Type[columns.Count];
        var schema = new DbColumn[columns.Count];
        for (var i = 0; i < columns.Count; i++)
        {
            var (name, column, clrType) = columns[i];
            _columns[i] = column;
            _names[i] = name;
            _types[i] = clrType;
            schema[i] = new DatabricksDbColumn(name, i, clrType, column.TypeName, column.Precision, column.Scale);
        }

        _schema = new ReadOnlyCollection<DbColumn>(schema);
    }

    /// <summary>Opens the reader and fetches the first batch; the stream is disposed when opening fails.</summary>
    internal static async Task<DatabricksStreamingDataReader> OpenAsync(
        DatabricksResultStream stream,
        IReadOnlyList<(string Name, DatabricksColumn Column, Type ClrType)> columns,
        CancellationToken ct)
    {
        var reader = new DatabricksStreamingDataReader(stream, columns);
        try
        {
            reader._batch = await stream.ReadNextBatchAsync(ct).ConfigureAwait(false);
            reader._hasRows = reader._batch is not null;
            reader._row = reader._hasRows ? -1 : 0;
            return reader;
        }
        catch
        {
            await reader.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Record batches currently held by the reader (0 or 1).</summary>
    internal int HeldBatchCount => _batch is null ? 0 : 1;

    public ReadOnlyCollection<DbColumn> GetColumnSchema() => _schema;

    public override int FieldCount => _names.Length;
    public override int Depth => 0;
    public override bool HasRows => _hasRows;
    public override bool IsClosed => _closed;
    public override int RecordsAffected => -1;
    public override object this[int ordinal] => GetValue(ordinal);
    public override object this[string name] => GetValue(GetOrdinal(name));

    public override bool Read()
    {
        if (TryAdvanceInBatch(out var result))
        {
            return result;
        }

        return ReadAsync(CancellationToken.None).GetAwaiter().GetResult();
    }

    public override async Task<bool> ReadAsync(CancellationToken cancellationToken)
    {
        if (TryAdvanceInBatch(out var result))
        {
            return result;
        }

        ReleaseBatch();
        _batch = await _stream.ReadNextBatchAsync(cancellationToken).ConfigureAwait(false);
        _row = 0;
        return _batch is not null;
    }

    public override object GetValue(int ordinal)
    {
        var batch = _batch is not null && _row >= 0 && _row < _batch.Length
            ? _batch
            : throw new InvalidOperationException("No current row: call Read first.");
        var column = _columns[ordinal];
        return DatabricksTypeMap.ReadArrowCell(batch.Column(ordinal), _row, column.TypeName, column.Precision);
    }

    public override int GetValues(object[] values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var count = Math.Min(values.Length, FieldCount);
        for (var i = 0; i < count; i++)
        {
            values[i] = GetValue(i);
        }

        return count;
    }

    public override bool IsDBNull(int ordinal) => GetValue(ordinal) is DBNull;
    public override bool GetBoolean(int ordinal) => (bool)GetValue(ordinal);
    public override byte GetByte(int ordinal) => (byte)GetValue(ordinal);
    public override char GetChar(int ordinal) => (char)GetValue(ordinal);
    public override DateTime GetDateTime(int ordinal) => (DateTime)GetValue(ordinal);
    public override decimal GetDecimal(int ordinal) => (decimal)GetValue(ordinal);
    public override double GetDouble(int ordinal) => (double)GetValue(ordinal);
    public override float GetFloat(int ordinal) => (float)GetValue(ordinal);
    public override Guid GetGuid(int ordinal) => (Guid)GetValue(ordinal);
    public override short GetInt16(int ordinal) => (short)GetValue(ordinal);
    public override int GetInt32(int ordinal) => (int)GetValue(ordinal);
    public override long GetInt64(int ordinal) => (long)GetValue(ordinal);
    public override string GetString(int ordinal) => (string)GetValue(ordinal);
    public override string GetName(int ordinal) => _names[ordinal];
    public override Type GetFieldType(int ordinal) => _types[ordinal];
    public override string GetDataTypeName(int ordinal) => _columns[ordinal].TypeName;
    public override IEnumerator GetEnumerator() => new DbEnumerator(this, closeReader: false);

    public override int GetOrdinal(string name)
    {
        var index = System.Array.IndexOf(_names, name);
        if (index >= 0)
        {
            return index;
        }

        for (var i = 0; i < _names.Length; i++)
        {
            if (string.Equals(_names[i], name, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        throw new ArgumentException($"The column '{name}' is not part of the result.", nameof(name));
    }

    public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) =>
        throw new InvalidCastException("Databricks result cells are never byte arrays.");

    /// <summary>Streams a string cell following the ADO.NET contract (same behaviour as <see cref="DatabricksDataReader.GetChars"/>).</summary>
    public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) =>
        GetValue(ordinal) is string text
            ? DatabricksDataReader.CopyChars(text, dataOffset, buffer, bufferOffset, length)
            : throw new InvalidCastException("The cell is not a string.");

    public override bool NextResult() => false;

    public override Task<bool> NextResultAsync(CancellationToken cancellationToken) => Task.FromResult(false);

    public override DataTable GetSchemaTable()
    {
        var table = new DataTable("SchemaTable") { Locale = System.Globalization.CultureInfo.InvariantCulture };
        table.Columns.Add(SchemaTableColumn.ColumnName, typeof(string));
        table.Columns.Add(SchemaTableColumn.ColumnOrdinal, typeof(int));
        table.Columns.Add(SchemaTableColumn.DataType, typeof(Type));
        table.Columns.Add(SchemaTableColumn.NumericPrecision, typeof(int));
        table.Columns.Add(SchemaTableColumn.NumericScale, typeof(int));
        table.Columns.Add(SchemaTableColumn.AllowDBNull, typeof(bool));
        table.Columns.Add("DataTypeName", typeof(string));
        foreach (var column in _schema)
        {
            table.Rows.Add(
                column.ColumnName,
                column.ColumnOrdinal,
                column.DataType,
                (object?)column.NumericPrecision ?? DBNull.Value,
                (object?)column.NumericScale ?? DBNull.Value,
                true,
                column.DataTypeName);
        }

        return table;
    }

    public override void Close()
    {
        if (_closed)
        {
            return;
        }

        _closed = true;
        ReleaseBatch();
        _stream.Dispose();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Close();
        }

        base.Dispose(disposing);
    }

    public override ValueTask DisposeAsync()
    {
        Close();
        return base.DisposeAsync();
    }

    private bool TryAdvanceInBatch(out bool result)
    {
        if (_closed)
        {
            throw new InvalidOperationException("The reader is closed.");
        }

        if (_batch is null)
        {
            result = false;
            return _row >= 0;   // exhausted (a fetch already returned no batch)
        }

        if (_row + 1 < _batch.Length)
        {
            _row++;
            result = true;
            return true;
        }

        result = false;
        return false;
    }

    private void ReleaseBatch()
    {
        _batch?.Dispose();
        _batch = null;
    }
}
