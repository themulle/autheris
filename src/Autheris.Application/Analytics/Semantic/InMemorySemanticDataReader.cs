namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;

/// <summary>Lightweight <see cref="DbDataReader"/> over projected semantic query rows implementing <see cref="IRowLimitProbe"/>.</summary>
internal sealed class InMemorySemanticDataReader(
    IReadOnlyList<string> columns,
    IReadOnlyList<Dictionary<string, object?>> rows,
    bool hasMoreRows = false) : DbDataReader, IRowLimitProbe
{
    private int _index = -1;
    private bool _closed;

    public bool HasMoreRows { get; } = hasMoreRows;
    public override int FieldCount => columns.Count;
    public override bool HasRows => rows.Count > 0;
    public override bool IsClosed => _closed;
    public override int RecordsAffected => -1;
    public override int Depth => 0;
    public override object this[int ordinal] => GetValue(ordinal);
    public override object this[string name] => GetValue(GetOrdinal(name));

    public override bool Read()
    {
        if (_closed || _index + 1 >= rows.Count) return false;
        _index++;
        return true;
    }

    public override Task<bool> ReadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Read());
    }

    public override string GetName(int ordinal) => columns[ordinal];

    public override int GetOrdinal(string name)
    {
        for (int i = 0; i < columns.Count; i++)
            if (string.Equals(columns[i], name, StringComparison.OrdinalIgnoreCase)) return i;
        throw new ArgumentOutOfRangeException(nameof(name), $"Column '{name}' was not found.");
    }

    public override object GetValue(int ordinal) =>
        rows[_index].TryGetValue(columns[ordinal], out var val) && val is not null ? val : DBNull.Value;

    public override bool IsDBNull(int ordinal) =>
        !rows[_index].TryGetValue(columns[ordinal], out var val) || val is null;

    public override Type GetFieldType(int ordinal)
    {
        for (int i = 0; i < rows.Count; i++)
            if (rows[i].TryGetValue(columns[ordinal], out var val) && val is not null) return val.GetType();
        return typeof(string);
    }

    public override string GetDataTypeName(int ordinal) => GetFieldType(ordinal) switch
    {
        Type t when t == typeof(long) || t == typeof(int) => "bigint",
        Type t when t == typeof(decimal) => "decimal",
        Type t when t == typeof(double) || t == typeof(float) => "double",
        Type t when t == typeof(bool) => "boolean",
        Type t when t == typeof(DateTime) || t == typeof(DateTimeOffset) => "timestamp",
        _ => "varchar"
    };

    public override int GetValues(object[] values)
    {
        int count = Math.Min(values.Length, FieldCount);
        for (int i = 0; i < count; i++) values[i] = GetValue(i);
        return count;
    }

    public override bool GetBoolean(int ordinal) => Convert.ToBoolean(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override byte GetByte(int ordinal) => Convert.ToByte(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => 0;
    public override char GetChar(int ordinal) => Convert.ToChar(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => 0;
    public override DateTime GetDateTime(int ordinal) => Convert.ToDateTime(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override decimal GetDecimal(int ordinal) => Convert.ToDecimal(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override double GetDouble(int ordinal) => Convert.ToDouble(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override float GetFloat(int ordinal) => Convert.ToSingle(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override Guid GetGuid(int ordinal) => (Guid)GetValue(ordinal);
    public override short GetInt16(int ordinal) => Convert.ToInt16(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override int GetInt32(int ordinal) => Convert.ToInt32(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override long GetInt64(int ordinal) => Convert.ToInt64(GetValue(ordinal), CultureInfo.InvariantCulture);
    public override string GetString(int ordinal) => Convert.ToString(GetValue(ordinal), CultureInfo.InvariantCulture) ?? string.Empty;
    public override bool NextResult() => false;
    public override void Close() => _closed = true;
    public override IEnumerator GetEnumerator() => new DbEnumerator(this, closeReader: false);
}
