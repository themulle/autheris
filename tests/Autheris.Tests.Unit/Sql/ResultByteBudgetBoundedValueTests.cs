namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections;
using System.Data.Common;
using System.IO;
using Autheris.Application.Sql;
using TrinoSqlEngine.Ast.Capabilities;
using Shouldly;
using Xunit;

/// <summary>
/// #1839: the streaming WebSQL path reads every text and binary cell through one provider stream against the buffered path's
/// per-value limit. The fakes model the provider behaviours that broke simpler designs: a sequential reader that allows one access
/// per column (Npgsql, SqlClient), ODP.NET answering offset reads from the start for a repeated value, and DuckDB without streams.
/// </summary>
public sealed class ResultByteBudgetBoundedValueTests
{
    private static readonly ResultByteBudget Small = ResultByteBudget.StreamingValueDefault with { MaxValueBytes = 100 };

    [Fact]
    public void StreamingDefault_UsesTheBufferedPerValueLimitAndCode()
    {
        ResultByteBudget.StreamingValueDefault.MaxValueBytes.ShouldBe(ResultByteBudget.BufferedDefault.MaxValueBytes);
        ResultByteBudget.StreamingValueDefault.LimitKind.ShouldBe(ResultByteBudget.BufferedDefault.LimitKind);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(50)]
    [Trait("Category", "Security")]
    public void SequentialReader_TextWithinLimit_IsReadThroughOneStream(int length)
    {
        var text = new string('x', length);
        var reader = new SequentialCellReader(text);
        Small.ReadBoundedValue(reader, 0).ShouldBe(text);
        reader.Accesses.ShouldBe(1);

        long total = 0;
        var keyReader = new SequentialCellReader(text);
        ResultByteBudget.GroupKeys.ReadValue(keyReader, 0, ref total).ShouldBe(text);
        keyReader.Accesses.ShouldBe(1);
        total.ShouldBe(length * 2L);
    }

    [Fact]
    public void SequentialReader_TextLongerThanTheBuffer_IsReturnedExactly()
    {
        var text = string.Create(20_000, 0, static (span, _) => { for (int i = 0; i < span.Length; i++) span[i] = (char)('a' + (i % 26)); });
        ResultByteBudget.StreamingValueDefault.ReadBoundedValue(new SequentialCellReader(text), 0).ShouldBe(text);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SequentialReader_TextOverLimit_FailsWithResultBytes_WithoutReadingTheWholeValue()
    {
        var reader = new SequentialCellReader(new VirtualText(1_000_000_000));
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(reader, 0)).Kind.ShouldBe(SqlLimitKind.ResultBytes);
        reader.CharsHandedOut.ShouldBeLessThanOrEqualTo(51);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SequentialReader_BinaryOverLimit_FailsWithResultBytes_WithoutReadingTheWholeValue()
    {
        var reader = new SequentialCellReader(new byte[1_000_000]);
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(reader, 0)).Kind.ShouldBe(SqlLimitKind.ResultBytes);
        reader.Accesses.ShouldBe(1);
    }

    [Fact]
    public void SequentialReader_BinaryWithinLimit_IsReturned() =>
        Small.ReadBoundedValue(new SequentialCellReader(new byte[] { 1, 2, 3 }), 0).ShouldBe(new byte[] { 1, 2, 3 });

    [Theory]
    [InlineData(1)]
    [InlineData(50)]
    [Trait("Category", "Security")]
    public void OracleRepeatedValue_WhoseOffsetReadsRestart_IsReturnedExactly(int length)
    {
        // ODP.NET serves a value equal to the previous row's from its duplicate store and copies it from the start whatever the data
        // offset; offset reads (and the base DbDataReader.GetStream built on them) would never reach the end.
        var text = new string('t', length);
        Small.ReadBoundedValue(new OracleLikeReader(text), 0).ShouldBe(text);
        long total = 0;
        ResultByteBudget.GroupKeys.ReadValue(new OracleLikeReader(text), 0, ref total).ShouldBe(text);

        var bytes = new byte[length];
        Small.ReadBoundedValue(new OracleLikeReader(bytes), 0).ShouldBe(bytes);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OracleRepeatedValue_OverTheLimit_StillFails()
    {
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(new OracleLikeReader(new string('t', 51)), 0));
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(new OracleLikeReader(new byte[101]), 0));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RowLimitedWrapper_ForwardsOnlyAProviderStream()
    {
        var bytes = new byte[] { 7, 8 };
        using var overOracle = new RowLimitedDataReader(new OracleLikeReader(bytes), 10);
        overOracle.Read();
        Small.ReadBoundedValue(overOracle, 0).ShouldBe(bytes);

        var sequential = new SequentialCellReader(new VirtualText(1_000_000_000));
        using var overSequential = new RowLimitedDataReader(sequential, 10);
        overSequential.Read();
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(overSequential, 0));
        sequential.CharsHandedOut.ShouldBeLessThanOrEqualTo(51);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ReaderWithoutStreams_IsReadWholeAndStillChecked()
    {
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(new SequentialCellReader(new string('x', 51), streams: false), 0));
        Small.ReadBoundedValue(new SequentialCellReader(new string('x', 50), streams: false), 0).ShouldBe(new string('x', 50));
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(new SequentialCellReader(new byte[101], streams: false), 0));
    }

    [Fact]
    public void NullAndScalars_AreReturnedUnchanged()
    {
        Small.ReadBoundedValue(new SequentialCellReader(DBNull.Value), 0).ShouldBeNull();
        Small.ReadBoundedValue(new SequentialCellReader(42L), 0).ShouldBe(42L);
    }

    /// <summary>A text cell of <paramref name="Length"/> chars that exists only as a stream.</summary>
    internal sealed record VirtualText(long Length);

    /// <summary>
    /// A provider under SequentialAccess (Npgsql, SqlClient): its own text reader and stream, and only one access per column (a second
    /// access throws like Npgsql). <c>streams: false</c> models DuckDB.NET (no streams, GetChars/GetBytes unsupported).
    /// </summary>
    internal sealed class SequentialCellReader(object value, bool streams = true) : OneRowReader(value)
    {
        public int Accesses { get; private set; }

        public long CharsHandedOut { get; private set; }

        private void Access()
        {
            if (++Accesses > 1) throw new InvalidOperationException("With CommandBehavior.SequentialAccess, a column can be read once.");
        }

        public override object GetValue(int ordinal)
        {
            Access();
            return Value is VirtualText ? throw new InvalidOperationException("read whole") : Value;
        }

        public override string GetString(int ordinal) => (string)GetValue(ordinal);

        public override TextReader GetTextReader(int ordinal)
        {
            if (!streams) throw new NotSupportedException();
            Access();
            return Value is VirtualText v ? new EndlessReader(v.Length, n => CharsHandedOut += n) : new StringReader((string)Value);
        }

        public override Stream GetStream(int ordinal)
        {
            if (!streams) throw new NotImplementedException();
            Access();
            return new MemoryStream((byte[])Value, writable: false);
        }

        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) =>
            streams ? throw new InvalidOperationException("not used") : throw new NotSupportedException();

        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) =>
            streams ? throw new InvalidOperationException("not used") : throw new NotImplementedException();
    }

    /// <summary>ODP.NET for a value repeated from the previous row: no own streams, offset reads restart at the beginning.</summary>
    internal sealed class OracleLikeReader(object value) : OneRowReader(value)
    {
        public override object GetValue(int ordinal) => Value;

        public override string GetString(int ordinal) => (string)Value;

        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length)
        {
            var text = (string)Value;
            if (buffer is null) return text.Length;
            int count = Math.Min(length, text.Length);
            text.CopyTo(0, buffer, bufferOffset, count);
            return count;
        }

        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length)
        {
            var bytes = (byte[])Value;
            if (buffer is null) return bytes.Length;
            int count = Math.Min(length, bytes.Length);
            Array.Copy(bytes, 0, buffer, bufferOffset, count);
            return count;
        }
    }

    private sealed class EndlessReader(long length, Action<int> onRead) : TextReader
    {
        private long _left = length;

        public override int Read(char[] buffer, int index, int count)
        {
            int n = (int)Math.Min(count, _left);
            buffer.AsSpan(index, n).Fill('x');
            _left -= n;
            onRead(n);
            return n;
        }
    }

    /// <summary>One row, one column holding <paramref name="value"/>.</summary>
    internal abstract class OneRowReader(object value) : DbDataReader
    {
        private bool _read;

        protected object Value => value;

        public override Type GetFieldType(int ordinal) => value is DBNull or VirtualText ? typeof(string) : value.GetType();

        public override bool IsDBNull(int ordinal) => value is DBNull;

        public override int FieldCount => 1;

        public override object this[int ordinal] => GetValue(ordinal);

        public override object this[string name] => GetValue(0);

        public override int RecordsAffected => 0;

        public override bool HasRows => true;

        public override bool IsClosed => false;

        public override int Depth => 0;

        public override bool GetBoolean(int ordinal) => throw new NotSupportedException();

        public override byte GetByte(int ordinal) => throw new NotSupportedException();

        public override char GetChar(int ordinal) => throw new NotSupportedException();

        public override string GetDataTypeName(int ordinal) => GetFieldType(ordinal).Name;

        public override DateTime GetDateTime(int ordinal) => throw new NotSupportedException();

        public override decimal GetDecimal(int ordinal) => throw new NotSupportedException();

        public override double GetDouble(int ordinal) => throw new NotSupportedException();

        public override float GetFloat(int ordinal) => throw new NotSupportedException();

        public override Guid GetGuid(int ordinal) => throw new NotSupportedException();

        public override short GetInt16(int ordinal) => throw new NotSupportedException();

        public override int GetInt32(int ordinal) => throw new NotSupportedException();

        public override long GetInt64(int ordinal) => throw new NotSupportedException();

        public override string GetName(int ordinal) => "c";

        public override int GetOrdinal(string name) => 0;

        public override int GetValues(object[] values) => throw new NotSupportedException();

        public override bool NextResult() => false;

        public override bool Read()
        {
            bool first = !_read;
            _read = true;
            return first;
        }

        public override IEnumerator GetEnumerator() => throw new NotSupportedException();
    }
}
