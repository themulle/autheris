namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections;
using System.Data.Common;
using Autheris.Application.Sql;
using TrinoSqlEngine.Ast.Capabilities;
using Shouldly;
using Xunit;

/// <summary>#1839: the streaming WebSQL path measures every text and binary cell against the buffered path's per-value limit before reading it.</summary>
public sealed class ResultByteBudgetBoundedValueTests
{
    private static readonly ResultByteBudget Small = ResultByteBudget.StreamingValueDefault with { MaxValueBytes = 100 };

    [Fact]
    public void StreamingDefault_UsesTheBufferedPerValueLimitAndCode()
    {
        ResultByteBudget.StreamingValueDefault.MaxValueBytes.ShouldBe(ResultByteBudget.BufferedDefault.MaxValueBytes);
        ResultByteBudget.StreamingValueDefault.LimitKind.ShouldBe(ResultByteBudget.BufferedDefault.LimitKind);
    }

    [Fact]
    public void TextWithinLimit_IsMeasuredThenReadOnce()
    {
        var reader = new OneCellReader(new string('x', 50));
        Small.ReadBoundedValue(reader, 0).ShouldBe(new string('x', 50));
        reader.WholeReads.ShouldBe(1);
        reader.CharsCopied.ShouldBe(0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(50)]
    [Trait("Category", "Security")]
    public void OracleRepeatedValue_WhoseGetCharsIgnoresTheOffset_IsReturnedExactly(int length)
    {
        // ODP.NET serves a VARCHAR2 value equal to the previous row's from its duplicate store and copies it from the start
        // whatever the data offset; offset reads would never reach the end and report the value as over the limit.
        var text = new string('t', length);
        var reader = new OneCellReader(text, ignoresOffset: true);
        Small.ReadBoundedValue(reader, 0).ShouldBe(text);
        long total = 0;
        ResultByteBudget.GroupKeys.ReadValue(reader, 0, ref total).ShouldBe(text);
        total.ShouldBe(length * 2L);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OracleRepeatedValue_OverTheLimit_StillFails()
    {
        var reader = new OneCellReader(new string('t', 51), ignoresOffset: true);
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(reader, 0)).Kind.ShouldBe(SqlLimitKind.ResultBytes);
        reader.WholeReads.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProviderUnderstatingTheLength_IsStillCheckedAfterTheRead()
    {
        var reader = new OneCellReader(new string('x', 51), reportedLength: 3);
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(reader, 0));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TextOverLimit_FailsWithResultBytes_WithoutReadingTheWholeValue()
    {
        var reader = new OneCellReader(new string('x', 1_000_000));
        var ex = Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(reader, 0));
        ex.Kind.ShouldBe(SqlLimitKind.ResultBytes);
        reader.WholeReads.ShouldBe(0);
        reader.CharsCopied.ShouldBeLessThan(20_000);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void BinaryOverLimit_FailsWithResultBytes_WithoutReadingTheWholeValue()
    {
        var reader = new OneCellReader(new byte[1_000_000]);
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(reader, 0)).Kind.ShouldBe(SqlLimitKind.ResultBytes);
        reader.WholeReads.ShouldBe(0);
    }

    [Fact]
    public void BinaryWithinLimit_IsReturned()
    {
        var reader = new OneCellReader(new byte[] { 1, 2, 3 });
        Small.ReadBoundedValue(reader, 0).ShouldBe(new byte[] { 1, 2, 3 });
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ReaderWithoutChunkedAccess_IsReadWholeAndStillChecked()
    {
        Should.Throw<SqlLimitExceededException>(() => Small.ReadBoundedValue(new OneCellReader(new string('x', 51), streams: false), 0));
        Small.ReadBoundedValue(new OneCellReader(new string('x', 50), streams: false), 0).ShouldBe(new string('x', 50));
    }

    [Fact]
    public void EmptyTextAndNullAndScalars_AreReturnedUnchanged()
    {
        Small.ReadBoundedValue(new OneCellReader(string.Empty), 0).ShouldBe(string.Empty);
        Small.ReadBoundedValue(new OneCellReader(DBNull.Value), 0).ShouldBeNull();
        Small.ReadBoundedValue(new OneCellReader(42L), 0).ShouldBe(42L);
    }

    /// <summary>A text cell of <paramref name="Length"/> chars that exists only through <see cref="OneCellReader.GetChars"/>.</summary>
    internal sealed record VirtualText(long Length);

    /// <summary>
    /// One row, one column. <c>streams: false</c> models a provider whose GetChars/GetBytes are unsupported (DuckDB); a
    /// <see cref="VirtualText"/> value can only be streamed (reading it whole fails the test).
    /// </summary>
    internal sealed class OneCellReader(object value, bool streams = true, bool ignoresOffset = false, long? reportedLength = null) : DbDataReader
    {
        private bool _read;

        public int WholeReads { get; private set; }

        public long CharsCopied { get; private set; }

        public override object GetValue(int ordinal)
        {
            WholeReads++;
            return value is VirtualText ? throw new InvalidOperationException("read whole") : value;
        }

        public override string GetString(int ordinal)
        {
            WholeReads++;
            return value is VirtualText ? throw new InvalidOperationException("read whole") : (string)value;
        }

        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length)
        {
            if (!streams) throw new NotSupportedException();
            if (buffer is null)
            {
                return reportedLength ?? (value is VirtualText v ? v.Length : ((string)value).Length);
            }

            if (ignoresOffset)
            {
                dataOffset = 0;
            }

            if (value is VirtualText virtualText)
            {
                int n = (int)Math.Max(0, Math.Min(length, virtualText.Length - dataOffset));
                buffer.AsSpan(bufferOffset, n).Fill('x');
                CharsCopied += n;
                return n;
            }

            var text = (string)value;
            if (dataOffset >= text.Length) return 0;
            int count = (int)Math.Min(length, text.Length - dataOffset);
            text.CopyTo((int)dataOffset, buffer!, bufferOffset, count);
            CharsCopied += count;
            return count;
        }

        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length)
        {
            if (!streams) throw new NotImplementedException();
            var bytes = (byte[])value;
            if (buffer is null) return reportedLength ?? bytes.Length;
            if (dataOffset >= bytes.Length) return 0;
            int count = (int)Math.Min(length, bytes.Length - dataOffset);
            Array.Copy(bytes, (int)dataOffset, buffer!, bufferOffset, count);
            return count;
        }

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
