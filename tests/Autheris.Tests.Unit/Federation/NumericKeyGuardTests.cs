namespace Autheris.Tests.Unit.Federation;

using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Federation.KeySet;
using Autheris.Application.Sql.Paging;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>A numeric key that a reader may have rounded is refused instead of being bound into the next statement.</summary>
[Trait("Category", "Security")]
public sealed class NumericKeyGuardTests
{
    private static readonly IReadOnlyDictionary<string, object?> Exact = new Dictionary<string, object?> { ["ID"] = 1234567890123456789012345m };

    [Fact]
    public void KeyWithFewDigits_IsAccepted() =>
        Should.NotThrow(() => KeyBatcher.ExtractDistinctKeys([Exact], "ID"));

    [Theory]
    [InlineData("1234567890123456789012345678")]
    [InlineData("-1234567890123456789012345678")]
    [InlineData("1.2345678901234567890123456789")]
    [InlineData("12345678901234567890123456789")]
    public void KeyThatFillsTheDigitsOfDecimal_IsRefused(string text)
    {
        var row = new Dictionary<string, object?> { ["ID"] = decimal.Parse(text, System.Globalization.CultureInfo.InvariantCulture) };

        var ex = Should.Throw<SqlNumericNotRepresentableException>(() => KeyBatcher.ExtractDistinctKeys([row], "ID"));

        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue();
        mapping.Code.ShouldBe(GovernedSqlErrorCodes.NumericNotRepresentable);
    }

    [Fact]
    public void NonDecimalKeys_AreNotAffected()
    {
        NumericKeyGuard.EnsureExact(long.MaxValue);
        NumericKeyGuard.EnsureExact("1234567890123456789012345678901");
        NumericKeyGuard.EnsureExact(null);
    }

    [Fact]
    public void OverflowOutsideADriver_IsNotReportedAsANumericSourceValue()
    {
        var ex = Should.Throw<System.OverflowException>(() => checked(int.MaxValue + int.Parse("1", System.Globalization.CultureInfo.InvariantCulture)));

        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeFalse(mapping.Code);
    }

    private static DataTable Keys(decimal value)
    {
        var table = new DataTable();
        table.Columns.Add("ID", typeof(decimal));
        table.Rows.Add(value);
        return table;
    }

    [Fact]
    public async Task KeysetCaptureReader_RefusesAKeyThatMayHaveBeenRounded()
    {
        var key = new TrinoSqlEngine.KeysetKeyInfo(["ID"], [false], [0], "shape");

        using (var small = Keys(1234567890123456789012345m).CreateDataReader())
        {
            var capture = new KeysetCaptureReader(small, key);
            (await capture.ReadAsync(CancellationToken.None)).ShouldBeTrue();
            capture.LastKeyValues![0].ShouldBe(1234567890123456789012345m);
        }

        using var wide = Keys(1234567890123456789012345678m).CreateDataReader();
        var refusing = new KeysetCaptureReader(wide, key);
        (await refusing.ReadAsync(CancellationToken.None)).ShouldBeTrue("the row itself is delivered; only a token built from it is refused");
        NumericKeyGuard.MayBeRounded(refusing.LastKeyValues![0]).ShouldBeTrue();
    }

    [Fact]
    public async Task CrossSourceJoinKeys_StreamedFromASource_AreRefusedWhenTheyMayHaveBeenRounded()
    {
        async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> StreamAsync(decimal value)
        {
            var rows = new List<IReadOnlyDictionary<string, object?>>();
            var stream = GovernedSqlRowStreamer.StreamRowsWithExecutorAsync(
                async (writeRows, token) =>
                {
                    using var reader = Keys(value).CreateDataReader();
                    await writeRows(reader, new GovernedResultInfo([], ImmutableArray<bool>.Empty), token);
                },
                CancellationToken.None);
            await foreach (var row in stream)
            {
                rows.Add(row);
            }

            return rows;
        }

        KeyBatcher.ExtractDistinctKeys(await StreamAsync(1234567890123456789012345m), "ID").Count.ShouldBe(1);

        var wide = await StreamAsync(1234567890123456789012345678m);
        Should.Throw<SqlNumericNotRepresentableException>(() => KeyBatcher.ExtractDistinctKeys(wide, "ID"));
    }
}
