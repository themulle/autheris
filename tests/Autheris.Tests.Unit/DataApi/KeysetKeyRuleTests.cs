namespace Autheris.Tests.Unit.DataApi;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>One rule decides which key keyset paging seeks on, and one codec decodes its cursor values per dialect type.</summary>
public sealed class KeysetKeyRuleTests
{
    private const string SigningKey = "keyset-key-rule-test-signing-key-0123456789";

    private static readonly KeysetCursorContext Context = new("sales", "orders", "asc", ["k"], "S-1-5-21-test", "dbo", "request-hash");

    private static TableColumn Column(string name, string type, string? nullable = null) => new()
    {
        ColumnName = name,
        DataType = type,
        Meta = nullable is null ? new Dictionary<string, string>() : new Dictionary<string, string> { ["nullable"] = nullable },
    };

    private static TableMetadata Table(IReadOnlyList<TableColumn> columns, params TableIndexDefinition[] indexes) => new()
    {
        Identifier = new TableIdentifier("sales", "dbo", "orders"),
        Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "sales", SourceType = "Oracle" },
        PrimaryKeyColumns = [],
        Indexes = indexes,
        Columns = columns,
    };

    [Fact]
    [Trait("Category", "Security")]
    public void TryResolve_NullableOrUnknownUniqueIndex_IsNotAKey()
    {
        var nullable = Table([Column("ref", "varchar", "true")], new TableIndexDefinition("ux", ["ref"], IsUnique: true));
        var unknown = Table([Column("ref", "varchar")], new TableIndexDefinition("ux", ["ref"], IsUnique: true));

        BulkStreamKey.TryResolve(nullable).ShouldBeNull();
        BulkStreamKey.TryResolve(unknown).ShouldNotBeNull("catalog import does not record nullability, so undeclared keeps working");
        KeysetKeyRule.EligibleUniqueIndexes(unknown).ShouldBeEmpty("a channel that cannot check requires a declared non-nullable column");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void EncodeCursor_NullKeyValue_NamesTheColumnsAndTheRemedy()
    {
        var encoder = new KeysetCursorEncoder(SigningKey);

        var ex = Should.Throw<KeysetStreamingUnavailableException>(() => encoder.EncodeCursor(new Dictionary<string, object?> { ["k"] = null }, Context));

        ex.Message.ShouldContain("k");
        ex.Message.ShouldContain("not nullable");
    }

    [Fact]
    public void TryResolve_PicksTheEligibleUniqueIndexWithFewestColumns()
    {
        var table = Table(
            [Column("a", "int", "false"), Column("b", "int", "false"), Column("c", "int", "true")],
            new TableIndexDefinition("ux_c", ["c"], IsUnique: true),
            new TableIndexDefinition("ux_ab", ["a", "b"], IsUnique: true),
            new TableIndexDefinition("ux_a", ["a"], IsUnique: true));

        BulkStreamKey.TryResolve(table)!.Columns.ShouldBe(["a"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DecodeCursor_NullableUniqueIndexOnly_IsUnavailable()
    {
        var encoder = new KeysetCursorEncoder(SigningKey);
        var table = Table([Column("k", "int", "true")], new TableIndexDefinition("ux", ["k"], IsUnique: true));
        var cursor = encoder.EncodeCursor(new Dictionary<string, object?> { ["k"] = 1 }, Context);

        Should.Throw<KeysetStreamingUnavailableException>(() => encoder.DecodeCursor(cursor, table, Context));
    }

    [Theory]
    [InlineData("number")]
    [InlineData("NUMBER(10)")]
    [InlineData("number(12,2)")]
    public void DecodeCursor_OracleNumberKey_RoundTrips(string dataType)
    {
        var encoder = new KeysetCursorEncoder(SigningKey);
        var table = Table([Column("k", dataType, "false")], new TableIndexDefinition("ux", ["k"], IsUnique: true));
        var cursor = encoder.EncodeCursor(new Dictionary<string, object?> { ["k"] = 42m }, Context);

        encoder.DecodeCursor(cursor, table, Context)["k"].ShouldBe(42m);
    }

    [Theory]
    [InlineData("timestamp")]
    [InlineData("datetime2")]
    [InlineData("datetime")]
    public void DecodeCursor_ZonelessTimestampKey_KeepsTheClockReading(string dataType)
    {
        var encoder = new KeysetCursorEncoder(SigningKey);
        var table = Table([Column("k", dataType, "false")], new TableIndexDefinition("ux", ["k"], IsUnique: true));
        var clock = new DateTime(2026, 3, 4, 10, 0, 0, DateTimeKind.Unspecified);
        var cursor = encoder.EncodeCursor(new Dictionary<string, object?> { ["k"] = clock }, Context);

        var decoded = encoder.DecodeCursor(cursor, table, Context)["k"].ShouldBeOfType<DateTime>();
        decoded.ShouldBe(clock);
        decoded.Kind.ShouldBe(DateTimeKind.Unspecified);
    }

    [Fact]
    public void DecodeCursor_ZonedTimestampKey_KeepsTheInstant()
    {
        var encoder = new KeysetCursorEncoder(SigningKey);
        var table = Table([Column("k", "timestamptz", "false")], new TableIndexDefinition("ux", ["k"], IsUnique: true));
        var instant = new DateTimeOffset(2026, 3, 4, 10, 0, 0, TimeSpan.FromHours(2));
        var cursor = encoder.EncodeCursor(new Dictionary<string, object?> { ["k"] = instant }, Context);

        encoder.DecodeCursor(cursor, table, Context)["k"].ShouldBe(instant);
    }

    [Fact]
    public void DecodeCursor_DateKey_IsCultureIndependent()
    {
        var encoder = new KeysetCursorEncoder(SigningKey);
        var table = Table([Column("k", "date", "false")], new TableIndexDefinition("ux", ["k"], IsUnique: true));
        var previous = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = new CultureInfo("en-GB");
        try
        {
            var cursor = encoder.EncodeCursor(new Dictionary<string, object?> { ["k"] = new DateOnly(2026, 3, 4) }, Context);

            encoder.DecodeCursor(cursor, table, Context)["k"].ShouldBe(new DateOnly(2026, 3, 4));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }
}
