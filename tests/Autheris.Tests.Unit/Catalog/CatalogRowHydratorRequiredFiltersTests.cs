namespace Autheris.Tests.Unit.Catalog;

using System.Data;
using System.Data.Common;
using Autheris.Domain.Exceptions;
using Autheris.Infrastructure.Persistence.Catalog;
using Shouldly;
using Xunit;

/// <summary>The stored form of the required filters: legacy array, object with groups, and fail-closed handling of anything else.</summary>
[Trait("Category", "Security")]
public sealed class CatalogRowHydratorRequiredFiltersTests
{
    private static DbDataReader Row(string? requiredFiltersJson)
    {
        var table = new DataTable();
        foreach (var (name, type) in new (string, Type)[]
        {
            ("id", typeof(string)), ("source_type", typeof(string)), ("source_name", typeof(string)), ("schema_name", typeof(string)),
            ("table_name", typeof(string)), ("display_name", typeof(string)), ("is_active", typeof(int)), ("data_source_type", typeof(int)),
            ("http", typeof(string)), ("plugin", typeof(string)), ("description", typeof(string)), ("long_description", typeof(string)),
            ("doc_source", typeof(string)), ("required", typeof(string)), ("texts", typeof(string))
        })
        {
            table.Columns.Add(name, type);
        }

        table.Rows.Add(Guid.NewGuid().ToString(), "PostgreSQL", "sales", "dbo", "orders", "Orders", 1, 0, DBNull.Value, DBNull.Value,
            DBNull.Value, DBNull.Value, DBNull.Value, (object?)requiredFiltersJson ?? DBNull.Value, DBNull.Value);
        var reader = table.CreateDataReader();
        reader.Read().ShouldBeTrue();
        return reader;
    }

    [Fact]
    public void Hydrate_LegacyArray_Accepted()
    {
        using var reader = Row("[\"region\",\"email\"]");

        var table = CatalogRowHydrator.ReadTableEntity(reader);

        table.RequiredFilterColumns.ShouldBe(["region", "email"]);
        table.RequiredFilterColumnGroups.IsEmpty.ShouldBeTrue();
    }

    [Fact]
    public void Hydrate_ObjectWithGroups_RoundTrips()
    {
        var json = RequiredFilterJson.Serialize(["region"], [["id", "email"], ["tenant"]]);
        using var reader = Row(json);

        var table = CatalogRowHydrator.ReadTableEntity(reader);

        json.ShouldBe("{\"columns\":[\"region\"],\"groups\":[[\"id\",\"email\"],[\"tenant\"]]}");
        table.RequiredFilterColumns.ShouldBe(["region"]);
        table.RequiredFilterColumnGroups.Select(g => g.ToArray()).ShouldBe([["id", "email"], ["tenant"]]);
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("[\"a\",")]
    [InlineData("\"just a string\"")]
    [InlineData("42")]
    [InlineData("null")]
    public void Hydrate_MalformedJson_ThrowsNotEmpty(string json)
    {
        using var reader = Row(json);

        Should.Throw<TableMetadataUnavailableException>(() => CatalogRowHydrator.ReadTableEntity(reader));
    }

    [Theory]
    [InlineData("{\"columns\":\"region\"}")]
    [InlineData("{\"columns\":[1,2]}")]
    [InlineData("{\"columns\":[\"a\"],\"groups\":[\"a\"]}")]
    [InlineData("{\"columns\":[\"a\"],\"groups\":[[1]]}")]
    [InlineData("{\"columns\":[\"a\"],\"extra\":[]}")]
    [InlineData("{\"columns\":[\"a\"],\"columns\":[\"b\"]}")]
    [InlineData("[\"a\",\"\"]")]
    [InlineData("[[\"a\"]]")]
    public void Hydrate_ObjectWrongMemberTypes_ThrowsNotEmpty(string json)
    {
        using var reader = Row(json);

        Should.Throw<TableMetadataUnavailableException>(() => CatalogRowHydrator.ReadTableEntity(reader));
    }

    [Fact]
    public void Hydrate_OverBounds_ThrowsNotEmpty()
    {
        var groups = string.Join(',', Enumerable.Range(0, 33).Select(_ => "[\"a\"]"));
        using var reader = Row("{\"columns\":[],\"groups\":[" + groups + "]}");

        Should.Throw<TableMetadataUnavailableException>(() => CatalogRowHydrator.ReadTableEntity(reader));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Hydrate_BlankOrNull_Empty(string? json)
    {
        using var reader = Row(json);

        var table = CatalogRowHydrator.ReadTableEntity(reader);

        table.RequiredFilterColumns.IsEmpty.ShouldBeTrue();
        table.RequiredFilterColumnGroups.IsEmpty.ShouldBeTrue();
    }

    [Fact]
    public void Serialize_NothingToStore_IsNull()
    {
        RequiredFilterJson.Serialize([], []).ShouldBeNull();
        RequiredFilterJson.Serialize(default, default).ShouldBeNull();
    }
}
