namespace Autheris.Tests.Unit.Paging;

using System;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Common.Paging;
using Autheris.Application.Usage;
using Shouldly;
using Xunit;

public sealed class PageEnvelopeSerializationTests
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    [Fact]
    [Trait("Category", "Security")]
    public void No_Extra_Fields_And_TotalCount_Omitted_When_Null()
    {
        // SEC-1620-15
        var json = JsonSerializer.SerializeToElement(new Page<string>(["a", "b"], "next"), Web);

        json.EnumerateObject().Select(static p => p.Name).ShouldBe(["items", "nextCursor"]);
        json.TryGetProperty("totalCount", out _).ShouldBeFalse();

        var counted = JsonSerializer.SerializeToElement(new Page<string>(["a"], null, 7), Web);
        counted.EnumerateObject().Select(static p => p.Name).ShouldBe(["items", "nextCursor", "totalCount"]);
        counted.GetProperty("totalCount").GetInt32().ShouldBe(7);
    }

    [Fact]
    public void NextCursor_Null_Is_Serialized_As_Explicit_End_Marker()
    {
        var json = JsonSerializer.SerializeToElement(new Page<string>([], null), Web);

        json.GetProperty("items").GetArrayLength().ShouldBe(0);
        json.GetProperty("nextCursor").ValueKind.ShouldBe(JsonValueKind.Null);
        JsonSerializer.SerializeToElement(Page<string>.Empty, Web).GetProperty("nextCursor").ValueKind.ShouldBe(JsonValueKind.Null);
    }

    [Fact]
    public void Derived_Report_Keeps_Metadata_And_Drops_Legacy_Fields()
    {
        var report = new UsageReportResponse(
            "users", "tenant-a", new DateOnly(2026, 1, 1), new DateOnly(2026, 1, 2), UsageGroupBy.User, false, null, null, [], null);

        var json = JsonSerializer.SerializeToElement(report, Web);
        var names = json.EnumerateObject().Select(static p => p.Name).ToList();

        names.ShouldContain("items");
        names.ShouldContain("nextCursor");
        names.ShouldContain("reportType");
        names.ShouldNotContain("rows");
        names.ShouldNotContain("truncated");
        names.ShouldNotContain("totalCount");
        names.Count(static n => n == "items").ShouldBe(1);
    }
}
