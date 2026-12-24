namespace Autheris.Tests.Unit.Data;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Services;
using Autheris.Application.DataSources.Relations;
using Autheris.Domain.Common;
using Shouldly;
using Xunit;

/// <summary>A row returned for a key-bound HTTP read is grouped under the parent key that caused the request.</summary>
public sealed class CrossSourceHttpKeyGroupingTests
{
    private static readonly List<(int JoinIndex, string JoinColumn, string ParamName)> Mapped = [(0, "customer_id", "id")];

    [Theory]
    [InlineData("42")]
    [InlineData(42L)]
    public void KeyWithAnotherJsonType_IsReplacedByTheParentKey(object returned)
    {
        var parentKey = new CompositeKey(42);
        var row = new Dictionary<string, object?> { ["customer_id"] = returned, ["name"] = "Ada" };

        var result = CrossSourceRelationResolver.VerifyAndEnrichMappedHttpKeys(row, Mapped, parentKey);

        result.ShouldNotBeNull();
        new CompositeKey(result["customer_id"]).ShouldBe(parentKey);
    }

    [Fact]
    public void GuidInAnotherLetterCase_IsAcceptedAndTakesTheParentKey()
    {
        var guid = Guid.NewGuid();
        var parentKey = new CompositeKey(guid);
        var row = new Dictionary<string, object?> { ["customer_id"] = guid.ToString("D").ToUpperInvariant() };

        var result = CrossSourceRelationResolver.VerifyAndEnrichMappedHttpKeys(row, Mapped, parentKey);

        result.ShouldNotBeNull();
        new CompositeKey(result["customer_id"]).ShouldBe(parentKey);
    }

    [Fact]
    public void KeyOfAnotherParent_IsRejected()
    {
        var row = new Dictionary<string, object?> { ["customer_id"] = "43" };

        CrossSourceRelationResolver.VerifyAndEnrichMappedHttpKeys(row, Mapped, new CompositeKey(42)).ShouldBeNull();
    }

    [Fact]
    public void IntegerKeysBeyondInt64_StayDistinctWhenReadFromJson()
    {
        using var doc = System.Text.Json.JsonDocument.Parse("""[{"id":18446744073709551615},{"id":18446744073709551614}]""");
        var rows = doc.RootElement.EnumerateArray().Select(DeclarativeHttpDataSourceExecutor.FlattenJsonObject).ToList();

        new CompositeKey(rows[0]["id"]).ShouldNotBe(new CompositeKey(rows[1]["id"]));
    }
}
