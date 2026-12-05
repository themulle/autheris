using System.Globalization;
using System.Text;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

[Trait("Category", "Security")]
public sealed class StepUpPayloadCanonicalizerTests
{
    [Fact]
    public void SemanticBuildStepUpPayload_GoldenString_IsUnchanged()
    {
        var request = new MetricQueryRequest(
            ["b_metric", "A_metric"],
            GroupBy: ["region"],
            Where: new TableFilterClause(
                "x = @p",
                new Dictionary<string, object?> { ["@p1"] = 5, ["@p0"] = "EU", ["@p2"] = 1.5m },
                ["x"]),
            Limit: 10,
            OrderBy: [new TableOrderBy("region", Descending: true)]);

        var payload = SemanticMetricQueryService.BuildStepUpPayload(request, normalizedPreferredBackend: null);

        payload.ShouldBe(
            "metrics=2:8:A_metric,8:b_metric|groups=1:6:region|grain=null|limit=10|where=w(sql=6:x = @p|trino=null|params=3:3:@p0=str:2:EU,3:@p1=i32:5,3:@p2=dec:1.5)|order=1:6:region:DESC|backend=4:auto|strategy=null");
    }

    [Fact]
    public void AppendSortedTaggedMap_NullAndEmpty_RenderIdentically()
    {
        Render(null).ShouldBe("0:");
        Render(new Dictionary<string, object?>()).ShouldBe(Render(null));

        static string Render(IReadOnlyDictionary<string, object?>? map)
        {
            var sb = new StringBuilder();
            StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sb, map);
            return sb.ToString();
        }
    }

    [Fact]
    public void AppendSortedTaggedMap_TypeTagsDistinguishIntFromString()
    {
        Render(1).ShouldNotBe(Render("1"));

        static string Render(object value)
        {
            var sb = new StringBuilder();
            StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sb, new Dictionary<string, object?> { ["k"] = value });
            return sb.ToString();
        }
    }

    [Fact]
    public void AppendSortedTaggedMap_InsertionOrderAndKeyCase_DoNotChangeOutput()
    {
        var a = new Dictionary<string, object?> { ["b"] = 1, ["a"] = 2 };
        var b = new Dictionary<string, object?> { ["a"] = 2, ["b"] = 1 };
        var sa = new StringBuilder();
        var sb = new StringBuilder();
        StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sa, a);
        StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sb, b);
        sa.ToString().ShouldBe(sb.ToString());
    }

    [Fact]
    public void AppendLengthPrefixed_DelimiterInValue_DoesNotCollide()
    {
        var first = new StringBuilder();
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(first, "a|b");
        first.Append('|');
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(first, "c");

        var second = new StringBuilder();
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(second, "a");
        second.Append('|');
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(second, "b|c");

        first.ToString().ShouldNotBe(second.ToString());
    }

    [Fact]
    public void AppendTaggedValue_NullVersusEmptyString_Differ()
    {
        Render(null).ShouldNotBe(Render(string.Empty));

        static string Render(object? value)
        {
            var sb = new StringBuilder();
            StepUpPayloadCanonicalizer.AppendTaggedValue(sb, value);
            return sb.ToString();
        }
    }

    [Fact]
    public void AppendTaggedValue_CultureChange_ProducesSameOutput()
    {
        object?[] values = [1.5m, 2.25d, 3.5f, 1234567, new DateTime(2026, 12, 5, 1, 2, 3, DateTimeKind.Utc), new DateOnly(2026, 12, 5), Guid.Empty];
        var original = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("en-US");
            var invariantRender = RenderAll(values);
            CultureInfo.CurrentCulture = new CultureInfo("de-DE");
            RenderAll(values).ShouldBe(invariantRender);
            CultureInfo.CurrentCulture = new CultureInfo("ar-SA");
            RenderAll(values).ShouldBe(invariantRender);
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }

        static string RenderAll(object?[] items)
        {
            var sb = new StringBuilder();
            foreach (var item in items)
            {
                StepUpPayloadCanonicalizer.AppendTaggedValue(sb, item);
                sb.Append(';');
            }

            return sb.ToString();
        }
    }

    [Fact]
    public void AppendTaggedValue_ListValues_BoundByValueAndCount()
    {
        Render(new[] { "a", "b" }).ShouldNotBe(Render(new[] { "a", "c" }));
        Render(new[] { "a", "b" }).ShouldNotBe(Render(new[] { "a", "b", "c" }));
        Render(new[] { "a,b" }).ShouldNotBe(Render(new[] { "a", "b" }));
        Render(new[] { "a", "b" }).ShouldNotContain("String[]");

        static string Render(object value)
        {
            var sb = new StringBuilder();
            StepUpPayloadCanonicalizer.AppendTaggedValue(sb, value);
            return sb.ToString();
        }
    }

    [Fact]
    public void AppendTaggedValue_ExceedingDepthLimit_Throws()
    {
        object nested = "leaf";
        for (var i = 0; i < 20; i++)
        {
            nested = new List<object?> { nested };
        }

        Should.Throw<ArgumentException>(() => StepUpPayloadCanonicalizer.AppendTaggedValue(new StringBuilder(), nested));

        object ok = "leaf";
        for (var i = 0; i < 10; i++)
        {
            ok = new List<object?> { ok };
        }

        Should.NotThrow(() => StepUpPayloadCanonicalizer.AppendTaggedValue(new StringBuilder(), ok));
    }

    private sealed class Unknown(string text)
    {
        public override string ToString() => text;
    }

    [Fact]
    public void AppendTaggedValue_UnknownType_ThrowsInsteadOfCollapsing()
    {
        var ex = Should.Throw<InvalidOperationException>(() =>
            StepUpPayloadCanonicalizer.AppendTaggedValue(new StringBuilder(), new Unknown("SECRET-1")));
        ex.Message.ShouldNotContain("SECRET-1");
    }

    [Fact]
    public void AppendTaggedValue_NewlyTaggedTypes_AreInjective()
    {
        Render('a').ShouldNotBe(Render("a"));
        Render('a').ShouldNotBe(Render('b'));
        Render(new System.Numerics.BigInteger(5)).ShouldNotBe(Render(5));
        Render(Int128.One).ShouldNotBe(Render(UInt128.One));
        Render(DBNull.Value).ShouldNotBe(Render(null));
        Render(System.Text.Json.JsonDocument.Parse("1").RootElement).ShouldNotBe(Render(System.Text.Json.JsonDocument.Parse("\"1\"").RootElement));
        Render(System.Text.Json.JsonDocument.Parse("1").RootElement).ShouldNotBe(Render(System.Text.Json.JsonDocument.Parse("2").RootElement));
        Render(new Dictionary<string, object?> { ["a"] = 1 }).ShouldNotBe(Render(new Dictionary<string, object?> { ["a"] = "1" }));
        Render(new Dictionary<string, object?> { ["a"] = 1, ["b"] = 2 }).ShouldBe(Render(new Dictionary<string, object?> { ["b"] = 2, ["a"] = 1 }));

        static string Render(object? value)
        {
            var sb = new StringBuilder();
            StepUpPayloadCanonicalizer.AppendTaggedValue(sb, value);
            return sb.ToString();
        }
    }
}
