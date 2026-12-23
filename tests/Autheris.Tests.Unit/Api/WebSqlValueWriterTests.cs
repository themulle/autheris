namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;
using Autheris.Application.Sql;
using Shouldly;
using Xunit;

public sealed class WebSqlValueWriterTests
{
    private sealed class Opaque;

    private static string Render(object? value, string culture)
    {
        var previous = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = new CultureInfo(culture);
        try
        {
            using var stream = new MemoryStream();
            using (var writer = new Utf8JsonWriter(stream))
            {
                WebSqlValueWriter.Write(writer, value);
            }

            return System.Text.Encoding.UTF8.GetString(stream.ToArray());
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void Write_Arrays_AreJsonArraysWithTheSameValueRules()
    {
        Render(new[] { 1, 2 }, "de-DE").ShouldBe("[1,2]");
        Render(new List<object?> { new DateOnly(2026, 3, 4), null, new[] { "a" } }, "de-DE").ShouldBe("[\"2026-03-04\",null,[\"a\"]]");
    }

    [Fact]
    public void Write_ArrayNesting_IsDepthLimited()
    {
        object nested = 1;
        for (var i = 0; i < 20; i++)
        {
            nested = new[] { nested };
        }

        var rendered = Render(nested, "en-US");

        rendered.ShouldContain("null");
        rendered.Length.ShouldBeLessThan(40);
    }

    [Fact]
    public void Write_UnsignedIntegers_AreNumbers()
    {
        Render((ushort)7, "en-US").ShouldBe("7");
        Render(7u, "en-US").ShouldBe("7");
        Render(ulong.MaxValue, "en-US").ShouldBe("18446744073709551615");
        Render((sbyte)-3, "en-US").ShouldBe("-3");
    }

    [Theory]
    [InlineData("de-DE")]
    [InlineData("tr-TR")]
    [InlineData("en-US")]
    public void Write_TemporalArms_AreInvariant(string culture)
    {
        Render(new DateTime(2023, 6, 1, 8, 30, 0, DateTimeKind.Unspecified), culture).ShouldBe("\"2023-06-01T08:30:00\"");
        Render(new DateTime(2023, 6, 1, 8, 30, 0, DateTimeKind.Utc).AddTicks(1234567), culture).ShouldBe("\"2023-06-01T08:30:00.1234567Z\"");
        Render(new DateTimeOffset(2023, 6, 1, 10, 30, 0, TimeSpan.FromHours(2)), culture).ShouldBe("\"2023-06-01T08:30:00Z\"");
        Render(new DateOnly(2023, 6, 1), culture).ShouldBe("\"2023-06-01\"");
        Render(new TimeOnly(8, 30), culture).ShouldBe("\"08:30:00\"");
        Render(new TimeSpan(1, 2, 3, 4), culture).ShouldBe("\"1.02:03:04\"");
        Render(1.5m, culture).ShouldBe("1.5");
        Render(1.5d, culture).ShouldBe("1.5");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSqlValueWriter_TemporalArms_CultureInvariant_TrTrDeDe()
    {
        foreach (var culture in new[] { "tr-TR", "de-DE" })
        {
            Render(new DateTime(2023, 6, 1, 8, 30, 0), culture).ShouldBe("\"2023-06-01T08:30:00\"");
            Render(new DateOnly(2023, 6, 1), culture).ShouldBe("\"2023-06-01\"");
            Render(new TimeOnly(8, 30, 15), culture).ShouldBe("\"08:30:15\"");
            Render(new DateTimeOffset(2023, 6, 1, 8, 30, 0, TimeSpan.Zero), culture).ShouldBe("\"2023-06-01T08:30:00Z\"");
        }
    }

    [Fact]
    [Trait("Category", "SqlGate")]
    public void Write_ZonelessTimestamp_IsNotLabelledAsUtcInstant()
    {
        // convert_timezone returns a zone-less wall-clock timestamp in the target zone.
        var wallClock = new DateTime(2023, 6, 1, 10, 30, 0, DateTimeKind.Unspecified);
        Render(wallClock, "en-US").ShouldBe("\"2023-06-01T10:30:00\"");
        Render(DateTime.SpecifyKind(wallClock, DateTimeKind.Utc), "en-US").ShouldBe("\"2023-06-01T10:30:00Z\"");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSqlValueWriter_LocalKind_ConvertsToUtcZ()
    {
        var local = new DateTime(2023, 6, 1, 8, 30, 0, DateTimeKind.Local);
        var expected = local.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture);
        Render(local, "de-DE").ShouldBe("\"" + expected + "\"");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSqlValueWriter_MinMaxValues_AllKinds_NoThrow()
    {
        foreach (var kind in new[] { DateTimeKind.Unspecified, DateTimeKind.Utc, DateTimeKind.Local })
        {
            Should.NotThrow(() => Render(DateTime.SpecifyKind(DateTime.MinValue, kind), "tr-TR"));
            Should.NotThrow(() => Render(DateTime.SpecifyKind(DateTime.MaxValue, kind), "tr-TR"));
        }

        Should.NotThrow(() => Render(DateTimeOffset.MinValue, "de-DE"));
        Should.NotThrow(() => Render(DateTimeOffset.MaxValue, "de-DE"));
        Should.NotThrow(() => Render(DateOnly.MinValue, "de-DE"));
        Should.NotThrow(() => Render(DateOnly.MaxValue, "de-DE"));
        Should.NotThrow(() => Render(TimeOnly.MaxValue, "de-DE"));
        Should.NotThrow(() => Render(TimeSpan.MinValue, "de-DE"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSqlValueWriter_UnknownType_NoTypeNameOrExceptionLeak()
    {
        var rendered = Render(new Opaque(), "de-DE");
        rendered.ShouldNotContain(nameof(Opaque));
        rendered.ShouldNotContain("Autheris");
        rendered.ShouldBe("null");
    }

    [Theory]
    [InlineData("de-DE")]
    [InlineData("en-US")]
    public void Write_SByteAndNonFiniteFloats_HandledCleanly(string culture)
    {
        Render((sbyte)-12, culture).ShouldBe("-12");
        Render((sbyte)127, culture).ShouldBe("127");
        Render(float.NaN, culture).ShouldBe("\"NaN\"");
        Render(float.PositiveInfinity, culture).ShouldBe("\"Infinity\"");
        Render(float.NegativeInfinity, culture).ShouldBe("\"-Infinity\"");
        Render(double.NaN, culture).ShouldBe("\"NaN\"");
        Render(double.PositiveInfinity, culture).ShouldBe("\"Infinity\"");
        Render(double.NegativeInfinity, culture).ShouldBe("\"-Infinity\"");
    }
}
