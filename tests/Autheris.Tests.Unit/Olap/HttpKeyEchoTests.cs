namespace Autheris.Tests.Unit.Olap;

using System;
using System.Text.Json;
using Autheris.Application.Olap;
using Shouldly;
using Xunit;

/// <summary>
/// #2011 M-3: HTTP key binding compares a driving key and the value the upstream echoes in one canonical form, so rows of the
/// requested keys are not dropped because of culture formatting, GUID case or decimal scale.
/// </summary>
public sealed class HttpKeyEchoTests
{
    private static bool Matches(object key, object echoed) =>
        HttpKeyEcho.EchoText(echoed, key.GetType()) is { } text && text == HttpKeyEcho.KeyText(key);

    [Theory]
    [InlineData("2026-12-20")]
    [InlineData("2026-12-20T00:00:00Z")]
    [InlineData("2026-12-20T00:00:00")]
    public void DateOnly_key_matches_its_iso_echo(string echoed) =>
        Matches(new DateOnly(2026, 12, 20), echoed).ShouldBeTrue();

    [Fact]
    public void DateOnly_key_does_not_match_another_day() =>
        Matches(new DateOnly(2026, 12, 20), "2026-12-21").ShouldBeFalse();

    [Fact]
    public void DateOnly_key_does_not_match_an_instant_with_a_time_of_day() =>
        Matches(new DateOnly(2026, 12, 20), "2026-12-20T08:00:00Z").ShouldBeFalse();

    [Theory]
    [InlineData("2026-12-20T08:30:00Z")]
    [InlineData("2026-12-20T08:30:00")]
    [InlineData("2026-12-20T08:30:00.0000000Z")]
    [InlineData("2026-12-20T09:30:00+01:00")]
    public void DateTime_key_matches_its_iso_echo(string echoed) =>
        Matches(new DateTime(2026, 12, 20, 8, 30, 0, DateTimeKind.Unspecified), echoed).ShouldBeTrue();

    [Fact]
    public void DateTime_key_matches_an_echoed_DateTime_and_not_another_instant()
    {
        var key = new DateTime(2026, 12, 20, 8, 30, 0, DateTimeKind.Utc);
        Matches(key, new DateTime(2026, 12, 20, 8, 30, 0, DateTimeKind.Unspecified)).ShouldBeTrue();
        Matches(key, "2026-12-20T08:30:01Z").ShouldBeFalse();
    }

    [Fact]
    public void DateTimeOffset_key_matches_the_same_instant_in_another_offset() =>
        Matches(new DateTimeOffset(2026, 12, 20, 8, 30, 0, TimeSpan.Zero), "2026-12-20T10:30:00+02:00").ShouldBeTrue();

    [Theory]
    [InlineData("3F2504E0-4F89-11D3-9A0C-0305E82C3301")]
    [InlineData("3f2504e0-4f89-11d3-9a0c-0305e82c3301")]
    public void Guid_key_matches_case_insensitively(string echoed) =>
        Matches(Guid.Parse("3F2504E0-4F89-11D3-9A0C-0305E82C3301"), echoed).ShouldBeTrue();

    [Fact]
    public void Guid_shaped_text_key_matches_case_insensitively() =>
        Matches("3F2504E0-4F89-11D3-9A0C-0305E82C3301", "3f2504e0-4f89-11d3-9a0c-0305e82c3301").ShouldBeTrue();

    [Fact]
    public void Guid_key_does_not_match_another_guid_or_garbage()
    {
        var key = Guid.Parse("3F2504E0-4F89-11D3-9A0C-0305E82C3301");
        Matches(key, Guid.NewGuid().ToString()).ShouldBeFalse();
        Matches(key, "not-a-guid").ShouldBeFalse();
    }

    [Theory]
    [InlineData("1.5")]
    [InlineData("1.50")]
    [InlineData("1.500")]
    public void Decimal_key_matches_regardless_of_scale(string echoed) =>
        Matches(1.50m, echoed).ShouldBeTrue();

    [Fact]
    public void Decimal_key_matches_numeric_echoes()
    {
        Matches(1.50m, 1.5d).ShouldBeTrue();
        Matches(2.00m, 2L).ShouldBeTrue();
        Matches(2L, 2.0d).ShouldBeTrue();
        Matches(2, 2L).ShouldBeTrue();
        Matches(1.50m, 1.51d).ShouldBeFalse();
    }

    [Fact]
    public void Numeric_key_matches_a_json_number_echo()
    {
        using var doc = JsonDocument.Parse("""{"v": 1.50}""");
        Matches(1.5m, doc.RootElement.GetProperty("v")).ShouldBeTrue();
    }

    [Fact]
    public void Bool_and_text_keys_keep_their_exact_match()
    {
        Matches(true, "true").ShouldBeTrue();
        Matches(true, "false").ShouldBeFalse();
        Matches("ABC", "ABC").ShouldBeTrue();
        Matches("ABC", "abc").ShouldBeFalse();
    }
}
