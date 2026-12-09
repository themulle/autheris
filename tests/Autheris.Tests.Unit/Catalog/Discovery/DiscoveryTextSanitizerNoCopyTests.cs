namespace Autheris.Tests.Unit.Catalog.Discovery;

using Autheris.Application.Catalog.Discovery;
using Shouldly;
using Xunit;

/// <summary>Issue #1795: clean catalog text passes the sanitizer without a copy; text that needs cleaning is cleaned exactly as before.</summary>
public sealed class DiscoveryTextSanitizerNoCopyTests
{
    [Theory]
    [InlineData("Lieferbedingung des Auftrags")]
    [InlineData("Gr\u00FC\u00DFe aus K\u00F6ln \u2013 caf\u00E9")]
    public void Clean_text_is_returned_as_the_same_instance(string text)
    {
        var input = new string(text.AsSpan());

        DiscoveryTextSanitizer.SanitizeText(input).ShouldBeSameAs(input);
    }

    [Theory]
    [InlineData("multi\nline\ttext", true, "multi\nline\ttext")]
    [InlineData("multi\nline\ttext", false, "multilinetext")]
    [InlineData("zero\u200Bwidth\u0007bell", false, "zerowidthbell")]
    [InlineData("  padded  ", false, "padded")]
    [InlineData("marks x\u0301\u0301\u0301\u0301\u0301\u0301", false, "marks x\u0301\u0301\u0301\u0301")]
    public void Text_that_needs_cleaning_is_cleaned_as_before(string input, bool allowNewlinesAndTabs, string expected) =>
        DiscoveryTextSanitizer.SanitizeText(input, allowNewlinesAndTabs: allowNewlinesAndTabs).ShouldBe(expected);

    [Fact]
    public void The_rune_filter_still_removes_a_lone_surrogate_and_keeps_clean_text_as_is()
    {
        Autheris.Application.Docs.Services.UntrustedTextRunes.FilterRunes("lone \uD800 surrogate").ShouldBe("lone  surrogate");
        var clean = new string("clean \U0001F600 text".AsSpan());
        Autheris.Application.Docs.Services.UntrustedTextRunes.FilterRunes(clean).ShouldBeSameAs(clean);
    }

    [Fact]
    public void Truncation_counts_runes_and_keeps_surrogate_pairs_whole()
    {
        var input = "ab\U0001F600cd";

        DiscoveryTextSanitizer.SanitizeText(input, maxRunes: 3).ShouldBe("ab\U0001F600");
        DiscoveryTextSanitizer.SanitizeText(input, maxRunes: 5).ShouldBe(input);
        DiscoveryTextSanitizer.SanitizeText("abcdef", maxRunes: 4).ShouldBe("abcd");
    }
}
