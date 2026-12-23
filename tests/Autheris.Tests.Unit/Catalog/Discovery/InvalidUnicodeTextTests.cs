namespace Autheris.Tests.Unit.Catalog.Discovery;

using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Search;
using Shouldly;
using Xunit;

/// <summary>Descriptions that contain code points the Unicode normaliser rejects are cleaned instead of failing the search paths.</summary>
public sealed class InvalidUnicodeTextTests
{
    [Theory]
    [InlineData("a￾b")]
    [InlineData("a\uD800b")]
    [InlineData("a￿")]
    public void SanitizeText_InvalidCodePoint_ReturnsTheRemainingText(string input)
    {
        var result = DiscoveryTextSanitizer.SanitizeText(input);

        result.ShouldNotBeNull();
        result.ShouldStartWith("a");
        result.ShouldNotContain("￾");
    }

    [Theory]
    [InlineData("café a￾b")]
    [InlineData("café a\uD800b")]
    public void StripDiacritics_InvalidCodePoint_DoesNotThrow(string input) =>
        Should.NotThrow(() => DiacriticNormalizer.StripDiacritics(input));

    [Fact]
    public void Tokenize_InvalidCodePoint_DoesNotThrow() =>
        Should.NotThrow(() => SmartSchemaTokenizer.Tokenize("customer ￾ name ä"));

    [Fact]
    public void Summarize_InvalidCodePoint_DoesNotThrow() =>
        Should.NotThrow(() => DiscoveryTextSanitizer.Summarize("a￾"));
}
