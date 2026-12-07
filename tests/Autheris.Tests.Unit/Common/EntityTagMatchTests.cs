namespace Autheris.Tests.Unit.Common;

using Autheris.Application.Common;
using Shouldly;
using Xunit;

public sealed class EntityTagMatchTests
{
    [Fact]
    public void Absent_list_always_matches() => EntityTagMatch.Matches(null, "abc").ShouldBeTrue();

    [Fact]
    public void Absent_list_matches_a_missing_resource() => EntityTagMatch.Matches(null, null).ShouldBeTrue();

    [Fact]
    public void Star_matches_only_an_existing_resource()
    {
        EntityTagMatch.Matches(["*"], "abc").ShouldBeTrue();
        EntityTagMatch.Matches(["*"], null).ShouldBeFalse();
    }

    [Fact]
    public void List_matches_when_any_entry_matches()
    {
        EntityTagMatch.Matches(["x", "abc", "y"], "abc").ShouldBeTrue();
        EntityTagMatch.Matches(["x", "y"], "abc").ShouldBeFalse();
    }

    [Fact]
    public void Missing_resource_never_matches_a_tag() => EntityTagMatch.Matches(["abc"], null).ShouldBeFalse();

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("ABC", "abc")]
    [InlineData("abc", "ABC")]
    [InlineData("abc ", "abc")]
    [InlineData("ab", "abc")]
    public void Comparison_is_ordinal_and_case_sensitive(string expected, string current) =>
        EntityTagMatch.Matches([expected], current).ShouldBeFalse();
}
