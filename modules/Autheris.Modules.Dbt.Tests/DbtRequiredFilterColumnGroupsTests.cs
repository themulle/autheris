namespace Autheris.Modules.Dbt.Tests;

using System.Collections.Generic;
using Shouldly;
using Xunit;

public sealed class DbtRequiredFilterColumnGroupsTests
{
    private static IReadOnlyDictionary<string, string> Meta(string value) =>
        new Dictionary<string, string> { ["required_filter_column_groups"] = value };

    [Fact]
    public void A_flat_list_is_one_group()
    {
        var groups = DbtSourceMetaMerger.ParseMetaRequiredFilterColumnGroups(Meta("[\"region\", \"tenant\"]"));

        groups.ShouldNotBeNull();
        groups.Value.Length.ShouldBe(1);
        groups.Value[0].ToArray().ShouldBe(new[] { "region", "tenant" });
    }

    [Fact]
    public void A_comma_list_is_one_group_and_nested_groups_stay_as_given()
    {
        DbtSourceMetaMerger.ParseMetaRequiredFilterColumnGroups(Meta("region, tenant"))!.Value[0].ToArray().ShouldBe(new[] { "region", "tenant" });
        var nested = DbtSourceMetaMerger.ParseMetaRequiredFilterColumnGroups(Meta("[[\"a\"],[\"b\",\"c\"]]"));
        nested!.Value.Length.ShouldBe(2);
    }

    [Fact]
    public void Malformed_json_is_reported_and_not_read_as_no_requirement_silently()
    {
        DbtSourceMetaMerger.IsMalformedRequiredFilterColumnGroups(Meta("[[\"a\"")).ShouldBeTrue();
        DbtSourceMetaMerger.IsMalformedRequiredFilterColumnGroups(Meta("{\"a\":1}")).ShouldBeTrue();
        DbtSourceMetaMerger.IsMalformedRequiredFilterColumnGroups(Meta("[[\"a\"]]")).ShouldBeFalse();
        DbtSourceMetaMerger.ParseMetaRequiredFilterColumnGroups(Meta("[[\"a\"")).ShouldNotBeNull().IsEmpty.ShouldBeTrue();
    }
}
