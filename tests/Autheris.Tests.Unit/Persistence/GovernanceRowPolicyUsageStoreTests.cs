using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

[Trait("Category", "Security")]
public sealed class GovernanceRowPolicyUsageStoreTests
{
    [Theory]
    [InlineData("region_policy", "%region\\_policy%")]
    [InlineData("a%b[c]", "%a\\%b\\[c]%")]
    [InlineData("back\\slash", "%back\\\\slash%")]
    public void LikePattern_EscapesWildcardsOfTheName(string name, string expected) =>
        GovernanceRowPolicyUsageStore.LikePattern(name).ShouldBe(expected);

    [Fact]
    public void NamesPolicy_MatchesTheParsedEntryNameExactly()
    {
        const string json = "[{\"PolicyName\":\"region_policy\",\"Parameters\":{}}]";
        GovernanceRowPolicyUsageStore.NamesPolicy(json, "region_policy").ShouldBeTrue();
        GovernanceRowPolicyUsageStore.NamesPolicy(json, "region").ShouldBeFalse();
        GovernanceRowPolicyUsageStore.NamesPolicy(json, "REGION_POLICY").ShouldBeFalse();
    }

    [Fact]
    public void NamesPolicy_TreatsAnUnreadableDocumentAsAUse()
    {
        GovernanceRowPolicyUsageStore.NamesPolicy("not json", "region_policy").ShouldBeTrue();
        GovernanceRowPolicyUsageStore.NamesPolicy(null, "region_policy").ShouldBeFalse();
    }
}
