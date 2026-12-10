using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Lineage;

/// <summary>Issue #1774 / #1785: the lineage persistence adapter validates a whole tenant group before any write and maps node types explicitly.</summary>
[Trait("Category", "Security")]
public sealed class LineageGraphRepositoryValidationTests
{
    private static LineageNode Node(string id, string? tenant = "tenant-a", string? name = null, string? team = null, string? email = null) =>
        new(id, name ?? id, LineageNodeType.Table, [], team, email, tenant);

    [Theory]
    [InlineData(null, "")]
    [InlineData("  ", "")]
    [InlineData("Tenant-A", "tenant-a")]
    public void GroupKey_IsTheLowerCasedTenant_OrEmptyForUntenantedNodes(string? tenant, string expected) =>
        LineageGraphRepository.KeyOf(tenant).ShouldBe(expected);

    [Fact]
    public void NodeTypes_RoundTripThroughTheStoredVocabulary()
    {
        foreach (var type in Enum.GetValues<LineageNodeType>())
        {
            var stored = LineageGraphRepository.ToStored(type);
            stored.ShouldMatch("^[A-Z_]+$");
            LineageGraphRepository.FromStored(stored).ShouldBe(type);
        }

        Should.Throw<InvalidOperationException>(() => LineageGraphRepository.FromStored("Table"));
        Should.Throw<ArgumentOutOfRangeException>(() => LineageGraphRepository.ToStored((LineageNodeType)99));
    }

    [Fact]
    public void ValidGroup_Passes() =>
        Should.NotThrow(() => LineageGraphRepository.Validate("tenant-a", [Node("a"), Node("b", tenant: "TENANT-A", team: "t", email: "e@example.org")]));

    public static TheoryData<LineageNode> InvalidNodes() => new()
    {
        Node(new string('x', LineageGraphRepository.MaxNodeIdLength + 1)),
        Node("a", name: new string('n', LineageGraphRepository.MaxNameLength + 1)),
        Node("a", team: new string('t', LineageGraphRepository.MaxOwnerTeamLength + 1)),
        Node("a", email: new string('e', LineageGraphRepository.MaxOwnerEmailLength + 1)),
        Node(string.Empty),
        Node("a", name: string.Empty),
        Node("a", tenant: "tenant-b"),
        Node("a", tenant: null)
    };

    [Theory]
    [MemberData(nameof(InvalidNodes))]
    public void InvalidOrForeignNode_RejectsTheWholeGroup(LineageNode invalid) =>
        Should.Throw<ArgumentException>(() => LineageGraphRepository.Validate("tenant-a", [Node("ok"), invalid]));

    [Fact]
    public void DuplicateIdOrOversizedTenant_IsRejected()
    {
        Should.Throw<ArgumentException>(() => LineageGraphRepository.Validate("tenant-a", [Node("a"), Node("a")]));
        var longTenant = new string('t', LineageGraphRepository.MaxTenantLength + 1);
        Should.Throw<ArgumentException>(() => LineageGraphRepository.Validate(LineageGraphRepository.KeyOf(longTenant), [Node("a", tenant: longTenant)]));
    }
}
