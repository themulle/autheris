using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Policy.WriteGrants;

/// <summary>A table that a row policy (virtual filter) reads is not writable: the index is built from the virtual filter snapshot.</summary>
[Trait("Category", "Security")]
public sealed class RowPolicyDependencyIndexSecurityTests
{
    private static readonly TableIdentifier RegionMap = new("lwetem_prod", "hr", "user_region_map");
    private static readonly TableIdentifier Orders = new("lwetem_prod", "sales", "orders");

    private sealed class Provider(params VirtualFilter[] filters) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) =>
            ValueTask.FromResult(new VirtualFilterSnapshot(1, filters, []));

        public void Invalidate()
        {
        }
    }

    private static VirtualFilter Structured(string name, FilterApprovalStatus status = FilterApprovalStatus.Active) => new()
    {
        Name = name,
        Source = "lwetem_prod",
        KeyColumns = ["m.user_id"],
        Status = status,
        Structured = new StructuredFilterDefinition
        {
            From = RegionMap,
            FromAlias = "m",
            Where = [new FilterCondition("m.region", FilterConditionOperator.IsNull)]
        }
    };

    [Fact]
    public async Task StructuredFilter_MakesItsTablesDependencies()
    {
        var index = new VirtualFilterRowPolicyDependencyIndex(new Provider(Structured("region_policy")));

        (await index.IsPolicyDependencyAsync(RegionMap)).ShouldBeTrue();
        (await index.IsPolicyDependencyAsync(Orders)).ShouldBeFalse();
    }

    [Fact]
    public async Task SqlFilter_MakesItsReferencedTablesDependencies()
    {
        var sqlFilter = new VirtualFilter
        {
            Name = "sql_policy",
            Source = "lwetem_prod",
            Sql = "from hr.user_region_map m where m.user_id = target.user_id"
        };
        var index = new VirtualFilterRowPolicyDependencyIndex(new Provider(sqlFilter));

        (await index.IsPolicyDependencyAsync(RegionMap)).ShouldBeTrue();
        (await index.IsPolicyDependencyAsync(Orders)).ShouldBeFalse();
    }

    [Fact]
    public async Task InactiveFilter_IsIgnored()
    {
        var index = new VirtualFilterRowPolicyDependencyIndex(new Provider(Structured("old_policy", FilterApprovalStatus.Rejected)));

        (await index.IsPolicyDependencyAsync(RegionMap)).ShouldBeFalse();
    }

    [Fact]
    public async Task FilterThatCannotBeAnalysed_CountsAsReadingEveryTable()
    {
        var broken = new VirtualFilter { Name = "broken_policy", Source = "lwetem_prod", Sql = "this is not sql at all (" };
        var index = new VirtualFilterRowPolicyDependencyIndex(new Provider(broken));

        (await index.IsPolicyDependencyAsync(Orders)).ShouldBeTrue();
    }

    [Fact]
    public void WriteGrantEvaluator_RequiresTheDependencyIndex()
    {
        Should.Throw<ArgumentNullException>(() => new WriteGrantEvaluator(new InMemoryConsentRepository(), null!));
    }
}
