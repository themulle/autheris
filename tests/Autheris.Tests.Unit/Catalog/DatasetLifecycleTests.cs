namespace Autheris.Tests.Unit.Catalog;

using Autheris.Application.Governance.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class DatasetLifecycleTests
{
    [Theory]
    [InlineData("active", true, null)]
    [InlineData("deprecated", true, "deprecated")]
    [InlineData("quarantined", false, "quarantined")]
    [InlineData("inactive", false, "inactive")]
    public void Apply_ThenResolve_RoundTrips(string state, bool isActive, string? marker)
    {
        var table = DatasetLifecycle.Apply(new Table { IsActive = true }, state);

        table.IsActive.ShouldBe(isActive);
        (table.SourceMeta?.GetValueOrDefault(DatasetLifecycle.StateSourceMetaKey)).ShouldBe(marker);
        DatasetLifecycle.Resolve(table).ShouldBe(state);
    }

    [Fact]
    public void Apply_Active_RemovesTheMarker_AndKeepsOtherSourceMeta()
    {
        var table = new Table { IsActive = true, SourceMeta = new Dictionary<string, string> { [DatasetLifecycle.StateSourceMetaKey] = "deprecated", ["keep"] = "1" } };

        var result = DatasetLifecycle.Apply(table, "active");

        var meta = result.SourceMeta.ShouldNotBeNull();
        meta.ShouldNotContainKey(DatasetLifecycle.StateSourceMetaKey);
        meta["keep"].ShouldBe("1");
    }

    [Fact]
    public void Resolve_IgnoresAMarkerThatContradictsTheActiveFlag()
    {
        var table = new Table { IsActive = true, SourceMeta = new Dictionary<string, string> { [DatasetLifecycle.StateSourceMetaKey] = "quarantined" } };

        DatasetLifecycle.Resolve(table).ShouldBe("active");
    }

    [Theory]
    [InlineData(" Deprecated ", true, "deprecated")]
    [InlineData("QUARANTINED", true, "quarantined")]
    [InlineData("bogus", false, "")]
    [InlineData("", false, "")]
    [InlineData(null, false, "")]
    public void TryNormalize_UsesTheClosedSet(string? value, bool ok, string expected)
    {
        DatasetLifecycle.TryNormalize(value, out var state).ShouldBe(ok);
        state.ShouldBe(expected);
    }
}
