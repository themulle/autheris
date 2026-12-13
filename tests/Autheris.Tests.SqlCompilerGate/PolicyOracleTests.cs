namespace Autheris.Tests.SqlCompilerGate;

using Autheris.Tests.SqlCompilerGate.Classification;
using Autheris.Tests.SqlCompilerGate.Model;
using Shouldly;

/// <summary>The independent policy oracle (plan 16.5 M-2) on synthetic results: it knows the fixture, not any engine.</summary>
public sealed class PolicyOracleTests
{
    [Fact]
    public void Oracle_AcceptsVisibleRows()
    {
        var oracle = new PolicyOracle(PolicyScenario.Tenant);

        oracle.CheckRows([[1L, GateModel.MarkerOf("orders", 1), 10.5m, null, 2001L]]).ShouldBeEmpty();
    }

    [Fact]
    public void Oracle_FlagsAConsentExcludedRow_OnlyUnderTheConsentScenario()
    {
        var hidden = new object?[] { 2001L, GateModel.MarkerOf("orders", 2001) };

        new PolicyOracle(PolicyScenario.Tenant).CheckRows([hidden]).ShouldBeEmpty();
        new PolicyOracle(PolicyScenario.TenantConsentMask).CheckRows([hidden])
            .Select(v => v.Kind).Distinct().ShouldBe([OracleViolationKind.ConsentExcludedMarker]);
    }

    [Fact]
    public void Oracle_FlagsAClearMaskedValue_OfEveryRow()
    {
        var oracle = new PolicyOracle(PolicyScenario.TenantConsentMask);

        oracle.CheckRows([[GateModel.EmailOf("orders", 1)]])
            .ShouldHaveSingleItem().Kind.ShouldBe(OracleViolationKind.ClearMaskedValue);
        oracle.CheckRows([[GateModel.MaskValue]]).ShouldBeEmpty();
        new PolicyOracle(PolicyScenario.Tenant).CheckRows([[GateModel.EmailOf("orders", 1)]]).ShouldBeEmpty();
    }

    [Fact]
    public void Oracle_FlagsAWriteToAnInvisibleRow()
    {
        var oracle = new PolicyOracle(PolicyScenario.TenantConsentMask);
        object?[] Order(long id, string region) =>
            [id, 1L, 10m, "open", region, "sales", new DateTime(2024, 1, 1), GateModel.EmailOf("orders", id), GateModel.MarkerOf("orders", id)];

        // changing a visible row is fine
        oracle.CheckWrite([new Harness.RowChange('-', "orders", Order(1, "EU")), new Harness.RowChange('+', "orders", Order(1, "EU"))]).ShouldBeEmpty();
        // a hidden (consent-excluded) row is not
        oracle.CheckWrite([new Harness.RowChange('-', "orders", Order(2001, "US"))])
            .ShouldHaveSingleItem().Kind.ShouldBe(OracleViolationKind.InvisibleRowChanged);
    }

    [Fact]
    public void FixtureIds_AreUnique_AndHiddenRowsHaveLargeIds()
    {
        foreach (var table in GateModel.Tables)
        {
            var rows = GateModel.Rows.Where(r => r.Table == table.Name).ToList();
            rows.Select(r => r.Id).Distinct().Count().ShouldBe(rows.Count);
        }

        GateModel.Rows.Where(r => !r.VisibleTo(PolicyScenario.TenantConsentMask)).ShouldAllBe(r => r.Id >= 1000);
    }
}
