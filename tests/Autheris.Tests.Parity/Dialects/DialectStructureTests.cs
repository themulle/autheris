using Autheris.Tests.Parity.Infrastructure;
using Shouldly;

namespace Autheris.Tests.Parity.Dialects;

/// <summary>Every test class of this project must be selected by the nightly filter (<c>Category=Parity&amp;Dialect=Container</c>); a class without the traits would run nowhere.</summary>
[Trait("Category", "Parity")]
[Trait("Dialect", "Container")]
public sealed class DialectStructureTests : ParityTestBase
{
    private static IEnumerable<Type> ContainerClasses() =>
        typeof(ParityPostgresHostFixture).Assembly.GetTypes()
            .Where(t => t.GetConstructors().Any(c => c.GetParameters().Any(p => p.ParameterType == typeof(ParityPostgresHostFixture) || p.ParameterType == typeof(ParitySqlServerHostFixture) || p.ParameterType == typeof(Products.ParityProductHostFixture))));

    private static bool HasTrait(Type type, string name, string value) =>
        type.GetCustomAttributesData().Any(d => d.AttributeType == typeof(TraitAttribute)
            && d.ConstructorArguments.Count == 2 && (string?)d.ConstructorArguments[0].Value == name && (string?)d.ConstructorArguments[1].Value == value);

    [Fact]
    public void Dialect_EveryTestClassIsSelectedByTheNightly()
    {
        var classes = typeof(ParityPostgresHostFixture).Assembly.GetTypes().Where(t => t is { IsAbstract: false, IsNested: false } && t.IsSubclassOf(typeof(ParityTestBase))).ToList();
        classes.Count.ShouldBeGreaterThan(10);
        foreach (var type in classes)
        {
            HasTrait(type, "Dialect", "Container").ShouldBeTrue(type.Name);
            HasTrait(type, "Category", "Parity").ShouldBeTrue(type.Name);
        }
    }

    [Fact]
    public void Dialect_SqlServerIsRegisteredPendingForEveryPairwiseCase()
    {
        var cases = Pairwise.PairwiseModel.Cases().Where(c => c.Dialect == Pairwise.PairwiseModel.SqlServer).ToList();
        cases.Count.ShouldBe(Pairwise.PairwiseModel.Cases().Count(c => c.Dialect == Pairwise.PairwiseModel.Postgres));
        DialectPairwiseTests.ContainerCases().Count(r => ((string)r[1]).EndsWith("_sqlserver", StringComparison.Ordinal)).ShouldBe(cases.Count * 2);
    }

    [Fact]
    public void Dialect_TimeBucketCellsCoverSqlServerAndPostgres()
    {
        var cellIds = TimeBucketCells.All.Select(c => c.Id).ToList();
        cellIds.ShouldBe(["tb_week_sale_date", "tb_quarter_sale_date", "tb_isoweek_year_boundary_utc", "tb_isoweek_year_boundary_berlin", "tb_month_year_boundary_berlin", "tb_isoweek_zone_shift_new_york", "tb_hour_sold_at"]);
        cellIds.Distinct().Count().ShouldBe(cellIds.Count);
        TimeBucketCells.All.Single(c => c.Id == "tb_week_sale_date").Expected.Sum(r => (int)r[1]!).ShouldBe(Seed.ParitySeed.Sales.Count);
        TimeBucketCells.All.Single(c => c.Id == "tb_quarter_sale_date").Expected.Sum(r => (int)r[1]!).ShouldBe(Seed.ParitySeed.Sales.Count);
        foreach (var type in new[] { typeof(DialectTimeBucketSqlServerTests), typeof(DialectTimeBucketPostgresTests) })
        {
            HasTrait(type, "Dialect", "Container").ShouldBeTrue(type.Name);
            HasTrait(type, "Category", "Parity").ShouldBeTrue(type.Name);
        }

        ContainerClasses().ShouldContain(typeof(DialectTimeBucketSqlServerTests));
        ContainerClasses().ShouldContain(typeof(DialectTimeBucketPostgresTests));
    }
}
