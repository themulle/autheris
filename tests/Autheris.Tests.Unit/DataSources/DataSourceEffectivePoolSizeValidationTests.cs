namespace Autheris.Tests.Unit.DataSources;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.DataSources;
using Autheris.Domain.Options.DataSources;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1815: a source profile inherits the pool sizes it does not set from <c>Defaults</c>. Startup fails closed when the merged pair has
/// a minimum above the maximum (every open of that source would fail).
/// </summary>
public sealed class DataSourceEffectivePoolSizeValidationTests
{
    private static DataSourceConfigurationOptions Options(DataSourceProfileOptions defaults, DataSourceProfileOptions sales) => new()
    {
        Defaults = defaults,
        Profiles = new Dictionary<string, DataSourceProfileOptions>(StringComparer.OrdinalIgnoreCase) { ["sales"] = sales }
    };

    [Fact]
    [Trait("Category", "Security")]
    public void Source_minimum_above_the_inherited_maximum_fails_startup()
    {
        var result = new DataSourceOptionsValidator().Validate(null, Options(new() { MaxPoolSize = 10 }, new() { MinPoolSize = 20 }));

        result.Failed.ShouldBeTrue();
        result.Failures.ShouldHaveSingleItem().ShouldBe(
            "sales: the effective MinPoolSize (20, from sales) exceeds the effective MaxPoolSize (10, from Defaults); set both on the profile or align Defaults.");
    }

    [Fact]
    public void Inherited_minimum_above_the_source_maximum_fails_startup()
    {
        var result = new DataSourceOptionsValidator().Validate(null, Options(new() { MinPoolSize = 20 }, new() { MaxPoolSize = 10 }));

        result.Failed.ShouldBeTrue();
        result.Failures.ShouldHaveSingleItem().ShouldContain("MinPoolSize (20, from Defaults) exceeds the effective MaxPoolSize (10, from sales)");
    }

    [Fact]
    public void Consistent_merged_sizes_and_a_profile_that_sets_both_pass()
    {
        new DataSourceOptionsValidator().Validate(null, Options(new() { MinPoolSize = 5, MaxPoolSize = 50 }, new() { MinPoolSize = 20 })).Succeeded.ShouldBeTrue();
        new DataSourceOptionsValidator().Validate(null, Options(new() { MaxPoolSize = 10 }, new() { MinPoolSize = 20, MaxPoolSize = 40 })).Succeeded.ShouldBeTrue();
    }

    [Fact]
    public void Conflict_within_one_profile_is_reported_once()
    {
        var result = new DataSourceOptionsValidator().Validate(null, Options(new(), new() { MinPoolSize = 20, MaxPoolSize = 10 }));

        result.Failures!.Count(f => f.Contains("MinPoolSize", StringComparison.Ordinal)).ShouldBe(1);
    }
}
