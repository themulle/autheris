namespace Autheris.Tests.Unit.Hosting;

using System;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Api.Configuration;
using Shouldly;
using Xunit;

/// <summary>
/// The removed-key patterns of <see cref="UnknownGatewayKeyGuard"/> run on every start-up over every configuration key. They must match in
/// linear time so a CPU-starved host (e.g. a loaded CI runner) cannot fail start-up with a regex timeout (#2014).
/// </summary>
public sealed class UnknownGatewayKeyGuardPatternTests
{
    [Fact]
    public void RemovedTenancyKeyPatterns_AreNonBacktracking_WithAGenerousTimeout()
    {
        var patterns = UnknownGatewayKeyGuard.RemovedTenancyKeyPatterns.ToList();

        patterns.ShouldNotBeEmpty();
        patterns.ShouldAllBe(p => p.Options.HasFlag(RegexOptions.NonBacktracking));
        patterns.ShouldAllBe(p => p.MatchTimeout >= TimeSpan.FromSeconds(1));
    }
}
