namespace Autheris.Tests.Common.Fakes;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options.DataSources;

/// <summary>A metered REST request around a test: it tells which tables were counted as read by their protection class.</summary>
public sealed class ClassReadProbe : IDisposable
{
    private readonly UsageRequestScope _scope;
    private UsageGenerationSnapshot? _usage;

    /// <param name="failing">Every count of the usage accounting fails.</param>
    public ClassReadProbe(bool failing = false)
    {
        Aggregator = new UsageAggregator(timeProvider: failing ? new BrokenClock() : TimeProvider.System);
        _scope = UsageRequestScope.Begin(new UsageIdentity(new Sid("S-1-5-21-PROBE"), new HashSet<Sid>()), DataSourceTransportFlags.Rest, aggregator: Aggregator);
    }

    /// <summary>The grants of a read that only the class PUBLIC allows, as the decision point returns them.</summary>
    public static IReadOnlyList<DecisionGrantRef> Mark { get; } = [new("CLASS:PUBLIC:NO_GROUP", GrantSourceKind.ProtectionClass, DateTimeOffset.MinValue)];

    public UsageAggregator Aggregator { get; }

    public UsageGenerationSnapshot Usage => _usage ??= Aggregator.Swap();

    /// <summary>Every counted read as <c>table reference=count</c>.</summary>
    public string[] Counted => [.. Usage.GrantSeries.Where(static s => s.Key.GrantId.StartsWith("CLASS:", StringComparison.Ordinal))
        .Select(static s => $"{s.Key.TableId} {s.Key.GrantId}={s.Value.Accesses}").Order(StringComparer.Ordinal)];

    public void Dispose() => _scope.Dispose();

    private sealed class BrokenClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => throw new InvalidOperationException("The clock is broken.");
    }
}
