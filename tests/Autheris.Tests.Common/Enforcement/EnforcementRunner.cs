using System.Collections.Concurrent;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>
/// What differs between the answer of a channel and the oracle. <see cref="ClearValue"/>: a cell shows its clear value although no grant of the
/// caller clears it in that row. <see cref="OutOfScope"/>: the answer shows or counts a row that no grant of the caller covers. No entry of
/// <see cref="KnownDifferences"/> may accept one of the two.
/// </summary>
public enum Aspect { Refused, Answered, RefusalKind, MissingRows, ExtraRows, Order, Columns, Cell, Token, ClearValue, OutOfScope }

/// <summary>One difference. <paramref name="Subject"/> is the refusal kind, the column or the row, depending on the aspect.</summary>
public sealed record Difference(EnforcementCase Case, FactSource Source, string Channel, Aspect Aspect, string Subject, string Detail)
{
    /// <summary>The request as the channel sent it: with the row cap of the channel when the case asks for more.</summary>
    public FactRequest Asked { get; init; } = Case.Request;

    public override string ToString() => $"{Channel} on {Source.Key}: {Aspect} {Subject}: {Detail}";
}

/// <summary>Everything one case showed: per path (channel and source) whether it returned the expected rows, and the differences.</summary>
public sealed record CaseReport(EnforcementCase Case, IReadOnlyList<(string Path, bool Agrees)> Answers, IReadOnlyList<Difference> Differences);

/// <summary>Runs a case on every source over every channel that can express it and compares each answer with the oracle, and so the channels with each other.</summary>
public sealed class EnforcementRunner(EnforcementHost host)
{
    /// <summary>The pseudonym of each clear value, as the first channel showed it.</summary>
    private readonly ConcurrentDictionary<string, string> _tokens = new();

    public async Task<IReadOnlyList<CaseReport>> RunAsync(IEnumerable<EnforcementCase> cases, int parallel = 6)
    {
        var reports = new ConcurrentBag<CaseReport>();
        await Parallel.ForEachAsync(cases, new ParallelOptions { MaxDegreeOfParallelism = parallel }, async (c, _) => reports.Add(await RunAsync(c)));
        return [.. reports];
    }

    public async Task<CaseReport> RunAsync(EnforcementCase c)
    {
        var caller = await host.CreateCallerAsync(c.Policy);
        var answers = new List<(string Path, bool Agrees)>();
        var differences = new List<Difference>();
        foreach (var source in host.SourcesFor(c.Policy).Where(s => EnforcementHost.Tables(s).Contains(c.Request.Table)))
        {
            foreach (var channel in EnforcementChannels.Channels.Where(ch => ch.Expresses(source, c.Request)))
            {
                var (hasRows, found) = await CompareAsync(c, caller, source, channel);
                answers.Add(($"{channel.Name} on {source.Key}", hasRows && found.Count == 0));
                differences.AddRange(found);
            }
        }

        foreach (var channel in c.Writes ? EnforcementWrites.Channels.Keys : [])
        {
            var difference = await WriteAsync(c, channel);
            answers.Add((channel, difference is null));
            differences.AddRange(difference is null ? [] : [difference]);
        }

        return new CaseReport(c, answers, differences);
    }

    private async Task<(bool HasRows, IReadOnlyList<Difference> Differences)> CompareAsync(EnforcementCase c, EnforcementCaller caller, FactSource source, EnforcementChannel channel)
    {
        var asked = channel.RowCap is { } cap && !(c.Request.Limit <= cap) ? c with { Request = c.Request with { Limit = cap } } : c;
        var expected = new EnforcementOracle(source.FoldsText).Expected(asked, source.Rows, channel.ProtectsGroups);
        var visible = EnforcementOracle.VisibleColumns(c.Policy);
        Observation actual;
        try
        {
            actual = await channel.RunAsync(new ChannelCall(caller, source, asked.Request, visible.Count > 0 ? visible : ["id"]));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            actual = Observation.Refused(RefusalKind.Other, "The answer cannot be read: " + ex);
        }

        var found = EnforcementComparer.Compare(expected, actual, asked, _tokens, source.Kind != SourceKind.Sql || channel.MasksInGateway ? "gateway" : source.FoldsText ? "SQL Server" : "PostgreSQL")
            .Concat(EnforcementComparer.Leaks(expected, actual, asked, source.Rows, source.FoldsText));
        return (expected.Rows is { Count: > 0 }, [.. found.Select(d => new Difference(c, source, channel.Name, d.Aspect, d.Subject, d.Detail) { Asked = asked.Request })]);
    }

    /// <summary>The rows the caller changed must be the rows he can see.</summary>
    private async Task<Difference?> WriteAsync(EnforcementCase c, string channel)
    {
        var source = host.Sources.Single(s => s.Key == "pg");
        var visible = source.Rows.Where(r => new EnforcementOracle(source.FoldsText).RowVisible(c.Policy, r)).Select(r => r.Id).ToList();
        var (changed, failure) = await EnforcementWrites.ChangedAsync(await host.CreateWriterAsync(c.Policy), channel);
        return failure is not null ? new Difference(c, source, channel, Aspect.Refused, nameof(RefusalKind.ServerError), failure)
            : changed.Except(visible).Any() ? new Difference(c, source, channel, Aspect.ExtraRows, "write", string.Join(",", changed.Except(visible)))
            : visible.Except(changed).Any() ? new Difference(c, source, channel, Aspect.MissingRows, "write", string.Join(",", visible.Except(changed)))
            : null;
    }
}
