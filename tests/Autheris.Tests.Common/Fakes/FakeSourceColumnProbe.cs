using Autheris.Application.DataSources;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Fakes;

/// <summary>A source that answers with a fixed set of columns (or not at all) and records what it was asked.</summary>
public sealed class FakeSourceColumnProbe(SourceColumnProbeStatus status, params string[] known) : ISourceColumnProbe
{
    /// <summary>A source nobody can reach.</summary>
    public static ISourceColumnProbe Unavailable { get; } = new FakeSourceColumnProbe(SourceColumnProbeStatus.Unavailable);

    public static FakeSourceColumnProbe Knowing(params string[] known) => new(SourceColumnProbeStatus.Answered, known);

    public List<IReadOnlyCollection<string>> Questions { get; } = [];

    public Task<SourceColumnProbeResult> ProbeAsync(TableMetadata table, IReadOnlyCollection<string> columns, SourceColumnProbeRun run, bool evenIfGranted = false, CancellationToken ct = default)
    {
        Questions.Add(columns);
        if (status == SourceColumnProbeStatus.GrantedInUnityCatalog && !evenIfGranted)
        {
            return Task.FromResult(SourceColumnProbeResult.None(status));
        }

        return Task.FromResult(new SourceColumnProbeResult(
            evenIfGranted ? SourceColumnProbeStatus.Answered : status, columns.Where(c => known.Contains(c, StringComparer.Ordinal)).ToHashSet(StringComparer.OrdinalIgnoreCase)));
    }
}
