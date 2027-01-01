namespace Autheris.Modules.Dbt;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Domain.Model;

/// <summary>For an ingestion service that is built without a probe: no source can be asked, so no column is added and none is taken as known.</summary>
internal sealed class NoSourceColumnProbe : ISourceColumnProbe
{
    public static ISourceColumnProbe Instance { get; } = new NoSourceColumnProbe();

    public Task<SourceColumnProbeResult> ProbeAsync(TableMetadata table, IReadOnlyCollection<string> columns, SourceColumnProbeRun run, bool evenIfGranted = false, CancellationToken ct = default) =>
        Task.FromResult(SourceColumnProbeResult.None(SourceColumnProbeStatus.Unavailable));
}
