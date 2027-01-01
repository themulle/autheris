namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Domain.Model;

/// <summary>
/// What the source said about the new columns of one table. A table that Autheris has granted in Unity Catalog takes only the columns that
/// somebody declares protected: the grant shows the whole table, so it has to end for them, as it does for a protected column the catalog knows.
/// </summary>
internal sealed class DbtColumnAnswers
{
    private readonly SourceColumnProbeResult _answer;
    private readonly SourceColumnProbeResult? _protectedAnswer;
    private readonly HashSet<string> _protected;

    private DbtColumnAnswers(SourceColumnProbeResult answer, SourceColumnProbeResult? protectedAnswer, HashSet<string> protectedNames) =>
        (_answer, _protectedAnswer, _protected) = (answer, protectedAnswer, protectedNames);

    public bool IsGranted => _answer.Status == SourceColumnProbeStatus.GrantedInUnityCatalog;

    public SourceColumnProbeResult For(string column) => _protectedAnswer is not null && _protected.Contains(column) ? _protectedAnswer : _answer;

    public static async Task<DbtColumnAnswers> AskAsync(
        ISourceColumnProbe probe, TableMetadata table, IReadOnlyCollection<string> columns, Func<string, bool> isProtected, SourceColumnProbeRun run, CancellationToken ct)
    {
        var answer = await probe.ProbeAsync(table, columns, run, ct: ct).ConfigureAwait(false);
        HashSet<string> protectedNames = answer.Status == SourceColumnProbeStatus.GrantedInUnityCatalog
            ? columns.Where(isProtected).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : [];
        var protectedAnswer = protectedNames.Count == 0
            ? null
            : await probe.ProbeAsync(table, protectedNames, run, evenIfGranted: true, ct).ConfigureAwait(false);
        return new DbtColumnAnswers(answer, protectedAnswer, protectedNames);
    }
}
