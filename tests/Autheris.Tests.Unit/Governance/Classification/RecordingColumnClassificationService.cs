namespace Autheris.Tests.Unit.Governance.Classification;

using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;

/// <summary>Records every column classification call; answers Applied unless <see cref="Respond"/> says otherwise.</summary>
internal sealed class RecordingColumnClassificationService : IColumnClassificationService
{
    public List<(ColumnClassificationCaller Caller, ColumnRef Column, ColumnClassificationEdit Edit, bool DryRun)> Calls { get; } = [];

    public Func<ColumnClassificationCaller, ColumnRef, ColumnClassificationEdit, DomainServiceResult<ColumnClassificationOutcome>>? Respond { get; set; }

    public Task<DomainServiceResult<ColumnClassificationOutcome>> ApplyAsync(
        ColumnClassificationCaller caller, ColumnRef column, ColumnClassificationEdit edit, bool dryRun, CancellationToken ct = default)
    {
        Calls.Add((caller, column, edit, dryRun));
        return Task.FromResult(Respond?.Invoke(caller, column, edit) ?? Applied(column));
    }

    public static DomainServiceResult<ColumnClassificationOutcome> Applied(ColumnRef column) => Outcome(column, ColumnWriteOutcome.Applied);

    public static DomainServiceResult<ColumnClassificationOutcome> Outcome(ColumnRef column, ColumnWriteOutcome outcome) =>
        new(DomainServiceStatus.Ok, new ColumnClassificationOutcome(column.ColumnId ?? column.Column ?? string.Empty, column.DatasetId ?? string.Empty, column.Column ?? string.Empty, outcome, false, ColumnClassificationState.Empty));
}
