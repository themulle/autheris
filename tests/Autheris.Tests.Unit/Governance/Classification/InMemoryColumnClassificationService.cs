namespace Autheris.Tests.Unit.Governance.Classification;

using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>A column as the in-memory column classification service resolves it.</summary>
internal sealed record ColumnTarget(TenantId Tenant, Guid TableId, string Dataset, string Column);

/// <summary>
/// In-memory <see cref="IColumnClassificationService"/> that applies the same precedence the SQL store applies (a write of lower rank is
/// skipped as a whole when a higher-ranked row exists for the column, removals of an automated writer touch only its own rows, an
/// unknown or missing source ranks as manual). Code rows live in the list the test shares with its classification repository fake;
/// protection is read and written through the supplied hooks.
/// </summary>
internal sealed class InMemoryColumnClassificationService : IColumnClassificationService
{
    private readonly List<ColumnClassification> _rows;
    private readonly Func<string, ColumnTarget?> _resolve;
    private readonly Func<ColumnTarget, ObjectProtection?>? _readProtection;
    private readonly Action<ColumnTarget, ObjectProtection?>? _writeProtection;

    public InMemoryColumnClassificationService(
        List<ColumnClassification> rows,
        Func<string, ColumnTarget?> resolve,
        Func<ColumnTarget, ObjectProtection?>? readProtection = null,
        Action<ColumnTarget, ObjectProtection?>? writeProtection = null)
    {
        _rows = rows;
        _resolve = resolve;
        _readProtection = readProtection;
        _writeProtection = writeProtection;
    }

    public List<(ColumnClassificationCaller Caller, string ColumnId, ColumnClassificationEdit Edit, bool DryRun, ColumnWriteOutcome Outcome)> Calls { get; } = [];

    public static Func<string, ColumnTarget?> ResolverOf(Func<IEnumerable<TableMetadata>> tables) => columnId =>
    {
        foreach (var table in tables())
        {
            var column = table.Columns.FirstOrDefault(c => c.Id.ToString() == columnId);
            if (column is not null)
            {
                var tenant = TenantId.TryParse(table.OwnerTenantId, out var owner) ? owner : new TenantId("tenant-a");
                return new ColumnTarget(tenant, table.Table.Id, table.Identifier.ToString(), column.ColumnName);
            }
        }

        return null;
    };

    public Task<DomainServiceResult<ColumnClassificationOutcome>> ApplyAsync(
        ColumnClassificationCaller caller, ColumnRef column, ColumnClassificationEdit edit, bool dryRun, CancellationToken ct = default)
    {
        var columnId = column.ColumnId ?? throw new NotSupportedException("The in-memory service resolves columns by id only.");
        var target = _resolve(columnId);
        if (target is null)
        {
            return Task.FromResult(new DomainServiceResult<ColumnClassificationOutcome>(DomainServiceStatus.NotFound, ErrorCode: ColumnClassificationService.ColumnNotFoundCode, ErrorMessage: ColumnClassificationService.ColumnNotFoundMessage));
        }

        var rank = ClassificationSource.Rank(caller.Source);
        var protection = _readProtection?.Invoke(target);
        var rows = _rows.Where(r => r.TableColumnId == columnId).ToList();

        if (rank < ClassificationSource.ManualRank &&
            (rows.Any(r => ClassificationSource.Rank(r.Source) > rank) || (protection is not null && ClassificationSource.Rank(protection.Source) > rank)))
        {
            return Done(caller, columnId, target, edit, dryRun, ColumnWriteOutcome.SkippedByPrecedence);
        }

        if (caller.Kind == ColumnWriterKind.Ingestion && edit.Protection is { } requested &&
            protection?.Class == ProtectionClass.Secret && (requested.Class is null || requested.Class < ProtectionClass.Secret))
        {
            return Task.FromResult(new DomainServiceResult<ColumnClassificationOutcome>(
                DomainServiceStatus.Invalid, ErrorCode: "PROTECTION_SECRET_LOWERING_FORBIDDEN", ErrorMessage: "An automated sync cannot lower Secret protection."));
        }

        var changed = false;
        foreach (var code in edit.RemoveCodes ?? [])
        {
            foreach (var row in rows.Where(r => string.Equals(r.Code, code, StringComparison.OrdinalIgnoreCase) &&
                                                ClassificationSource.Rank(r.Source) <= rank &&
                                                (!caller.OwnSourceRemovalsOnly || r.Source == caller.Source)).ToList())
            {
                changed = true;
                if (!dryRun)
                {
                    _rows.Remove(row);
                }
            }
        }

        foreach (var code in edit.AddCodes ?? [])
        {
            var existing = rows.FirstOrDefault(r => string.Equals(r.Code, code, StringComparison.OrdinalIgnoreCase) && ClassificationScopes.IsGlobal(r.Scope));
            if (existing is not null && (ClassificationSource.Rank(existing.Source) > rank ||
                                         (caller.OwnSourceRemovalsOnly && ClassificationSource.Rank(existing.Source) >= rank && existing.Source != caller.Source) ||
                                         existing.Source == caller.Source))
            {
                continue;
            }

            changed = true;
            if (!dryRun)
            {
                if (existing is not null)
                {
                    _rows.Remove(existing);
                }

                _rows.Add(new ColumnClassification
                {
                    Scope = caller.Scope == Application.Policy.Classification.ClassificationAdminScope.Global ? ClassificationScopes.Global : target.Tenant.Value!,
                    TableColumnId = columnId,
                    Code = code,
                    Source = caller.Source,
                    AssignedBy = caller.Actor.Value,
                    AssignedAt = DateTimeOffset.UnixEpoch
                });
            }
        }

        if (edit.Protection is { } edited)
        {
            var next = edited.Class is null && edited.MaskCategory is null ? null : new ObjectProtection(edited.Class, edited.MaskCategory, caller.Source);
            var different = edited.Class is null && edited.MaskCategory is null
                ? protection is not null
                : protection is null || protection.Class != edited.Class || protection.MaskCategory != edited.MaskCategory;
            if (different)
            {
                changed = true;
                if (!dryRun)
                {
                    _writeProtection?.Invoke(target, next);
                }
            }
        }

        return Done(caller, columnId, target, edit, dryRun, changed ? ColumnWriteOutcome.Applied : ColumnWriteOutcome.NoChange);
    }

    private Task<DomainServiceResult<ColumnClassificationOutcome>> Done(
        ColumnClassificationCaller caller, string columnId, ColumnTarget target, ColumnClassificationEdit edit, bool dryRun, ColumnWriteOutcome outcome)
    {
        Calls.Add((caller, columnId, edit, dryRun, outcome));
        return Task.FromResult(new DomainServiceResult<ColumnClassificationOutcome>(
            DomainServiceStatus.Ok,
            new ColumnClassificationOutcome(columnId, target.Dataset, target.Column, outcome, dryRun, ColumnClassificationState.Empty)));
    }
}
