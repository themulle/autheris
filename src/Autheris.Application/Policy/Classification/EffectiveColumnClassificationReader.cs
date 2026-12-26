namespace Autheris.Application.Policy.Classification;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The service that answers "which classifications apply to the columns of this table" (global plus local scope) for security decisions
/// outside the policy resolver. See <see cref="EffectiveColumnClassifications"/>.
/// </summary>
public sealed class EffectiveColumnClassificationReader(IClassificationRepository repository)
{
    public ValueTask<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>> ReadAsync(TableMetadata metadata, CancellationToken ct = default) =>
        EffectiveColumnClassifications.ReadAsync(repository, metadata, ct);

    /// <summary>The same for several tables with one read of the stored rows; one entry per table, in the order of <paramref name="tables"/>.</summary>
    public ValueTask<IReadOnlyList<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>>> ReadAsync(IReadOnlyList<TableMetadata> tables, CancellationToken ct = default) =>
        EffectiveColumnClassifications.ReadAsync(repository, tables, ct);
}
