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

    /// <summary>The one column policy that the decision point uses: classifications, mask overrides and masking rules of the global and the local scope.</summary>
    public ValueTask<EffectiveColumnPolicy> ReadPolicyAsync(TableMetadata metadata, CancellationToken ct = default) =>
        EffectiveColumnClassifications.ResolvePolicyAsync(repository, metadata, null, System.TimeProvider.System, ct);

    /// <summary>The same for several tables with one read of the classifications and one of the overrides; one entry per table, in the order of <paramref name="tables"/>.</summary>
    public ValueTask<IReadOnlyList<EffectiveColumnPolicy>> ReadPoliciesAsync(IReadOnlyList<TableMetadata> tables, CancellationToken ct = default) =>
        EffectiveColumnClassifications.ResolvePoliciesAsync(repository, tables, ct);

    /// <summary>The classifications with their mask rules.</summary>
    public async ValueTask<ClassificationPolicyCatalog> ReadCatalogAsync(CancellationToken ct = default) =>
        ClassificationAccessResolver.BuildCatalog(
            await repository.GetClassificationsAsync(ClassificationScopes.Local, includeInactive: true, ct).ConfigureAwait(false),
            await repository.GetClassificationMaskRulesAsync(ClassificationScopes.Local, ct).ConfigureAwait(false));
}
