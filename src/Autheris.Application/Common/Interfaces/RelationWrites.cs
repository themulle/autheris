namespace Autheris.Application.Common.Interfaces;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>Default behaviour of <see cref="ITableRelationRepository"/> members for stores without a transaction of their own.</summary>
internal static class RelationWrites
{
    internal static async Task<RelationWriteResult> CreateIfAbsentAsync(ITableRelationRepository store, TableRelation relation, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(relation);
        var existing = (await store.GetRelationsForTableAsync(relation.ParentTableIdentifier, ct).ConfigureAwait(false))
            .FirstOrDefault(r => r.ChildTableIdentifier == relation.ChildTableIdentifier && string.Equals(r.RelationName, relation.RelationName, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            return await store.CreateRelationAsync(relation, ct).ConfigureAwait(false);
        }

        var sameKeys = existing.JoinKeysParent.SequenceEqual(relation.JoinKeysParent, StringComparer.OrdinalIgnoreCase) && existing.JoinKeysChild.SequenceEqual(relation.JoinKeysChild, StringComparer.OrdinalIgnoreCase);
        return new RelationWriteResult(existing.Id, false, !sameKeys);
    }
}
