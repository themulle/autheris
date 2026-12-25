namespace Autheris.Application.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>A stored glossary with the version of its row.</summary>
public sealed record StoredGlossary(GlossaryDocument Document, long RowVersion);

/// <summary>All glossaries and the generation they were read at.</summary>
public sealed record GlossaryStoreSnapshot(long Generation, IReadOnlyList<StoredGlossary> Glossaries);

/// <summary>
/// The glossaries in the governance database. Every write increments the glossary generation in the same transaction. The generation is separate from
/// the catalog version, because a glossary changes no table: access decisions, schemas and the change feed do not depend on it.
/// </summary>
public interface IGlossaryStore
{
    Task<long> GetGenerationAsync(CancellationToken ct = default);

    Task<GlossaryStoreSnapshot> LoadAllAsync(CancellationToken ct = default);

    /// <summary>
    /// Replaces the glossary with the id of <paramref name="document"/> as a whole. False when its row is not at <paramref name="expectedRowVersion"/>
    /// (0: it does not exist) or when another glossary holds one of its terms; nothing is written then.
    /// </summary>
    Task<bool> ReplaceAsync(GlossaryDocument document, long expectedRowVersion, string updatedBy, DateTimeOffset updatedAt, CancellationToken ct = default);
}
