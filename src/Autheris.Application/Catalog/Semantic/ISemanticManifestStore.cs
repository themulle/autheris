namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;

/// <summary>
/// One persisted, validated semantic manifest (#112 A-9). <see cref="Json"/> is the manifest in the
/// <c>SemanticManifestJson</c> shape; <see cref="ContentHash"/> is the SHA-256 hex of <see cref="Json"/>.
/// </summary>
public sealed record StoredSemanticManifest(
    string Version,
    string ContentHash,
    int FormatVersion,
    int ModelsCount,
    int MetricsCount,
    string Json,
    string ImportedBy,
    DateTimeOffset ImportedAt);

/// <summary>
/// Durable storage of the latest semantic manifest (#112 A-9). The store never grants access; it only holds data. A save
/// replaces the previous manifest atomically.
/// </summary>
public interface ISemanticManifestStore
{
    /// <summary>The stored manifest, or <c>null</c> when none was imported.</summary>
    Task<StoredSemanticManifest?> GetAsync(CancellationToken cancellationToken = default);

    /// <summary>Atomically replaces the stored manifest (single statement upsert).</summary>
    Task SaveAsync(StoredSemanticManifest manifest, CancellationToken cancellationToken = default);
}
