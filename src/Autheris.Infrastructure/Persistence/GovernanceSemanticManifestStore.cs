namespace Autheris.Infrastructure.Persistence;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Persisted semantic manifest in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>,
/// registered directly on <see cref="ISemanticManifestStore"/>.
/// </summary>
public sealed class GovernanceSemanticManifestStore(IGovernanceDbSession session) : ISemanticManifestStore
{
    private const string SelectPg = "SELECT manifest_version, content_hash, format_version, models_count, metrics_count, manifest_json, imported_by, imported_at FROM SEMANTIC_MANIFESTS WHERE id = 1;";
    private const string SelectSs = "SELECT manifest_version, content_hash, format_version, models_count, metrics_count, manifest_json, imported_by, imported_at FROM dbo.SEMANTIC_MANIFESTS WHERE id = 1;";

    private const string UpsertPg = @"
            INSERT INTO SEMANTIC_MANIFESTS (id, manifest_version, content_hash, format_version, models_count, metrics_count, manifest_json, imported_by, imported_at)
            VALUES (1, @version, @hash, @format, @models, @metrics, @json, @by, @at)
            ON CONFLICT (id) DO UPDATE SET
                manifest_version = EXCLUDED.manifest_version,
                content_hash = EXCLUDED.content_hash,
                format_version = EXCLUDED.format_version,
                models_count = EXCLUDED.models_count,
                metrics_count = EXCLUDED.metrics_count,
                manifest_json = EXCLUDED.manifest_json,
                imported_by = EXCLUDED.imported_by,
                imported_at = EXCLUDED.imported_at;";

    private const string UpsertSs = @"
            MERGE dbo.SEMANTIC_MANIFESTS WITH (HOLDLOCK) AS t
            USING (SELECT 1 AS id) AS s ON t.id = s.id
            WHEN MATCHED THEN UPDATE SET
                manifest_version = @version, content_hash = @hash, format_version = @format, models_count = @models,
                metrics_count = @metrics, manifest_json = @json, imported_by = @by, imported_at = @at
            WHEN NOT MATCHED THEN INSERT (id, manifest_version, content_hash, format_version, models_count, metrics_count, manifest_json, imported_by, imported_at)
                VALUES (1, @version, @hash, @format, @models, @metrics, @json, @by, @at);";

    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<StoredSemanticManifest?> GetAsync(CancellationToken cancellationToken = default)
    {
        var sql = _session.Dialect.SelectSql(SelectPg, SelectSs);
        await using var conn = await _session.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return new StoredSemanticManifest(
            reader.GetString(0),
            reader.GetString(1).TrimEnd(), // the SQL Server column is CHAR(64) and pads a shorter value with blanks
            reader.GetInt32(2),
            reader.GetInt32(3),
            reader.GetInt32(4),
            reader.GetString(5),
            reader.GetString(6),
            UtcTimestamp.Read(reader, 7));
    }

    public async Task SaveAsync(StoredSemanticManifest manifest, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        var sql = _session.Dialect.SelectSql(UpsertPg, UpsertSs);
        await using var conn = await _session.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@version", manifest.Version);
        cmd.AddBound("@hash", manifest.ContentHash);
        cmd.AddBound("@format", manifest.FormatVersion);
        cmd.AddBound("@models", manifest.ModelsCount);
        cmd.AddBound("@metrics", manifest.MetricsCount);
        cmd.AddBound("@json", manifest.Json);
        cmd.AddBound("@by", manifest.ImportedBy);
        cmd.AddBound("@at", UtcTimestamp.ToDb(manifest.ImportedAt));
        await _session.ExecuteNonQueryAsync(cmd, "SemanticManifests.Save", cancellationToken).ConfigureAwait(false);
    }
}
