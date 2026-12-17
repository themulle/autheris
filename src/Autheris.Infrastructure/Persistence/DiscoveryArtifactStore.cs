namespace Autheris.Infrastructure.Persistence;

using System.Data.Common;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Discovery artifacts (samples, profiles, golden queries) per table and provenance. A standalone store over
/// <see cref="IGovernanceDbSession"/>, registered directly on <see cref="IDiscoveryArtifactStore"/>.
/// </summary>
public sealed class DiscoveryArtifactStore : IDiscoveryArtifactStore
{
    private readonly IGovernanceDbSession _session;
    private readonly KeyDefinitionDialect _dialect;

    public DiscoveryArtifactStore(IGovernanceDbSession session)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _dialect = CatalogKeyDefinitionStore.For(session.Dialect);
    }

    public Task<DiscoveryArtifacts?> GetAsync(Guid tableId, CancellationToken ct = default) =>
        WithConnAsync(c => GetAsync(c, null, _dialect, tableId, ct), ct);

    public Task<DiscoveryArtifacts?> GetAsync(Guid tableId, ArtifactProvenance provenance, CancellationToken ct = default) =>
        WithConnAsync(c => GetAsync(c, null, _dialect, tableId, provenance, ct), ct);

    public Task<IReadOnlyList<DiscoveryArtifacts>> GetAllAsync(Guid tableId, CancellationToken ct = default) =>
        WithConnAsync(c => GetAllAsync(c, null, _dialect, tableId, ct), ct);

    public Task<IReadOnlyDictionary<Guid, IReadOnlyList<DiscoveryArtifacts>>> GetAllForTablesAsync(
        IReadOnlyCollection<Guid> tableIds,
        CancellationToken ct = default) =>
        WithConnAsync(c => GetAllForTablesAsync(c, null, _dialect, tableIds, ct), ct);

    public Task<bool> UpsertAsync(DiscoveryArtifacts artifacts, Sid actor, CancellationToken ct = default) =>
        WithConnAsync(c => UpsertAsync(c, null, _dialect, artifacts, actor, ct), ct);

    public Task<bool> DeleteAsync(Guid tableId, Sid actor, CancellationToken ct = default) =>
        WithConnAsync(c => DeleteAsync(c, null, _dialect, tableId, actor, ct), ct);

    public Task<bool> DeleteAsync(Guid tableId, ArtifactProvenance provenance, Sid actor, CancellationToken ct = default) =>
        WithConnAsync(c => DeleteAsync(c, null, _dialect, tableId, provenance, actor, ct), ct);

    private async Task<T> WithConnAsync<T>(Func<DbConnection, Task<T>> action, CancellationToken ct)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await action(conn).ConfigureAwait(false);
    }

    internal static async Task<DiscoveryArtifacts?> GetAsync(DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, Guid tableId, CancellationToken ct = default)
    {
        var all = await GetAllAsync(conn, tx, dialect, tableId, ct).ConfigureAwait(false);
        return all.FirstOrDefault(a => a.Provenance == ArtifactProvenance.Upload)
            ?? all.FirstOrDefault(a => a.Provenance == ArtifactProvenance.Unknown)
            ?? all.FirstOrDefault();
    }

    internal static async Task<DiscoveryArtifacts?> GetAsync(DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, Guid tableId, ArtifactProvenance provenance, CancellationToken ct = default)
    {
        await using var cmd = conn.CreateCommand();
        if (tx is not null) cmd.Transaction = tx;
        cmd.CommandText = $"SELECT table_id, provenance, samples_json, statistics_json, content_sha256, uploaded_by, uploaded_at, schema_version FROM {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS WHERE table_id = @tid AND provenance = @prov";
        AddParameter(cmd, "@tid", tableId.ToString());
        AddParameter(cmd, "@prov", provenance.ToDbString());
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return ReadArtifact(tableId, reader);
    }

    internal static async Task<IReadOnlyList<DiscoveryArtifacts>> GetAllAsync(DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, Guid tableId, CancellationToken ct = default)
    {
        await using var cmd = conn.CreateCommand();
        if (tx is not null) cmd.Transaction = tx;
        cmd.CommandText = $"SELECT table_id, provenance, samples_json, statistics_json, content_sha256, uploaded_by, uploaded_at, schema_version FROM {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS WHERE table_id = @tid ORDER BY provenance";
        AddParameter(cmd, "@tid", tableId.ToString());
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var rows = new List<DiscoveryArtifacts>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(ReadArtifact(tableId, reader));
        }

        return rows;
    }

    internal static async Task<IReadOnlyDictionary<Guid, IReadOnlyList<DiscoveryArtifacts>>> GetAllForTablesAsync(
        DbConnection conn,
        DbTransaction? tx,
        KeyDefinitionDialect dialect,
        IReadOnlyCollection<Guid> tableIds,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tableIds);
        var distinctIds = tableIds.Distinct().ToArray();
        var grouped = new Dictionary<Guid, List<DiscoveryArtifacts>>(distinctIds.Length);
        if (distinctIds.Length > 0)
        {
            foreach (var chunk in ConsentSubjectFilter.Chunks(distinctIds.Select(static id => id.ToString()).ToArray()))
            {
                await using var cmd = conn.CreateCommand();
                if (tx is not null) cmd.Transaction = tx;
                cmd.CommandText =
                    $"SELECT table_id, provenance, samples_json, statistics_json, content_sha256, uploaded_by, uploaded_at, schema_version " +
                    $"FROM {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS " +
                    $"WHERE table_id IN ({ConsentSqlCore.BindIdInClause(cmd, "tid", chunk)}) ORDER BY table_id, provenance";
                await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (!Guid.TryParse(reader.GetString(0), out var rowTableId))
                    {
                        continue;
                    }

                    var item = ReadArtifact(rowTableId, reader);
                    (grouped.TryGetValue(rowTableId, out var list) ? list : grouped[rowTableId] = []).Add(item);
                }
            }
        }

        return grouped.ToDictionary(static kv => kv.Key, static kv => (IReadOnlyList<DiscoveryArtifacts>)kv.Value);
    }

    private static DiscoveryArtifacts ReadArtifact(Guid tableId, DbDataReader reader)
    {
        var provenance = ArtifactProvenanceExtensions.Parse(reader.GetString(1));
        var samples = reader.IsDBNull(2) ? null : reader.GetString(2);
        var stats = reader.IsDBNull(3) ? null : reader.GetString(3);
        var sha = reader.GetString(4);
        var uploadedBy = reader.GetString(5);
        var uploadedAt = UtcTimestamp.Read(reader, 6);
        var schemaVersion = reader.GetInt32(7);
        return new DiscoveryArtifacts(tableId, samples, stats, sha, uploadedBy, uploadedAt, schemaVersion, provenance);
    }

    internal static async Task<bool> UpsertAsync(DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, DiscoveryArtifacts artifacts, Sid actor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(artifacts);
        if (artifacts.Provenance == ArtifactProvenance.Import && !string.IsNullOrWhiteSpace(artifacts.StatisticsJson))
        {
            throw new ArgumentException("Import discovery artifacts must not carry statistics.", nameof(artifacts));
        }

        var provenance = artifacts.Provenance.ToDbString();
        var parameters = new (string Name, object Value)[]
        {
            ("@tid", artifacts.TableId.ToString()),
            ("@prov", provenance),
            ("@samples", (object?)artifacts.SamplesJson ?? DBNull.Value),
            ("@stats", (object?)artifacts.StatisticsJson ?? DBNull.Value),
            ("@sha", artifacts.ContentSha256),
            ("@by", string.IsNullOrWhiteSpace(artifacts.UploadedBy) ? actor.Value : artifacts.UploadedBy),
            ("@at", UtcTimestamp.ToDb(artifacts.UploadedAt)),
            ("@ver", artifacts.SchemaVersion)
        };

        // Update the existing artifact of this provenance, otherwise insert it (a concurrent insert of the same key writes nothing).
        var updated = await ExecAsync(conn, tx,
            $"UPDATE {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS SET samples_json = @samples, statistics_json = @stats, content_sha256 = @sha, uploaded_by = @by, uploaded_at = @at, schema_version = @ver WHERE table_id = @tid AND provenance = @prov",
            ct, parameters).ConfigureAwait(false);
        if (updated > 0)
        {
            return true;
        }

        var inserted = await ExecAsync(conn, tx,
            $"INSERT INTO {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS (table_id, provenance, samples_json, statistics_json, content_sha256, uploaded_by, uploaded_at, schema_version) " +
            $"SELECT @tid, @prov, @samples, @stats, @sha, @by, @at, @ver WHERE NOT EXISTS (SELECT 1 FROM {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS WHERE table_id = @tid AND provenance = @prov)",
            ct, parameters).ConfigureAwait(false);
        return inserted > 0;
    }

    internal static async Task<bool> DeleteAsync(DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, Guid tableId, Sid actor, CancellationToken ct = default)
    {
        var deleted = await ExecAsync(conn, tx,
            $"DELETE FROM {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS WHERE table_id = @tid",
            ct, ("@tid", tableId.ToString())).ConfigureAwait(false);
        return deleted > 0;
    }

    internal static async Task<bool> DeleteAsync(DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, Guid tableId, ArtifactProvenance provenance, Sid actor, CancellationToken ct = default)
    {
        var deleted = await ExecAsync(conn, tx,
            $"DELETE FROM {dialect.Prefix}CATALOG_DISCOVERY_ARTIFACTS WHERE table_id = @tid AND provenance = @prov",
            ct, ("@tid", tableId.ToString()), ("@prov", provenance.ToDbString())).ConfigureAwait(false);
        return deleted > 0;
    }

    private static void AddParameter(DbCommand cmd, string name, object value)
    {
        var parameter = cmd.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        cmd.Parameters.Add(parameter);
    }

    private static async Task<int> ExecAsync(DbConnection conn, DbTransaction? tx, string sql, CancellationToken ct, params (string Name, object Value)[] parameters)
    {
        await using var cmd = conn.CreateCommand();
        if (tx is not null) cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            AddParameter(cmd, name, value);
        }
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
