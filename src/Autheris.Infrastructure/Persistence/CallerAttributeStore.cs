namespace Autheris.Infrastructure.Persistence;

using System.Data.Common;
using System.Globalization;
using System.Text.Json;
using Autheris.Application.Common;
using Autheris.Application.Identity.Attributes;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Caller attribute registry and service sets (129 C-3, C-5): storage shared by the three governance repositories (portable SQL,
/// named parameters). A save is one transaction that upserts the active row; the service checks the writer's capacity first.
/// Each successful write increments the generation once.
/// </summary>
internal static class CallerAttributeStore
{
    private const int Active = (int)FilterApprovalStatus.Active;

    private sealed record DefinitionDto(
        string Name, CallerAttributeType ValueType, CallerAttributeCardinality Cardinality, int MaxValues, int TtlSeconds,
        string ProviderKind, Dictionary<string, string>? ProviderConfig, string? Description);

    public static async Task<CallerAttributeStoreSnapshot> LoadSnapshotAsync(DbConnection connection, CancellationToken ct, DbTransaction? snapshot = null)
    {
        await using var ownedTx = snapshot == null ? await connection.BeginTransactionAsync(ct).ConfigureAwait(false) : null;
        var tx = snapshot ?? ownedTx!;
        long generation = await ReadGenerationAsync(connection, tx, ct).ConfigureAwait(false);

        var attributes = new List<CallerAttributeRecord>();
        await using (var cmd = Command(connection, tx, @"
            SELECT id, name, definition_json, status, created_by, approved_by, approved_at, updated_at
            FROM CALLER_ATTRIBUTES ORDER BY name;", []))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var id = Guid.Parse(reader.GetString(0));
                var status = (FilterApprovalStatus)reader.GetInt32(3);
                attributes.Add(new CallerAttributeRecord(
                    FromJson(reader.GetString(2), id, status),
                    reader.GetString(4),
                    reader.IsDBNull(5) ? null : reader.GetString(5),
                    UtcTimestamp.ReadNullable(reader, 6),
                    UtcTimestamp.Read(reader, 7)));
            }
        }

        var sets = new List<ServiceAttributeSetRecord>();
        await using (var cmd = Command(connection, tx, @"
            SELECT id, application_id, attribute_name, values_json, status, created_by, approved_by, approved_at, updated_at
            FROM CALLER_ATTRIBUTE_SERVICE_SETS ORDER BY application_id, attribute_name;", []))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                sets.Add(new ServiceAttributeSetRecord(
                    new ServiceAttributeSet(
                        Guid.Parse(reader.GetString(0)), reader.GetString(1), reader.GetString(2),
                        Values(reader.GetString(3)), (FilterApprovalStatus)reader.GetInt32(4)),
                    reader.GetString(5),
                    reader.IsDBNull(6) ? null : reader.GetString(6),
                    UtcTimestamp.ReadNullable(reader, 7),
                    UtcTimestamp.Read(reader, 8)));
            }
        }

        if (ownedTx != null)
        {
            await ownedTx.CommitAsync(ct).ConfigureAwait(false);
        }

        return new CallerAttributeStoreSnapshot(generation, attributes, sets);
    }

    public static Task<long> GetGenerationAsync(DbConnection connection, CancellationToken ct) => ReadGenerationAsync(connection, null, ct);

    /// <summary>Writes inside <paramref name="tx"/>; the caller commits (together with its audit entry) or rolls back.</summary>
    public static async Task<CallerAttributeChangeResult> SaveDefinitionAsync(
        DbConnection connection, DbTransaction tx, IGovernanceSqlDialect dialect, CallerAttributeDefinition def, string actor, DateTimeOffset at, IReadOnlyList<string>? expectedHashes, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(def);
        if (expectedHashes is not null)
        {
            var current = await ReadHashLockedAsync(connection, tx, dialect,
                "CALLER_ATTRIBUTES", "definition_hash", "name = @name",
                [("@name", def.Name)], ct).ConfigureAwait(false);
            if (!EntityTagMatch.Matches(expectedHashes, current))
            {
                return CallerAttributeChangeResult.PreconditionFailed;
            }
        }

        var json = ToJson(def);
        var hash = def.ComputeDefinitionHash();
        var stamp = UtcTimestamp.ToDb(at);
        const string insertSql = @"
            INSERT INTO CALLER_ATTRIBUTES (id, name, definition_json, definition_hash, status, created_by, approved_by, approved_at, updated_by, updated_at)
            VALUES (@id, @name, @json, @hash, @status, @by, @by, @at, @by, @at)";
        (string Name, object? Value)[] insertParams =
            [("@id", def.Id.ToString()), ("@name", def.Name), ("@json", json), ("@hash", hash), ("@status", Active), ("@by", actor), ("@at", stamp)];

        if (dialect is PostgreSqlGovernanceDialect)
        {
            await ExecuteAsync(connection, tx, insertSql + @"
                ON CONFLICT (name) DO UPDATE SET
                    definition_json = EXCLUDED.definition_json,
                    definition_hash = EXCLUDED.definition_hash,
                    status = EXCLUDED.status,
                    approved_by = EXCLUDED.approved_by,
                    approved_at = EXCLUDED.approved_at,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = EXCLUDED.updated_at;",
                insertParams, ct).ConfigureAwait(false);
        }
        else
        {
            var exists = await ExistsAsync(
                connection,
                tx,
                "SELECT 1 FROM CALLER_ATTRIBUTES WITH (UPDLOCK, HOLDLOCK) WHERE name = @name;",
                [("@name", def.Name)],
                ct).ConfigureAwait(false);
            if (!exists)
            {
                await ExecuteAsync(connection, tx, insertSql + ";", insertParams, ct).ConfigureAwait(false);
            }
            else
            {
                await ExecuteAsync(connection, tx, @"
                    UPDATE CALLER_ATTRIBUTES SET definition_json = @json, definition_hash = @hash, status = @status,
                        approved_by = @by, approved_at = @at, updated_by = @by, updated_at = @at
                    WHERE name = @name;",
                    [("@json", json), ("@hash", hash), ("@status", Active), ("@by", actor), ("@at", stamp), ("@name", def.Name)], ct).ConfigureAwait(false);
            }
        }

        await BumpAsync(connection, tx, ct).ConfigureAwait(false);
        return CallerAttributeChangeResult.Applied;
    }

    /// <summary>Writes inside <paramref name="tx"/>; the caller commits (together with its audit entry) or rolls back.</summary>
    public static async Task<CallerAttributeChangeResult> DeleteDefinitionAsync(DbConnection connection, DbTransaction tx, string name, CancellationToken ct)
    {
        var affected = await ExecuteAsync(connection, tx, "DELETE FROM CALLER_ATTRIBUTES WHERE name = @name;",
            [("@name", name)], ct).ConfigureAwait(false);
        if (affected == 0)
        {
            return CallerAttributeChangeResult.NotFound;
        }

        await BumpAsync(connection, tx, ct).ConfigureAwait(false);
        return CallerAttributeChangeResult.Applied;
    }

    // ---- service sets --------------------------------------------------------------------------------------------------------

    /// <summary>Writes inside <paramref name="tx"/>; the caller commits (together with its audit entry) or rolls back.</summary>
    public static async Task<CallerAttributeChangeResult> SaveServiceSetAsync(
        DbConnection connection, DbTransaction tx, IGovernanceSqlDialect dialect, string applicationId, string attributeName, IReadOnlyList<string> values, string actor, DateTimeOffset at, IReadOnlyList<string>? expectedHashes, CancellationToken ct)
    {
        var app = CallerAttributeNameRules.CanonicalApplicationId(applicationId);
        if (expectedHashes is not null)
        {
            var current = await ReadHashLockedAsync(connection, tx, dialect,
                "CALLER_ATTRIBUTE_SERVICE_SETS", "values_hash", "application_id = @app AND attribute_name = @name",
                [("@app", app), ("@name", attributeName)], ct).ConfigureAwait(false);
            if (!EntityTagMatch.Matches(expectedHashes, current))
            {
                return CallerAttributeChangeResult.PreconditionFailed;
            }
        }

        var json = JsonSerializer.Serialize(values);
        var stamp = UtcTimestamp.ToDb(at);
        var set = new ServiceAttributeSet(Guid.NewGuid(), app, attributeName, values, FilterApprovalStatus.Active);
        var valuesHash = set.ComputeValuesHash();
        const string insertSql = @"
            INSERT INTO CALLER_ATTRIBUTE_SERVICE_SETS (id, application_id, attribute_name, values_json, values_hash, status, created_by, approved_by, approved_at, updated_at)
            VALUES (@id, @app, @name, @json, @hash, @status, @by, @by, @at, @at)";
        (string Name, object? Value)[] insertParams =
            [("@id", set.Id.ToString()), ("@app", app), ("@name", attributeName), ("@json", json), ("@hash", valuesHash), ("@status", Active), ("@by", actor), ("@at", stamp)];

        if (dialect is PostgreSqlGovernanceDialect)
        {
            await ExecuteAsync(connection, tx, insertSql + @"
                ON CONFLICT (application_id, attribute_name) DO UPDATE SET
                    values_json = EXCLUDED.values_json,
                    values_hash = EXCLUDED.values_hash,
                    status = EXCLUDED.status,
                    created_by = EXCLUDED.created_by,
                    approved_by = EXCLUDED.approved_by,
                    approved_at = EXCLUDED.approved_at,
                    updated_at = EXCLUDED.updated_at;",
                insertParams, ct).ConfigureAwait(false);
        }
        else
        {
            var exists = await ExistsAsync(connection, tx,
                "SELECT 1 FROM CALLER_ATTRIBUTE_SERVICE_SETS WITH (UPDLOCK, HOLDLOCK) WHERE application_id = @app AND attribute_name = @name;",
                [("@app", app), ("@name", attributeName)], ct).ConfigureAwait(false);
            if (!exists)
            {
                await ExecuteAsync(connection, tx, insertSql + ";", insertParams, ct).ConfigureAwait(false);
            }
            else
            {
                await ExecuteAsync(connection, tx, @"
                    UPDATE CALLER_ATTRIBUTE_SERVICE_SETS SET values_json = @json, values_hash = @hash, status = @status, created_by = @by,
                        approved_by = @by, approved_at = @at, updated_at = @at
                    WHERE application_id = @app AND attribute_name = @name;",
                    [("@json", json), ("@hash", valuesHash), ("@status", Active), ("@by", actor), ("@at", stamp), ("@app", app), ("@name", attributeName)], ct).ConfigureAwait(false);
            }
        }

        await BumpAsync(connection, tx, ct).ConfigureAwait(false);
        return CallerAttributeChangeResult.Applied;
    }

    // ---- helpers -------------------------------------------------------------------------------------------------------------

    // Reads the stored hash and locks the row for the rest of the transaction, so the compare and the write are one decision.
    private static async Task<string?> ReadHashLockedAsync(
        DbConnection connection, DbTransaction tx, IGovernanceSqlDialect dialect, string table, string column, string where,
        (string Name, object? Value)[] parameters, CancellationToken ct)
    {
        var sql = dialect is PostgreSqlGovernanceDialect
            ? $"SELECT {column} FROM {table} WHERE {where} FOR UPDATE;"
            : $"SELECT {column} FROM {table} WITH (UPDLOCK, HOLDLOCK) WHERE {where};";
        await using var cmd = Command(connection, tx, sql, parameters);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) && !reader.IsDBNull(0) ? reader.GetString(0) : null;
    }

    private static async Task<bool> ExistsAsync(DbConnection connection, DbTransaction tx, string sql, (string Name, object? Value)[] parameters, CancellationToken ct)
    {
        await using var cmd = Command(connection, tx, sql, parameters);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false);
    }

    private static string ToJson(CallerAttributeDefinition d) => JsonSerializer.Serialize(new DefinitionDto(
        d.Name, d.ValueType, d.Cardinality, d.MaxValues, d.TtlSeconds, d.Provider.Kind, d.Provider.Config.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal), d.Description));

    private static CallerAttributeDefinition FromJson(string json, Guid id, FilterApprovalStatus status)
    {
        var dto = JsonSerializer.Deserialize<DefinitionDto>(json) ?? throw new InvalidOperationException("Caller attribute definition is empty.");
        return new CallerAttributeDefinition(
            id, dto.Name, dto.ValueType, dto.Cardinality, dto.MaxValues, dto.TtlSeconds,
            new CallerAttributeProviderBinding(dto.ProviderKind, dto.ProviderConfig ?? new Dictionary<string, string>()), dto.Description, status);
    }

    private static IReadOnlyList<string> Values(string json) => JsonSerializer.Deserialize<List<string>>(json) ?? [];

    private static Task BumpAsync(DbConnection connection, DbTransaction tx, CancellationToken ct) =>
        ExecuteAsync(connection, tx, "UPDATE CALLER_ATTRIBUTE_GENERATION SET generation = generation + 1 WHERE id = 1;", [], ct);

    private static async Task<int> ExecuteAsync(DbConnection connection, DbTransaction tx, string sql, (string Name, object? Value)[] parameters, CancellationToken ct)
    {
        await using var cmd = Command(connection, tx, sql, parameters);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<long> ReadGenerationAsync(DbConnection connection, DbTransaction? tx, CancellationToken ct)
    {
        await using var cmd = Command(connection, tx, "SELECT generation FROM CALLER_ATTRIBUTE_GENERATION WHERE id = 1;", []);
        var value = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return value is null or DBNull ? 0 : Convert.ToInt64(value, CultureInfo.InvariantCulture);
    }

    private static DbCommand Command(DbConnection connection, DbTransaction? tx, string sql, (string Name, object? Value)[] parameters)
    {
        var cmd = connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            var p = cmd.CreateParameter();
            p.ParameterName = name;
            p.Value = value ?? DBNull.Value;
            cmd.Parameters.Add(p);
        }

        return cmd;
    }
}
