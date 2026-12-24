namespace Autheris.Infrastructure.Persistence;

using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using Autheris.Application.Catalog.Glossary;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Governance-database store of the glossaries (<c>glossaries</c>, <c>glossary_concepts</c> and the <c>glossary_state</c> generation, governance step
/// 0011). A write increments the generation first, so writers wait for each other on that row. The terms of a document travel as one bound JSON parameter.
/// A stored term that does not parse fails the read.
/// </summary>
public sealed class GlossaryStore(IGovernanceSqlDialect dialect) : IGlossaryStore
{
    internal const string GenerationSql = "SELECT generation FROM glossary_state WHERE id = 1";
    internal const string BumpSql = "UPDATE glossary_state SET generation = generation + 1 WHERE id = 1";
    internal const string ListGlossariesSql = "SELECT id, glossary_version, row_version FROM glossaries ORDER BY id";
    internal const string ListConceptsSql = "SELECT glossary_id, concept_json FROM glossary_concepts ORDER BY glossary_id, position";
    internal const string InsertGlossarySql = "INSERT INTO glossaries (id, glossary_version, row_version, updated_by, updated_at) VALUES (@id, @version, 1, @updatedBy, @updatedAt)";
    internal const string UpdateGlossarySql =
        "UPDATE glossaries SET glossary_version = @version, row_version = row_version + 1, updated_by = @updatedBy, updated_at = @updatedAt WHERE id = @id AND row_version = @rowVersion";
    internal const string DeleteConceptsSql = "DELETE FROM glossary_concepts WHERE glossary_id = @id";

    private const string InsertConceptsHead = "INSERT INTO glossary_concepts (concept_ref, glossary_id, position, concept_json) SELECT r.concept_ref, @id, r.position, r.concept_json FROM ";
    internal const string InsertConceptsPg = InsertConceptsHead + "jsonb_to_recordset(CAST(@rows AS jsonb)) AS r(concept_ref text, position integer, concept_json text)";
    internal const string InsertConceptsSs = InsertConceptsHead + "OPENJSON(@rows) WITH (concept_ref NVARCHAR(128), position INT, concept_json NVARCHAR(MAX)) AS r";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new StatusConverter() },
    };

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task<long> GetGenerationAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        return await ReadGenerationAsync(conn, ct).ConfigureAwait(false);
    }

    public async Task<GlossaryStoreSnapshot> LoadAllAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);

        // The generation is read first: a write that lands during the load makes the data newer than the stamp, so the next poll reloads.
        var generation = await ReadGenerationAsync(conn, ct).ConfigureAwait(false);
        var concepts = new Dictionary<string, List<GlossaryConcept>>(StringComparer.Ordinal);
        await using (var cmd = conn.CreateGovernanceCommand(null, ListConceptsSql))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var glossary = reader.GetString(0);
                var concept = JsonSerializer.Deserialize<GlossaryConcept>(reader.GetString(1), Json) ?? throw new InvalidOperationException("A stored glossary term is empty.");
                (concepts.TryGetValue(glossary, out var list) ? list : concepts[glossary] = []).Add(concept);
            }
        }

        var result = new List<StoredGlossary>();
        await using (var cmd = conn.CreateGovernanceCommand(null, ListGlossariesSql))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var id = reader.GetString(0);
                result.Add(new StoredGlossary(new GlossaryDocument(id, reader.GetString(1), concepts.GetValueOrDefault(id) ?? []), reader.GetInt64(2)));
            }
        }

        return new GlossaryStoreSnapshot(generation, result);
    }

    public async Task<bool> ReplaceAsync(GlossaryDocument document, long expectedRowVersion, string updatedBy, DateTimeOffset updatedAt, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentException.ThrowIfNullOrWhiteSpace(updatedBy);
        if (!GlossaryRules.IsId(document.Id) || document.Version is not { Length: > 0 and <= GlossaryRules.MaxVersionLength }
            || document.Concepts.Count > GlossaryRules.MaxConcepts || document.Concepts.Any(c => !GlossaryRules.IsId(c.Id)))
        {
            throw new ArgumentException("The glossary is not valid.", nameof(document));
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            await ExecuteAsync(conn, tx, BumpSql, static _ => { }, ct).ConfigureAwait(false);
            var written = await ExecuteAsync(
                conn, tx, expectedRowVersion == 0 ? InsertGlossarySql : UpdateGlossarySql,
                cmd =>
                {
                    cmd.AddBound("@id", document.Id);
                    cmd.AddBound("@version", document.Version);
                    cmd.AddBound("@updatedBy", updatedBy);
                    cmd.AddBoundTimestamp("@updatedAt", updatedAt);
                    if (expectedRowVersion != 0)
                    {
                        cmd.AddBound("@rowVersion", expectedRowVersion, DbType.Int64);
                    }
                },
                ct).ConfigureAwait(false);
            if (written == 0)
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                return false;
            }

            await ExecuteAsync(conn, tx, DeleteConceptsSql, cmd => cmd.AddBound("@id", document.Id), ct).ConfigureAwait(false);
            await ExecuteAsync(
                conn, tx, _dialect.SelectSql(InsertConceptsPg, InsertConceptsSs),
                cmd =>
                {
                    cmd.AddBound("@id", document.Id);
                    cmd.AddBound("@rows", Rows(document.Concepts), DbType.String);
                },
                ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return true;
        }
        catch (DbException ex) when (_dialect.IsUniqueViolation(ex))
        {
            // The glossary was created, or one of its terms was taken by another glossary, since the caller read them.
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            return false;
        }
        catch
        {
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            throw;
        }
    }

    private static string Rows(IReadOnlyList<GlossaryConcept> concepts) => JsonSerializer.Serialize(
        concepts.Select((c, i) => new { concept_ref = c.Id.ToLowerInvariant(), position = i, concept_json = JsonSerializer.Serialize(c, Json) }));

    private static async Task<int> ExecuteAsync(DbConnection conn, DbTransaction tx, string sql, Action<DbCommand> bind, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, sql);
        bind(cmd);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<long> ReadGenerationAsync(DbConnection conn, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(null, GenerationSql);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? throw new InvalidOperationException("The glossary state row is missing."), CultureInfo.InvariantCulture);
    }

    private async Task<DbConnection> OpenAsync(CancellationToken ct)
    {
        var conn = _dialect.CreateConnection();
        try
        {
            await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);
            return conn;
        }
        catch
        {
            await conn.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The status as its glossary word; any other stored word fails the read.</summary>
    private sealed class StatusConverter : JsonConverter<GlossaryTermStatus>
    {
        public override GlossaryTermStatus Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            GlossaryRules.TryParseStatus(reader.GetString(), out var status) ? status : throw new JsonException("Unknown glossary term status.");

        public override void Write(Utf8JsonWriter writer, GlossaryTermStatus value, JsonSerializerOptions options) => writer.WriteStringValue(GlossaryRules.ToWire(value));
    }
}
