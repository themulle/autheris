namespace Autheris.Infrastructure.Persistence;

using System.Data;
using System.Data.Common;
using System.Globalization;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Governance-database store of data contracts (<c>data_contracts</c>, <c>data_contract_assertions</c>, <c>data_contract_evaluations</c> and the
/// <c>data_contract_state</c> generation, governance step 0009). The statements are the same on both engines. Every write that changes what
/// a reader may see increments the generation in the same transaction. A value that does not parse (an unknown status, severity or state) fails the
/// read, so a damaged row never turns into a permissive default.
/// </summary>
public sealed class DataContractStore(IGovernanceSqlDialect dialect) : IDataContractStore
{
    private const string ContractColumns =
        "id, source_contract_id, source_object, qualified_name, data_source, schema_name, table_name, contract_version, status, enforcement, " +
        "result_max_age_minutes, sla_json, metadata_json, content_hash, row_version, updated_by, created_at, updated_at";

    private const string AssertionColumns =
        "contract_id, assertion_id, assertion_type, column_name, rule_json, severity, state, reason_code, evaluated_at, expires_at";

    internal const string GenerationSql = "SELECT generation FROM data_contract_state WHERE id = 1";
    internal const string BumpSql = "UPDATE data_contract_state SET generation = generation + 1 WHERE id = 1";
    internal const string ListContractsSql = "SELECT " + ContractColumns + " FROM data_contracts ORDER BY qualified_name";
    internal const string ListAssertionsSql = "SELECT " + AssertionColumns + " FROM data_contract_assertions ORDER BY contract_id, assertion_id";
    internal const string FindByIdSql = "SELECT " + ContractColumns + " FROM data_contracts WHERE id = @id";
    internal const string FindByKeySql = "SELECT " + ContractColumns + " FROM data_contracts WHERE qualified_name = @key";
    internal const string AssertionsOfSql = "SELECT " + AssertionColumns + " FROM data_contract_assertions WHERE contract_id = @id ORDER BY assertion_id";
    internal const string OtherIdSql = "SELECT id FROM data_contracts WHERE qualified_name = @key AND id <> @id";
    internal const string DeleteContractSql = "DELETE FROM data_contracts WHERE id = @id";
    internal const string RowVersionSql = "SELECT row_version FROM data_contracts WHERE id = @id";

    internal const string InsertContractSql =
        "INSERT INTO data_contracts (" + ContractColumns + ") VALUES (@id, @sourceId, @sourceObject, @key, @dataSource, @schema, @table, @version, @status, @enforcement, " +
        "@maxAge, @sla, @metadata, @hash, @rowVersion, @updatedBy, @createdAt, @updatedAt)";

    internal const string UpdateContractSql =
        "UPDATE data_contracts SET source_contract_id = @sourceId, source_object = @sourceObject, qualified_name = @key, data_source = @dataSource, schema_name = @schema, " +
        "table_name = @table, contract_version = @version, status = @status, enforcement = @enforcement, result_max_age_minutes = @maxAge, sla_json = @sla, " +
        "metadata_json = @metadata, content_hash = @hash, row_version = row_version + 1, updated_by = @updatedBy, updated_at = @updatedAt " +
        "WHERE id = @id AND row_version = @rowVersion";

    internal const string InsertAssertionSql =
        "INSERT INTO data_contract_assertions (" + AssertionColumns + ") VALUES (@id, @assertionId, @type, @column, @rule, @severity, @state, @reason, @evaluatedAt, @expiresAt)";

    internal const string UpdateAssertionSql =
        "UPDATE data_contract_assertions SET assertion_type = @type, column_name = @column, rule_json = @rule, severity = @severity, state = @state, reason_code = @reason, " +
        "evaluated_at = @evaluatedAt, expires_at = @expiresAt WHERE contract_id = @id AND assertion_id = @assertionId";

    internal const string DeleteAssertionSql = "DELETE FROM data_contract_assertions WHERE contract_id = @id AND assertion_id = @assertionId";

    // PostgreSQL compares exactly and SQL Server without case, so a lookup by an id that comes from outside folds both sides.
    internal const string StoredAssertionIdSql = "SELECT assertion_id FROM data_contract_assertions WHERE contract_id = @id AND LOWER(assertion_id) = LOWER(@assertionId)";

    internal const string InsertEvaluationSql =
        "INSERT INTO data_contract_evaluations (id, contract_id, assertion_id, passed, reason_code, source, run_id, reported_by, evaluated_at) " +
        "VALUES (@evalId, @id, @assertionId, @passed, @reason, @source, @runId, @reportedBy, @evaluatedAt)";

    internal const string ApplyResultSql =
        "UPDATE data_contract_assertions SET state = @state, reason_code = @reason, evaluated_at = @evaluatedAt, expires_at = @expiresAt " +
        "WHERE contract_id = @id AND assertion_id = @assertionId AND (evaluated_at IS NULL OR evaluated_at <= @evaluatedAt)";

    internal const string PurgeSql = "DELETE FROM data_contract_evaluations WHERE evaluated_at < @before";

    private const string EvaluationColumns = "id, contract_id, assertion_id, passed, reason_code, source, run_id, reported_by, evaluated_at";
    private const string EvaluationsFrom = " FROM data_contract_evaluations WHERE contract_id = @id";
    private const string AssertionFilter = " AND LOWER(assertion_id) = LOWER(@assertionId)";
    private const string EvaluationsOrder = " ORDER BY evaluated_at DESC, id";
    private const string ListEvaluationsPgSql = "SELECT " + EvaluationColumns + EvaluationsFrom + EvaluationsOrder + " LIMIT @limit";
    private const string ListEvaluationsSqlServerSql = "SELECT TOP (@limit) " + EvaluationColumns + EvaluationsFrom + EvaluationsOrder;
    private const string ListAssertionEvaluationsPgSql = "SELECT " + EvaluationColumns + EvaluationsFrom + AssertionFilter + EvaluationsOrder + " LIMIT @limit";
    private const string ListAssertionEvaluationsSqlServerSql = "SELECT TOP (@limit) " + EvaluationColumns + EvaluationsFrom + AssertionFilter + EvaluationsOrder;

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task<long> GetGenerationAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        return await ReadGenerationAsync(conn, null, ct).ConfigureAwait(false);
    }

    public async Task<ContractStoreSnapshot> LoadAllAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);

        // The generation is read first: a write that lands during the load makes the data newer than the stamp, so the next poll reloads.
        var generation = await ReadGenerationAsync(conn, null, ct).ConfigureAwait(false);
        var contracts = new List<(StoredContract Contract, string Id)>();
        await using (var cmd = conn.CreateGovernanceCommand(null, ListContractsSql))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var contract = ReadContract(reader);
                contracts.Add((contract, contract.Id));
            }
        }

        var assertions = new Dictionary<string, List<StoredAssertion>>(StringComparer.Ordinal);
        await using (var cmd = conn.CreateGovernanceCommand(null, ListAssertionsSql))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var contractId = reader.GetString(0);
                if (!assertions.TryGetValue(contractId, out var list))
                {
                    assertions[contractId] = list = [];
                }

                list.Add(ReadAssertion(reader));
            }
        }

        return new ContractStoreSnapshot(
            generation,
            [.. contracts.Select(c => c.Contract with { Assertions = assertions.TryGetValue(c.Id, out var list) ? list : [] })]);
    }

    public async Task<StoredContract?> FindByIdAsync(string id, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        return await FindAsync(FindByIdSql, "@id", id, ct).ConfigureAwait(false);
    }

    public async Task<StoredContract?> FindByTableKeyAsync(string tableKey, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableKey);
        return await FindAsync(FindByKeySql, "@key", tableKey, ct).ConfigureAwait(false);
    }

    public async Task<ContractWriteResult> UpsertAsync(StoredContract contract, long? expectedRowVersion, CancellationToken ct = default)
    {
        DataContractKeys.Validate(contract);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var result = await UpsertCoreAsync(conn, tx, contract, expectedRowVersion, ct).ConfigureAwait(false);
            if (result.Status == ContractWriteStatus.Conflict)
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                return result;
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
            return result;
        }
        catch
        {
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<ContractResultOutcome> RecordResultAsync(ContractAssertionResult result, CancellationToken ct = default)
    {
        DataContractKeys.Validate(result);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            string assertionId;
            await using (var find = conn.CreateGovernanceCommand(tx, StoredAssertionIdSql))
            {
                find.AddBound("@id", result.ContractId);
                find.AddBound("@assertionId", result.AssertionId);
                if (await find.ExecuteScalarAsync(ct).ConfigureAwait(false) is string stored)
                {
                    assertionId = stored;
                }
                else
                {
                    await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                    return new ContractResultOutcome(ContractResultStatus.NotFound, await GenerationAfterAsync(ct).ConfigureAwait(false));
                }
            }

            try
            {
                await using var insert = conn.CreateGovernanceCommand(tx, InsertEvaluationSql);
                insert.AddBound("@evalId", Guid.NewGuid().ToString("D"));
                insert.AddBound("@id", result.ContractId);
                insert.AddBound("@assertionId", assertionId);
                insert.AddBound("@passed", result.Passed, DbType.Boolean);
                insert.AddBound("@reason", result.ReasonCode, DbType.String);
                insert.AddBound("@source", result.Source);
                insert.AddBound("@runId", result.RunId);
                insert.AddBound("@reportedBy", result.ReportedBy);
                insert.AddBoundTimestamp("@evaluatedAt", result.EvaluatedAt);
                await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
            catch (DbException ex) when (_dialect.IsUniqueViolation(ex))
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                return new ContractResultOutcome(ContractResultStatus.Duplicate, await GenerationAfterAsync(ct).ConfigureAwait(false));
            }

            int updated;
            await using (var apply = conn.CreateGovernanceCommand(tx, ApplyResultSql))
            {
                apply.AddBound("@state", PersistedVocabularies.AssertionState.ToStored(result.Passed ? AssertionState.Pass : AssertionState.Fail));
                apply.AddBound("@reason", result.ReasonCode, DbType.String);
                apply.AddBoundTimestamp("@evaluatedAt", result.EvaluatedAt);
                apply.AddBoundTimestamp("@expiresAt", result.ExpiresAt);
                apply.AddBound("@id", result.ContractId);
                apply.AddBound("@assertionId", assertionId);
                updated = await apply.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            var generation = updated > 0
                ? await BumpAsync(conn, tx, ct).ConfigureAwait(false)
                : await ReadGenerationAsync(conn, tx, ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return new ContractResultOutcome(updated > 0 ? ContractResultStatus.Applied : ContractResultStatus.HistoryOnly, generation);
        }
        catch
        {
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<IReadOnlyList<ContractEvaluation>> ListEvaluationsAsync(string contractId, string? assertionId, int limit, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(contractId);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        var sql = assertionId is null
            ? _dialect.SelectSql(ListEvaluationsPgSql, ListEvaluationsSqlServerSql)
            : _dialect.SelectSql(ListAssertionEvaluationsPgSql, ListAssertionEvaluationsSqlServerSql);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@id", contractId);
        if (assertionId is not null)
        {
            cmd.AddBound("@assertionId", assertionId);
        }

        cmd.AddBound("@limit", Math.Min(limit, 1000), DbType.Int32);
        var rows = new List<ContractEvaluation>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new ContractEvaluation(
                reader.GetString(0),
                reader.GetString(1),
                reader.GetString(2),
                Convert.ToBoolean(reader.GetValue(3), CultureInfo.InvariantCulture),
                reader.IsDBNull(4) ? null : reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6),
                reader.GetString(7),
                UtcTimestamp.Read(reader, 8)));
        }

        return rows;
    }

    public async Task<int> PurgeEvaluationsAsync(DateTimeOffset olderThan, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, PurgeSql);
        cmd.AddBoundTimestamp("@before", olderThan);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private async Task<ContractWriteResult> UpsertCoreAsync(DbConnection conn, DbTransaction tx, StoredContract contract, long? expectedRowVersion, CancellationToken ct)
    {
        // The table has one contract. One under another id is replaced only by a write that names no expected version.
        string? otherId;
        await using (var other = conn.CreateGovernanceCommand(tx, OtherIdSql))
        {
            other.AddBound("@key", contract.TableKey);
            other.AddBound("@id", contract.Id);
            otherId = await other.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
        }

        if (otherId is not null && expectedRowVersion is not null)
        {
            return new ContractWriteResult(ContractWriteStatus.Conflict, 0, 0);
        }

        if (otherId is not null)
        {
            await using var delete = conn.CreateGovernanceCommand(tx, DeleteContractSql);
            delete.AddBound("@id", otherId);
            await delete.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        long? current;
        await using (var version = conn.CreateGovernanceCommand(tx, RowVersionSql))
        {
            version.AddBound("@id", contract.Id);
            current = await version.ExecuteScalarAsync(ct).ConfigureAwait(false) is { } raw ? Convert.ToInt64(raw, CultureInfo.InvariantCulture) : null;
        }

        if (current is { } existing)
        {
            if (expectedRowVersion is { } expected && expected != existing)
            {
                return new ContractWriteResult(ContractWriteStatus.Conflict, 0, existing);
            }

            await using var update = conn.CreateGovernanceCommand(tx, UpdateContractSql);
            BindContract(update, contract);
            update.AddBound("@rowVersion", existing, DbType.Int64);
            if (!await TryWriteContractAsync(update, ct).ConfigureAwait(false))
            {
                return new ContractWriteResult(ContractWriteStatus.Conflict, 0, existing);
            }
        }
        else
        {
            if (expectedRowVersion is > 0)
            {
                return new ContractWriteResult(ContractWriteStatus.Conflict, 0, 0);
            }

            await using var insert = conn.CreateGovernanceCommand(tx, InsertContractSql);
            BindContract(insert, contract);
            insert.AddBound("@rowVersion", 1L, DbType.Int64);
            insert.AddBoundTimestamp("@createdAt", contract.CreatedAt);
            if (!await TryWriteContractAsync(insert, ct).ConfigureAwait(false))
            {
                return new ContractWriteResult(ContractWriteStatus.Conflict, 0, 0);
            }
        }

        await MergeAssertionsAsync(conn, tx, contract, ct).ConfigureAwait(false);
        var generation = await BumpAsync(conn, tx, ct).ConfigureAwait(false);
        return new ContractWriteResult(current is null ? ContractWriteStatus.Created : ContractWriteStatus.Updated, generation, (current ?? 0) + 1);
    }

    /// <summary>
    /// False when the row changed meanwhile or a concurrent writer stored a contract for the same table or id first. Only the contract row can conflict like that; a
    /// violation of another key is an error.
    /// </summary>
    private async Task<bool> TryWriteContractAsync(DbCommand command, CancellationToken ct)
    {
        try
        {
            return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
        }
        catch (DbException ex) when (_dialect.IsUniqueViolation(ex))
        {
            return false;
        }
    }

    private static async Task MergeAssertionsAsync(DbConnection conn, DbTransaction tx, StoredContract contract, CancellationToken ct)
    {
        var stored = new Dictionary<string, StoredAssertion>(StringComparer.OrdinalIgnoreCase);
        await using (var read = conn.CreateGovernanceCommand(tx, AssertionsOfSql))
        {
            read.AddBound("@id", contract.Id);
            await using var reader = await read.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var assertion = ReadAssertion(reader);
                stored[assertion.AssertionId] = assertion;
            }
        }

        foreach (var assertion in contract.Assertions)
        {
            if (!stored.Remove(assertion.AssertionId, out var existing))
            {
                await WriteAssertionAsync(conn, tx, InsertAssertionSql, contract.Id, assertion, ct).ConfigureAwait(false);
                continue;
            }

            // A definition that did not change keeps its latest result unless the write carries one; a changed definition starts unknown.
            var carriesResult = assertion.State != AssertionState.Unknown;
            if (!carriesResult && assertion.SameDefinition(existing))
            {
                continue;
            }

            var merged = carriesResult || !assertion.SameDefinition(existing)
                ? assertion
                : assertion with { State = existing.State, ReasonCode = existing.ReasonCode, EvaluatedAt = existing.EvaluatedAt, ExpiresAt = existing.ExpiresAt };
            await WriteAssertionAsync(conn, tx, UpdateAssertionSql, contract.Id, merged with { AssertionId = existing.AssertionId }, ct).ConfigureAwait(false);
        }

        foreach (var removed in stored.Keys)
        {
            await using var delete = conn.CreateGovernanceCommand(tx, DeleteAssertionSql);
            delete.AddBound("@id", contract.Id);
            delete.AddBound("@assertionId", removed);
            await delete.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task WriteAssertionAsync(DbConnection conn, DbTransaction tx, string sql, string contractId, StoredAssertion a, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, sql);
        cmd.AddBound("@id", contractId);
        cmd.AddBound("@assertionId", a.AssertionId);
        cmd.AddBound("@type", PersistedVocabularies.DataContractAssertionType.ToStored(a.Type));
        cmd.AddBound("@column", a.Column, DbType.String);
        cmd.AddBound("@rule", a.RuleJson, DbType.String);
        cmd.AddBound("@severity", PersistedVocabularies.AssertionSeverity.ToStored(a.Severity));
        cmd.AddBound("@state", PersistedVocabularies.AssertionState.ToStored(a.State));
        cmd.AddBound("@reason", a.ReasonCode, DbType.String);
        cmd.AddBoundTimestamp("@evaluatedAt", a.EvaluatedAt);
        cmd.AddBoundTimestamp("@expiresAt", a.ExpiresAt);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static void BindContract(DbCommand cmd, StoredContract c)
    {
        cmd.AddBound("@id", c.Id);
        cmd.AddBound("@sourceId", c.SourceContractId, DbType.String);
        cmd.AddBound("@sourceObject", c.SourceObject, DbType.String);
        cmd.AddBound("@key", c.TableKey);
        cmd.AddBound("@dataSource", c.DataSource);
        cmd.AddBound("@schema", c.SchemaName);
        cmd.AddBound("@table", c.TableName);
        cmd.AddBound("@version", c.Version);
        cmd.AddBound("@status", PersistedVocabularies.DataContractStatus.ToStored(c.Status));
        cmd.AddBound("@enforcement", PersistedVocabularies.ContractEnforcement.ToStored(c.Enforcement));
        cmd.AddBound("@maxAge", c.ResultMaxAgeMinutes, DbType.Int32);
        cmd.AddBound("@sla", c.SlaJson, DbType.String);
        cmd.AddBound("@metadata", c.MetadataJson, DbType.String);
        cmd.AddBound("@hash", c.ContentHash);
        cmd.AddBound("@updatedBy", c.UpdatedBy);
        cmd.AddBoundTimestamp("@updatedAt", c.UpdatedAt);
    }

    private async Task<StoredContract?> FindAsync(string sql, string parameter, string value, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        StoredContract? contract;
        await using (var cmd = conn.CreateGovernanceCommand(null, sql))
        {
            cmd.AddBound(parameter, value);
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            contract = await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadContract(reader) : null;
        }

        if (contract is null)
        {
            return null;
        }

        var assertions = new List<StoredAssertion>();
        await using (var cmd = conn.CreateGovernanceCommand(null, AssertionsOfSql))
        {
            cmd.AddBound("@id", contract.Id);
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                assertions.Add(ReadAssertion(reader));
            }
        }

        return contract with { Assertions = assertions };
    }

    private static StoredContract ReadContract(DbDataReader r) => new(
        Id: r.GetString(0),
        TableKey: r.GetString(3),
        DataSource: r.GetString(4),
        SchemaName: r.GetString(5),
        TableName: r.GetString(6),
        Version: r.GetString(7),
        Status: PersistedVocabularies.DataContractStatus.FromStored(r.GetString(8)),
        Enforcement: PersistedVocabularies.ContractEnforcement.FromStored(r.GetString(9)),
        Assertions: [],
        UpdatedBy: r.GetString(15),
        CreatedAt: UtcTimestamp.Read(r, 16),
        UpdatedAt: UtcTimestamp.Read(r, 17),
        SourceContractId: r.IsDBNull(1) ? null : r.GetString(1),
        SourceObject: r.IsDBNull(2) ? null : r.GetString(2),
        ResultMaxAgeMinutes: r.IsDBNull(10) ? null : Convert.ToInt32(r.GetValue(10), CultureInfo.InvariantCulture),
        SlaJson: r.IsDBNull(11) ? null : r.GetString(11),
        MetadataJson: r.IsDBNull(12) ? null : r.GetString(12),
        ContentHash: r.GetString(13),
        RowVersion: Convert.ToInt64(r.GetValue(14), CultureInfo.InvariantCulture));

    private static StoredAssertion ReadAssertion(DbDataReader r) => new(
        AssertionId: r.GetString(1),
        Type: PersistedVocabularies.DataContractAssertionType.FromStored(r.GetString(2)),
        Column: r.IsDBNull(3) ? null : r.GetString(3),
        RuleJson: r.IsDBNull(4) ? null : r.GetString(4),
        Severity: PersistedVocabularies.AssertionSeverity.FromStored(r.GetString(5)),
        State: PersistedVocabularies.AssertionState.FromStored(r.GetString(6)),
        ReasonCode: r.IsDBNull(7) ? null : r.GetString(7),
        EvaluatedAt: UtcTimestamp.ReadNullable(r, 8),
        ExpiresAt: UtcTimestamp.ReadNullable(r, 9));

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

    private static async Task<long> ReadGenerationAsync(DbConnection conn, DbTransaction? tx, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, GenerationSql);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is { } raw
            ? Convert.ToInt64(raw, CultureInfo.InvariantCulture)
            : throw new InvalidOperationException("The data contract state row is missing (fail closed).");
    }

    private static async Task<long> BumpAsync(DbConnection conn, DbTransaction tx, CancellationToken ct)
    {
        await using (var bump = conn.CreateGovernanceCommand(tx, BumpSql))
        {
            if (await bump.ExecuteNonQueryAsync(ct).ConfigureAwait(false) != 1)
            {
                throw new InvalidOperationException("The data contract state row is missing (fail closed).");
            }
        }

        return await ReadGenerationAsync(conn, tx, ct).ConfigureAwait(false);
    }

    private async Task<long> GenerationAfterAsync(CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        return await ReadGenerationAsync(conn, null, ct).ConfigureAwait(false);
    }
}
