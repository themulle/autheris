namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;
using static Autheris.Infrastructure.Persistence.GovernanceClassificationRepository.ClassificationsSql;

/// <summary>
/// Standalone classification store implementing <see cref="IClassificationRepository"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed partial class GovernanceClassificationRepository(IGovernanceDbSession session) : IClassificationRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(
        string? tenantScope,
        bool includeInactive = false,
        CancellationToken ct = default)
    {
        var validatedScope = ValidateOptionalScopeFilter(tenantScope);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await ReadClassificationsInternalAsync(conn, null, validatedScope, includeInactive, ct).ConfigureAwait(false);
    }

    public async Task<DataClassification?> GetClassificationAsync(
        string scope,
        string code,
        CancellationToken ct = default)
    {
        var validScope = ClassificationScopes.ValidateScope(scope, allowGlobal: true);
        ValidateClassificationCodeArg(code, nameof(code));

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, ClassificationsSql.SelectClassificationByKeySql);
        cmd.AddBound("@scope", validScope);
        cmd.AddBound("@code", code);

        await using var reader = await _session.ExecuteReaderAsync(cmd, "Classifications.GetOne", ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadClassification(reader) : null;
    }

    public async Task<DataClassification> UpsertClassificationAsync(
        DataClassification classification,
        int? expectedVersion,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(classification);
        var validScope = ClassificationScopes.ValidateScope(classification.Scope, allowGlobal: true);
        var normalized = classification with { Scope = validScope };

        DataClassification? stored;
        CatalogVersion? newVersion = null;
        await using (var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            try
            {
                var scopeFilter = ClassificationScopes.IsGlobal(validScope) ? null : validScope;
                var rows = await ReadClassificationsInternalAsync(conn, tx, scopeFilter, includeInactive: true, ct).ConfigureAwait(false);
                var effective = BuildEffectiveCatalog(rows, validScope);
                ClassificationHierarchyValidator.ValidateDefinition(normalized, effective);

                var upsertSql = _session.Dialect.SelectSql(
                    ClassificationsSql.UpsertClassificationSqlPg,
                    ClassificationsSql.UpsertClassificationSqlSs);
                await using (var cmd = conn.CreateGovernanceCommand(tx, upsertSql))
                {
                    cmd.AddBound("@scope", normalized.Scope);
                    cmd.AddBound("@code", normalized.Code);
                    cmd.AddBound("@display_name", normalized.DisplayName);
                    cmd.AddBound("@description", normalized.Description);
                    cmd.AddBound("@parent_code", normalized.ParentCode);
                    cmd.AddBound("@restriction_rank", normalized.RestrictionRank);
                    cmd.AddBound("@is_active", normalized.IsActive);
                    cmd.AddBound("@version", Math.Max(1, normalized.Version));
                    cmd.AddBound("@updated_by", normalized.UpdatedBy);
                    cmd.AddBound("@updated_at", normalized.UpdatedAt.ToUniversalTime(), DbType.DateTimeOffset);
                    await _session.ExecuteNonQueryAsync(cmd, "Classifications.Upsert", ct).ConfigureAwait(false);
                }

                stored = await ReadClassificationInTxAsync(conn, tx, normalized.Scope, normalized.Code, ct).ConfigureAwait(false);
                EnsureVersionAdvancedFrom(expectedVersion, stored?.Version);
                newVersion = await _session.BumpCatalogVersionAsync(conn, tx, 0, 1, ct).ConfigureAwait(false);
                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                throw;
            }
        }

        if (newVersion.HasValue)
        {
            await _session.WriteInvalidator.InvalidateWideAsync(newVersion.Value, ct: ct).ConfigureAwait(false);
            await _session.FlushScopePendingAsync(ct).ConfigureAwait(false);
        }

        return stored ?? normalized;
    }

    /// <summary>
    /// Compare-and-set after the upsert, inside its transaction: the upsert raises the stored version by one (or inserts version 1) against the
    /// latest committed row, so the write is the caller's only when the version it read is exactly one below the stored one. Anything else means a
    /// writer came in between; the exception rolls the write back. A null expectation is an unconditional write.
    /// </summary>
    internal static void EnsureVersionAdvancedFrom(long? expectedVersion, long? storedVersion)
    {
        if (expectedVersion is { } expected && storedVersion != expected + 1)
        {
            throw new Autheris.Application.Common.ResourcePreconditionFailedException();
        }
    }

    public async Task<bool> IsClassificationReferencedAsync(
        string scope,
        string code,
        CancellationToken ct = default)
    {
        var validScope = ClassificationScopes.ValidateScope(scope, allowGlobal: true);
        ValidateClassificationCodeArg(code, nameof(code));

        var sql = ClassificationScopes.IsGlobal(validScope)
            ? ClassificationsSql.CountClassificationReferencesGlobalSql
            : ClassificationsSql.CountClassificationReferencesScopedSql;

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        if (!ClassificationScopes.IsGlobal(validScope))
        {
            cmd.AddBound("@scope", validScope);
        }

        cmd.AddBound("@code", code);
        var count = await _session.ExecuteScalarAsync(cmd, "Classifications.CountReferences", ct).ConfigureAwait(false);
        return count is not null and not DBNull && Convert.ToInt64(count, System.Globalization.CultureInfo.InvariantCulture) > 0;
    }

    public async Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(
        string? tenantScope,
        CancellationToken ct = default)
    {
        var validatedScope = ValidateOptionalScopeFilter(tenantScope);
        var sql = validatedScope is null
            ? ClassificationsSql.SelectMaskRulesGlobalOnlySql
            : ClassificationsSql.SelectMaskRulesScopedSql;

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        if (validatedScope is not null)
        {
            cmd.AddBound("@scope", validatedScope);
        }

        var list = new List<ClassificationMaskRule>();
        await using var reader = await _session.ExecuteReaderAsync(cmd, "Classifications.GetMaskRules", ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(ReadMaskRule(reader));
        }

        return list;
    }

    public async Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(
        string scope,
        string code,
        CancellationToken ct = default)
    {
        var validScope = ClassificationScopes.ValidateScope(scope, allowGlobal: true);
        ValidateMaskRuleCodeArg(code, nameof(code));

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await ReadMaskRuleInTxAsync(conn, null, validScope, code, ct).ConfigureAwait(false);
    }

    public async Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(
        ClassificationMaskRule rule,
        int? expectedVersion,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var validScope = ClassificationScopes.ValidateScope(rule.Scope, allowGlobal: true);
        ValidateMaskRuleCodeArg(rule.Code, nameof(rule));
        var normalized = rule with { Scope = validScope };

        ClassificationMaskRule? stored;
        CatalogVersion? newVersion;
        await using (var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            try
            {
                var upsertSql = _session.Dialect.SelectSql(
                    ClassificationsSql.UpsertMaskRuleSqlPg,
                    ClassificationsSql.UpsertMaskRuleSqlSs);
                await using (var cmd = conn.CreateGovernanceCommand(tx, upsertSql))
                {
                    cmd.AddBound("@scope", normalized.Scope);
                    cmd.AddBound("@code", normalized.Code);
                    cmd.AddBound("@mask_function", ClassificationMaskFunctions.ToCode(normalized.MaskFunction));
                    cmd.AddBound("@params_json", normalized.ParamsJson);
                    cmd.AddBound("@key_ref", normalized.KeyRef);
                    cmd.AddBound("@catalog_text", ClassificationCatalogTextVisibilities.ToCode(normalized.CatalogText));
                    cmd.AddBound("@version", Math.Max(1, normalized.Version));
                    cmd.AddBound("@updated_by", normalized.UpdatedBy);
                    cmd.AddBound("@updated_at", normalized.UpdatedAt.ToUniversalTime(), DbType.DateTimeOffset);
                    await _session.ExecuteNonQueryAsync(cmd, "Classifications.UpsertMaskRule", ct).ConfigureAwait(false);
                }

                stored = await ReadMaskRuleInTxAsync(conn, tx, normalized.Scope, normalized.Code, ct).ConfigureAwait(false);
                EnsureVersionAdvancedFrom(expectedVersion, stored?.Version);
                newVersion = await _session.BumpCatalogVersionAsync(conn, tx, 0, 1, ct).ConfigureAwait(false);
                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                throw;
            }
        }

        await _session.WriteInvalidator.InvalidateWideAsync(newVersion.Value, ct: ct).ConfigureAwait(false);
        await _session.FlushScopePendingAsync(ct).ConfigureAwait(false);
        return stored ?? normalized;
    }

    public async Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(
        string tableColumnId, string? tenantScope = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableColumnId);
        return (await GetColumnClassificationsBatchAsync([tableColumnId], tenantScope, ct).ConfigureAwait(false)).TryGetValue(tableColumnId, out var rows) ? rows : [];
    }

    public async Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(
        string tableColumnId, string? tenantScope = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableColumnId);
        return (await GetColumnMaskOverridesBatchAsync([tableColumnId], tenantScope, ct).ConfigureAwait(false)).TryGetValue(tableColumnId, out var rows) ? rows : [];
    }

    // Issue #1043: the rows of the per-column reads for a set of columns, keyed by table column id (1,000 ids per statement).
    public Task<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>> GetColumnClassificationsBatchAsync(
        IReadOnlyCollection<string> tableColumnIds, string? tenantScope = null, CancellationToken ct = default) =>
        ReadColumnBatchAsync(tableColumnIds, tenantScope, SelectColumnClassificationsBatchPrefix, "Classifications.GetColumnClassifications", static r => new ColumnClassification
        {
            Scope = r.GetString(0), TableColumnId = r.GetString(1), Code = r.GetString(2), Source = r.GetString(3), AssignedBy = r.GetString(4), AssignedAt = r.GetFieldValue<DateTimeOffset>(5)
        }, static c => c.TableColumnId, ct);

    public Task<IReadOnlyDictionary<string, IReadOnlyList<ColumnMaskOverride>>> GetColumnMaskOverridesBatchAsync(
        IReadOnlyCollection<string> tableColumnIds, string? tenantScope = null, CancellationToken ct = default) =>
        ReadColumnBatchAsync(tableColumnIds, tenantScope, SelectColumnMaskOverridesBatchPrefix, "Classifications.GetColumnOverrides", ReadColumnMaskOverride, static o => o.TableColumnId, ct);

    private async Task<IReadOnlyDictionary<string, IReadOnlyList<T>>> ReadColumnBatchAsync<T>(
        IReadOnlyCollection<string> tableColumnIds, string? scopeFilter, string prefix, string fragmentId, Func<DbDataReader, T> map, Func<T, string> columnIdOf, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tableColumnIds);
        var scope = ValidateOptionalScopeFilter(scopeFilter) ?? ClassificationScopes.Global;
        var byColumn = new Dictionary<string, List<T>>(StringComparer.OrdinalIgnoreCase);
        var ids = tableColumnIds.Distinct(StringComparer.Ordinal).ToArray();
        Array.ForEach(ids, static id => ArgumentException.ThrowIfNullOrWhiteSpace(id, nameof(tableColumnIds)));
        if (ids.Length > 0)
        {
            await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
            foreach (var chunk in ConsentSubjectFilter.Chunks(ids))
            {
                var names = new string[chunk.Count];
                for (var i = 0; i < chunk.Count; i++)
                {
                    names[i] = "@c" + i;
                }

                await using var cmd = conn.CreateGovernanceCommand(null, prefix + string.Join(",", names) + SelectColumnBatchSuffix);
                for (var i = 0; i < chunk.Count; i++)
                {
                    cmd.AddBound(names[i], chunk[i]);
                }

                cmd.AddBound("@scope", scope);
                await using var reader = await _session.ExecuteReaderAsync(cmd, fragmentId, ct).ConfigureAwait(false);
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    var row = map(reader);
                    (byColumn.TryGetValue(columnIdOf(row), out var list) ? list : byColumn[columnIdOf(row)] = []).Add(row);
                }
            }
        }

        return byColumn.ToDictionary(static kv => kv.Key, static kv => (IReadOnlyList<T>)kv.Value, StringComparer.OrdinalIgnoreCase);
    }

    public async Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(
        ColumnMaskOverride maskOverride,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(maskOverride);
        var validScope = ClassificationScopes.ValidateScope(maskOverride.Scope, allowGlobal: true);
        ArgumentException.ThrowIfNullOrWhiteSpace(maskOverride.TableColumnId);
        if (maskOverride.Code is not null)
        {
            ValidateClassificationCodeArg(maskOverride.Code, nameof(maskOverride));
        }

        var id = maskOverride.Id == Guid.Empty ? Guid.NewGuid() : maskOverride.Id;
        var normalized = maskOverride with { Id = id, Scope = validScope };

        Guid persistedId;
        TableIdentifier? table;
        CatalogVersion newVersion;
        await using (var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            try
            {
                await LockTableRowAsync(conn, tx, normalized.TableColumnId, ct).ConfigureAwait(false);
                var sql = normalized.Code is null
                    ? _session.Dialect.SelectSql(
                        ClassificationsSql.UpsertColumnMaskOverrideAllSqlPg,
                        ClassificationsSql.UpsertColumnMaskOverrideAllSqlSs)
                    : _session.Dialect.SelectSql(
                        ClassificationsSql.UpsertColumnMaskOverrideWithCodeSqlPg,
                        ClassificationsSql.UpsertColumnMaskOverrideWithCodeSqlSs);
                await using (var cmd = conn.CreateGovernanceCommand(tx, sql))
                {
                    cmd.AddBound("@id", normalized.Id);
                    cmd.AddBound("@scope", normalized.Scope);
                    cmd.AddBound("@table_column_id", normalized.TableColumnId);
                    if (normalized.Code is not null)
                    {
                        cmd.AddBound("@code", normalized.Code);
                    }

                    cmd.AddBound("@mask_function", ClassificationMaskFunctions.ToCode(normalized.MaskFunction));
                    cmd.AddBound("@params_json", normalized.ParamsJson);
                    cmd.AddBound("@key_ref", normalized.KeyRef);
                    cmd.AddBound("@catalog_text", ClassificationCatalogTextVisibilities.ToCode(normalized.CatalogText));
                    cmd.AddBound("@updated_by", normalized.UpdatedBy);
                    cmd.AddBound("@updated_at", normalized.UpdatedAt.ToUniversalTime(), DbType.DateTimeOffset);

                    var rawId = await _session.ExecuteScalarAsync(cmd, "Classifications.UpsertColumnOverride", ct).ConfigureAwait(false);
                    persistedId = rawId is Guid g ? g : Guid.Parse(rawId?.ToString() ?? id.ToString());
                }

                (table, newVersion) = await GovernanceColumnCatalogVersionWriter.BumpColumnVersionAndEpochInTxAsync(
                    _session, conn, tx, normalized.TableColumnId, ct).ConfigureAwait(false);
                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                throw;
            }
        }

        await GovernanceColumnCatalogVersionWriter.PublishAndFlushTableMutationAsync(_session, newVersion, table, ct).ConfigureAwait(false);
        return normalized with { Id = persistedId };
    }

    public async Task<bool> DeleteColumnMaskOverrideAsync(
        string scope,
        string tableColumnId,
        string? code,
        CancellationToken ct = default)
    {
        var validScope = ClassificationScopes.ValidateScope(scope, allowGlobal: true);
        ArgumentException.ThrowIfNullOrWhiteSpace(tableColumnId);
        if (code is not null)
        {
            ValidateClassificationCodeArg(code, nameof(code));
        }

        int affected;
        TableIdentifier? table = null;
        CatalogVersion? newVersion = null;
        await using (var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            try
            {
                await LockTableRowAsync(conn, tx, tableColumnId, ct).ConfigureAwait(false);
                var sql = code is null
                    ? ClassificationsSql.DeleteColumnMaskOverrideAllSql
                    : ClassificationsSql.DeleteColumnMaskOverrideWithCodeSql;
                await using (var cmd = conn.CreateGovernanceCommand(tx, sql))
                {
                    cmd.AddBound("@scope", validScope);
                    cmd.AddBound("@table_column_id", tableColumnId);
                    if (code is not null)
                    {
                        cmd.AddBound("@code", code);
                    }

                    affected = await _session.ExecuteNonQueryAsync(cmd, "Classifications.DeleteColumnOverride", ct).ConfigureAwait(false);
                }

                if (affected > 0)
                {
                    (table, newVersion) = await GovernanceColumnCatalogVersionWriter.BumpColumnVersionAndEpochInTxAsync(
                        _session, conn, tx, tableColumnId, ct).ConfigureAwait(false);
                }

                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                throw;
            }
        }

        if (affected > 0 && newVersion.HasValue)
        {
            await GovernanceColumnCatalogVersionWriter.PublishAndFlushTableMutationAsync(_session, newVersion.Value, table, ct).ConfigureAwait(false);
        }

        return affected > 0;
    }

    private async Task<IReadOnlyList<DataClassification>> ReadClassificationsInternalAsync(
        DbConnection conn,
        DbTransaction? tx,
        string? validatedScope,
        bool includeInactive,
        CancellationToken ct)
    {
        string sql;
        if (validatedScope is null)
        {
            sql = includeInactive
                ? ClassificationsSql.SelectClassificationsAllGlobalOnlySql
                : ClassificationsSql.SelectClassificationsActiveGlobalOnlySql;
        }
        else
        {
            sql = includeInactive
                ? ClassificationsSql.SelectClassificationsAllScopedSql
                : ClassificationsSql.SelectClassificationsActiveScopedSql;
        }

        await using var cmd = conn.CreateGovernanceCommand(tx, sql);
        if (validatedScope is not null)
        {
            cmd.AddBound("@scope", validatedScope);
        }

        if (!includeInactive)
        {
            // Bound as a boolean: PostgreSQL has no boolean = integer operator, so the SQL must not compare is_active with a literal 1.
            cmd.AddBound("@active", true);
        }

        var list = new List<DataClassification>();
        await using var reader = await _session.ExecuteReaderAsync(cmd, "Classifications.List", ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(ReadClassification(reader));
        }

        return list;
    }

    private async Task<DataClassification?> ReadClassificationInTxAsync(
        DbConnection conn,
        DbTransaction? tx,
        string scope,
        string code,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, ClassificationsSql.SelectClassificationByKeySql);
        cmd.AddBound("@scope", scope);
        cmd.AddBound("@code", code);

        await using var reader = await _session.ExecuteReaderAsync(cmd, "Classifications.GetInTx", ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadClassification(reader) : null;
    }

    private async Task<ClassificationMaskRule?> ReadMaskRuleInTxAsync(
        DbConnection conn,
        DbTransaction? tx,
        string scope,
        string code,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, ClassificationsSql.SelectMaskRuleByKeySql);
        cmd.AddBound("@scope", scope);
        cmd.AddBound("@code", code);

        await using var reader = await _session.ExecuteReaderAsync(cmd, "Classifications.GetMaskRule", ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadMaskRule(reader) : null;
    }

    public async Task<TableIdentifier?> GetTableIdentifierByColumnIdAsync(string tableColumnId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableColumnId);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TryReadTableIdentifierByColumnIdAsync(_session, conn, null, tableColumnId, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Takes the row lock of the column's table, the lock a catalog merge holds while it reads the stored masks, so an override
    /// write and a merge of the same table never interleave.
    /// </summary>
    private async Task LockTableRowAsync(DbConnection conn, DbTransaction tx, string tableColumnId, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, _session.Dialect.SelectSql(ClassificationsSql.LockTableByColumnIdSqlPg, ClassificationsSql.LockTableByColumnIdSqlSs));
        cmd.AddBound("@table_column_id", tableColumnId);
        await _session.ExecuteScalarAsync(cmd, "Classifications.LockTable", ct).ConfigureAwait(false);
    }

    internal static async Task<TableIdentifier?> TryReadTableIdentifierByColumnIdAsync(
        IGovernanceDbSession session,
        DbConnection conn,
        DbTransaction? tx,
        string tableColumnId,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, ClassificationsSql.SelectTableIdentifierByColumnIdSql);
        cmd.AddBound("@table_column_id", tableColumnId);

        await using var reader = await session.ExecuteReaderAsync(cmd, "Classifications.ResolveTable", ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return new TableIdentifier(reader.GetString(0), reader.GetString(1), reader.GetString(2));
    }
}
