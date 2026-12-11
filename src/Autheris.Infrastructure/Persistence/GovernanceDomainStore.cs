using System.Data;
using System.Data.Common;
using System.Globalization;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Protection;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence.Dialects;

namespace Autheris.Infrastructure.Persistence;

/// <summary>Dialect-neutral persistence store for governance domains, table assignments, object protection metadata, and tenant governance epochs.</summary>
public sealed partial class GovernanceDomainStore(
    IGovernanceSqlDialect dialect,
    TimeProvider? timeProvider = null,
    IGovernanceChangeNotifier? changeNotifier = null,
    IGovernanceWriteInvalidator? writeInvalidator = null,
    IColumnCatalogVersionWriter? columnCatalogWriter = null) : IGovernanceDomainRepository, IAtomicGovernanceDomainRepository, IGovernanceEpochStore
{
    private const string UnassignedName = "Unassigned";
    private const string UnassignedCreatedBy = "system:governance-domain-store";
    private static readonly string UnassignedId = Guid.Empty.ToString("D");
    private static readonly string[] DangerousContactSchemes = ["javascript:", "vbscript:", "data:", "file:"];

    internal const string ListPgSql = "SELECT id, name, description, contact, owner_group_sid, default_class, visibility, is_system, version, created_at, updated_at FROM GOVERNANCE_DOMAINS WHERE tenant_id = @tenantId ORDER BY name, id LIMIT @limit OFFSET @offset";
    internal const string ListSsSql = "SELECT id, name, description, contact, owner_group_sid, default_class, visibility, is_system, version, created_at, updated_at FROM GOVERNANCE_DOMAINS WHERE tenant_id = @tenantId ORDER BY name, id OFFSET @offset ROWS FETCH NEXT @limit ROWS ONLY";
    internal const string GetSql = "SELECT id, name, description, contact, owner_group_sid, default_class, visibility, is_system, version, created_at, updated_at FROM GOVERNANCE_DOMAINS WHERE tenant_id = @tenantId AND id = @id";
    internal const string ExistsDomainSql = "SELECT 1 FROM GOVERNANCE_DOMAINS WHERE tenant_id = @tenantId AND id = @id";
    internal const string InsertDomainSql = "INSERT INTO GOVERNANCE_DOMAINS (tenant_id, id, name, description, contact, owner_group_sid, default_class, visibility, is_system, version, created_by, created_at, updated_at) VALUES (@tenantId, @id, @name, @description, @contact, @ownerGroupSid, @defaultClass, @visibility, @isSystem, 1, @createdBy, @createdAt, @updatedAt)";
    internal const string UpdateDomainSql = "UPDATE GOVERNANCE_DOMAINS SET name = @name, description = @description, contact = @contact, owner_group_sid = @ownerGroupSid, default_class = @defaultClass, visibility = @visibility, version = @newVersion, updated_at = @updatedAt WHERE tenant_id = @tenantId AND id = @id AND version = @expectedVersion";
    internal const string DeleteDomainTablesByDomainSql = "DELETE FROM GOVERNANCE_DOMAIN_TABLES WHERE tenant_id = @tenantId AND domain_id = @id";
    internal const string DeleteDomainSql = "DELETE FROM GOVERNANCE_DOMAINS WHERE tenant_id = @tenantId AND id = @id AND version = @expectedVersion AND is_system = @isSystemFalse";
    internal const string EnsureUnassignedPgSql = "INSERT INTO GOVERNANCE_DOMAINS (tenant_id, id, name, description, contact, owner_group_sid, default_class, visibility, is_system, version, created_by, created_at, updated_at) VALUES (@tenantId, @id, @name, NULL, NULL, NULL, @defaultClass, @visibility, @isSystem, 1, @createdBy, @createdAt, @updatedAt) ON CONFLICT (tenant_id, id) DO NOTHING";
    internal const string EnsureUnassignedSsSql = "INSERT INTO GOVERNANCE_DOMAINS (tenant_id, id, name, description, contact, owner_group_sid, default_class, visibility, is_system, version, created_by, created_at, updated_at) SELECT @tenantId, @id, @name, NULL, NULL, NULL, @defaultClass, @visibility, @isSystem, 1, @createdBy, @createdAt, @updatedAt WHERE NOT EXISTS (SELECT 1 FROM GOVERNANCE_DOMAINS WHERE tenant_id = @tenantId AND id = @id)";
    internal const string UpsertDomainTablePgSql = "INSERT INTO GOVERNANCE_DOMAIN_TABLES (tenant_id, table_id, domain_id, assigned_by, assigned_at) VALUES (@tenantId, @tableId, @domainId, @assignedBy, @assignedAt) ON CONFLICT (tenant_id, table_id) DO UPDATE SET domain_id = EXCLUDED.domain_id, assigned_by = EXCLUDED.assigned_by, assigned_at = EXCLUDED.assigned_at";
    internal const string UpsertDomainTableSsSql = "MERGE GOVERNANCE_DOMAIN_TABLES WITH (HOLDLOCK) AS target USING (VALUES (@tenantId, @tableId)) AS source (tenant_id, table_id) ON target.tenant_id = source.tenant_id AND target.table_id = source.table_id WHEN MATCHED THEN UPDATE SET domain_id = @domainId, assigned_by = @assignedBy, assigned_at = @assignedAt WHEN NOT MATCHED THEN INSERT (tenant_id, table_id, domain_id, assigned_by, assigned_at) VALUES (@tenantId, @tableId, @domainId, @assignedBy, @assignedAt);";
    internal const string GetProtectionSql = "SELECT column_name, protection_class, mask_category, source FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId ORDER BY column_name";
    internal const string UpsertProtectionPgSql = "INSERT INTO OBJECT_PROTECTION (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) VALUES (@tenantId, @tableId, @columnName, @protectionClass, @maskCategory, @source, @updatedBy, @updatedAt) ON CONFLICT (tenant_id, table_id, column_name) DO UPDATE SET protection_class = EXCLUDED.protection_class, mask_category = EXCLUDED.mask_category, source = EXCLUDED.source, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at";
    internal const string UpsertProtectionSsSql = "MERGE OBJECT_PROTECTION WITH (HOLDLOCK) AS target USING (VALUES (@tenantId, @tableId, @columnName)) AS source (tenant_id, table_id, column_name) ON target.tenant_id = source.tenant_id AND target.table_id = source.table_id AND target.column_name = source.column_name WHEN MATCHED THEN UPDATE SET protection_class = @protectionClass, mask_category = @maskCategory, source = @source, updated_by = @updatedBy, updated_at = @updatedAt WHEN NOT MATCHED THEN INSERT (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) VALUES (@tenantId, @tableId, @columnName, @protectionClass, @maskCategory, @source, @updatedBy, @updatedAt);";
    internal const string MaskCategoryReferencedSql = "SELECT COUNT(*) FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND UPPER(mask_category) = @category";
    internal const string MaskCategoryReferencedAnyTenantSql = "SELECT COUNT(*) FROM OBJECT_PROTECTION WHERE UPPER(mask_category) = @category";
    /// <summary>Protections of one catalog table in any tenant; a protected table restricts the catalog delete (no implicit removal).</summary>
    internal const string CountProtectionsOfTablePgSql = "SELECT COUNT(*) FROM OBJECT_PROTECTION WHERE table_id = @tid";
    internal const string CountProtectionsOfTableSsSql = "SELECT COUNT(*) FROM dbo.OBJECT_PROTECTION WHERE table_id = @tid";
    internal const string DeleteProtectionSql = "DELETE FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = @columnName";
    internal const string ClearColumnClassSql = "UPDATE OBJECT_PROTECTION SET protection_class = NULL, updated_by = @updatedBy, updated_at = @updatedAt WHERE tenant_id = @tenantId AND table_id = @tableId AND LOWER(column_name) = LOWER(@columnName) AND mask_category IS NOT NULL";
    internal const string DeleteEmptyColumnProtectionSql = "DELETE FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND LOWER(column_name) = LOWER(@columnName) AND mask_category IS NULL";
    internal const string GetProtectionBatchSqlPrefix = "SELECT table_id, column_name, protection_class, mask_category, source FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id IN (";
    internal const string GetProtectionBatchSqlSuffix = ") ORDER BY table_id, column_name";
    internal const string GetContainersForTablesSqlPrefix = "SELECT dt.table_id, d.id, d.owner_group_sid, d.default_class, d.visibility FROM GOVERNANCE_DOMAIN_TABLES dt LEFT JOIN GOVERNANCE_DOMAINS d ON d.tenant_id = dt.tenant_id AND d.id = dt.domain_id WHERE dt.tenant_id = @tenantId AND dt.table_id IN (";
    internal const string GetContainersForTablesSqlSuffix = ")";
    internal const string GetUnassignedContainerSql = "SELECT d.id, d.owner_group_sid, d.default_class, d.visibility FROM GOVERNANCE_DOMAINS d WHERE d.tenant_id = @tenantId AND d.id = @unassignedId";
    private const int BatchChunkSize = 500;

    internal const string GetContainerForTableSql = "SELECT d.id, d.owner_group_sid, d.default_class, d.visibility FROM GOVERNANCE_DOMAIN_TABLES dt INNER JOIN GOVERNANCE_DOMAINS d ON d.tenant_id = dt.tenant_id AND d.id = dt.domain_id WHERE dt.tenant_id = @tenantId AND dt.table_id = @tableId UNION ALL SELECT d.id, d.owner_group_sid, d.default_class, d.visibility FROM GOVERNANCE_DOMAINS d WHERE d.tenant_id = @tenantId AND d.id = @unassignedId AND NOT EXISTS (SELECT 1 FROM GOVERNANCE_DOMAIN_TABLES dt WHERE dt.tenant_id = @tenantId AND dt.table_id = @tableId)";
    internal const string ListDomainTableIdsPgSql = "SELECT table_id FROM GOVERNANCE_DOMAIN_TABLES WHERE tenant_id = @tenantId AND domain_id = @domainId ORDER BY table_id LIMIT @limit";
    internal const string ListDomainTableIdsSsSql = "SELECT table_id FROM GOVERNANCE_DOMAIN_TABLES WHERE tenant_id = @tenantId AND domain_id = @domainId ORDER BY table_id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";
    internal const string ListDomainTablesPgSql = "SELECT t.source_name, t.schema_name, t.table_name FROM GOVERNANCE_DOMAIN_TABLES dt INNER JOIN TABLES t ON t.id = dt.table_id WHERE dt.tenant_id = @tenantId AND dt.domain_id = @domainId ORDER BY dt.table_id LIMIT @limit";
    internal const string ListDomainTablesSsSql = "SELECT t.source_name, t.schema_name, t.table_name FROM GOVERNANCE_DOMAIN_TABLES dt INNER JOIN TABLES t ON t.id = dt.table_id WHERE dt.tenant_id = @tenantId AND dt.domain_id = @domainId ORDER BY dt.table_id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";
    internal const string GetEpochSql = "SELECT epoch FROM GOVERNANCE_EPOCHS WHERE tenant_id = @tenantId";
    internal const string BumpEpochPgSql = "INSERT INTO GOVERNANCE_EPOCHS (tenant_id, epoch, updated_at) VALUES (@tenantId, 1, @updatedAt) ON CONFLICT (tenant_id) DO UPDATE SET epoch = GOVERNANCE_EPOCHS.epoch + 1, updated_at = EXCLUDED.updated_at RETURNING epoch";
    internal const string BumpEpochSsSql = "MERGE GOVERNANCE_EPOCHS WITH (HOLDLOCK) AS target USING (VALUES (@tenantId)) AS source (tenant_id) ON target.tenant_id = source.tenant_id WHEN MATCHED THEN UPDATE SET epoch = target.epoch + 1, updated_at = @updatedAt WHEN NOT MATCHED THEN INSERT (tenant_id, epoch, updated_at) VALUES (@tenantId, 1, @updatedAt) OUTPUT inserted.epoch;";

    internal static IReadOnlyList<string> AllSqlTemplates =>
    [
        ListPgSql, ListSsSql, GetSql, ExistsDomainSql, InsertDomainSql, UpdateDomainSql,
        DeleteDomainTablesByDomainSql, DeleteDomainSql, EnsureUnassignedPgSql, EnsureUnassignedSsSql,
        UpsertDomainTablePgSql, UpsertDomainTableSsSql, GetProtectionSql, UpsertProtectionPgSql,
        UpsertProtectionSsSql, DeleteProtectionSql, ClearColumnClassSql, DeleteEmptyColumnProtectionSql,
        GetContainerForTableSql, ListDomainTableIdsPgSql, ListDomainTableIdsSsSql, GetEpochSql, BumpEpochPgSql, BumpEpochSsSql,
        GetProtectionBatchSqlPrefix, GetContainersForTablesSqlPrefix, GetUnassignedContainerSql
    ];

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly IGovernanceWriteInvalidator _writeInvalidator = writeInvalidator ?? new GovernanceWriteInvalidator(changeNotifier: changeNotifier, timeProvider: timeProvider);
    private readonly IColumnCatalogVersionWriter? _columnCatalogWriter = columnCatalogWriter;
    private readonly AsyncLocal<AmbientTxState?> _ambientTx = new();
    private bool IsSqlServer => _dialect is SqlServerGovernanceDialect;

    private sealed class AmbientTxState(DbConnection conn, DbTransaction tx)
    {
        public DbConnection Conn { get; } = conn;
        public DbTransaction Tx { get; } = tx;
        public bool RollbackRequested { get; set; }
        public List<(string TenantId, long Epoch, Guid? TableId, DateTimeOffset OccurredAtUtc)> Notifications { get; } = [];
        public List<Func<Task>> AfterCommit { get; } = [];
    }

    public async Task ExecuteInTransactionAsync(Func<CancellationToken, Task> action, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (_ambientTx.Value is not null)
        {
            await action(ct).ConfigureAwait(false);
            return;
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        var state = new AmbientTxState(conn, tx);
        _ambientTx.Value = state;
        List<(string TenantId, long Epoch, Guid? TableId, DateTimeOffset OccurredAtUtc)>? pendingNotifications = null;
        List<Func<Task>>? pendingAfterCommit = null;
        try
        {
            await action(ct).ConfigureAwait(false);
            if (state.RollbackRequested)
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            }
            else
            {
                await tx.CommitAsync(ct).ConfigureAwait(false);
                pendingNotifications = state.Notifications;
                pendingAfterCommit = state.AfterCommit;
            }
        }
        catch
        {
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            throw;
        }
        finally
        {
            _ambientTx.Value = null;
        }

        if (pendingNotifications is { Count: > 0 })
        {
            foreach (var n in pendingNotifications)
            {
                await BroadcastChangeAsync(n.TenantId, n.Epoch, n.TableId, n.OccurredAtUtc).ConfigureAwait(false);
            }
        }

        if (pendingAfterCommit is { Count: > 0 })
        {
            foreach (var afterCommit in pendingAfterCommit)
            {
                await afterCommit().ConfigureAwait(false);
            }
        }
    }

    public async Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceDomains);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Cmd(conn, null, IsSqlServer ? ListSsSql : ListPgSql, tenantId, ("@limit", Math.Min(limit, IGovernanceDomainRepository.MaxPageSize), DbType.Int32), ("@offset", offset, DbType.Int32));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var items = new List<GovernanceDomain>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(ReadDomain(reader, tenant));
        }

        return items;
    }

    public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceDomains);
        return RunWithReadConnAsync((conn, tx) => ReadByIdAsync(conn, tx, tenantId, tenant, domainId, ct), ct);
    }

    public async Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        var tenantId = RequireTenant(domain.Tenant, GovernanceTable.GovernanceDomains);
        var actorValue = RequireBounded(actor.Value, 256, nameof(actor));
        ArgumentOutOfRangeException.ThrowIfNegative(expectedVersion);
        var norm = NormalizeAndValidateDomain(domain, expectedVersion);
        var now = _time.GetUtcNow().ToUniversalTime();

        try
        {
            var outcome = await RunInTxAsync(async (conn, tx) =>
            {
                if (expectedVersion == 0)
                {
                    await using var ins = Cmd(conn, tx, InsertDomainSql, tenantId, DomainParams(norm, now));
                    ins.AddBound("@isSystem", norm.IsSystemUnassigned, DbType.Boolean);
                    ins.AddBound("@createdBy", actorValue);
                    ins.AddBound("@createdAt", now, DbType.DateTimeOffset);
                    await ins.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                    var createdEpoch = await BumpEpochInTxAsync(conn, tx, tenantId, now, ct).ConfigureAwait(false);
                    var created = norm with { Version = 1, CreatedAt = now, UpdatedAt = now };
                    return (true, (Result: new GovernanceDomainUpsertResult(GovernanceDomainWriteStatus.Created, created), Epoch: createdEpoch));
                }

                await using var upd = Cmd(conn, tx, UpdateDomainSql, tenantId, DomainParams(norm, now));
                upd.AddBound("@newVersion", expectedVersion + 1, DbType.Int32);
                upd.AddBound("@expectedVersion", expectedVersion, DbType.Int32);
                if (await upd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1)
                {
                    var updated = await ReadByIdAsync(conn, tx, tenantId, domain.Tenant, domain.Id, ct).ConfigureAwait(false)
                        ?? norm with { Version = expectedVersion + 1, UpdatedAt = now };
                    var updatedEpoch = await BumpEpochInTxAsync(conn, tx, tenantId, now, ct).ConfigureAwait(false);
                    return (true, (Result: new GovernanceDomainUpsertResult(GovernanceDomainWriteStatus.Updated, updated), Epoch: updatedEpoch));
                }

                var exists = await DomainExistsAsync(conn, tx, tenantId, domain.Id, ct).ConfigureAwait(false);
                var status = exists ? GovernanceDomainWriteStatus.Conflict : GovernanceDomainWriteStatus.NotFound;
                return (false, (Result: new GovernanceDomainUpsertResult(status), Epoch: 0L));
            }, ct).ConfigureAwait(false);

            if (outcome.Result.Succeeded)
            {
                await NotifyChangedAsync(tenantId, outcome.Epoch, null, now).ConfigureAwait(false);
            }

            return outcome.Result;
        }
        catch (DbException ex) when (_dialect.IsUniqueViolation(ex))
        {
            return new GovernanceDomainUpsertResult(GovernanceDomainWriteStatus.Conflict);
        }
    }

    public async Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceDomains);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(expectedVersion);
        if (domainId == Guid.Empty)
        {
            throw new InvalidOperationException("System Unassigned domain cannot be deleted.");
        }

        var now = _time.GetUtcNow().ToUniversalTime();
        var (deleted, epoch) = await RunInTxAsync(async (conn, tx) =>
        {
            await using (var unassign = Cmd(conn, tx, DeleteDomainTablesByDomainSql, tenantId, ("@id", domainId.ToString("D"), null)))
            {
                await unassign.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await using var del = Cmd(conn, tx, DeleteDomainSql, tenantId, ("@id", domainId.ToString("D"), null), ("@expectedVersion", expectedVersion, DbType.Int32), ("@isSystemFalse", false, DbType.Boolean));
            if (await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false) != 1)
            {
                return (false, (false, 0L));
            }

            var bumped = await BumpEpochInTxAsync(conn, tx, tenantId, now, ct).ConfigureAwait(false);
            return (true, (true, bumped));
        }, ct).ConfigureAwait(false);

        if (deleted)
        {
            await NotifyChangedAsync(tenantId, epoch, null, now).ConfigureAwait(false);
        }

        return deleted;
    }

    public async Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceDomains);
        var now = _time.GetUtcNow().ToUniversalTime();

        try
        {
            var (inserted, epoch, loaded) = await RunInTxAsync(async (conn, tx) =>
            {
                await using var cmd = Cmd(conn, tx, IsSqlServer ? EnsureUnassignedSsSql : EnsureUnassignedPgSql, tenantId,
                    ("@id", UnassignedId, null), ("@name", UnassignedName, null), ("@defaultClass", ProtectionClass.Confidential.ToCanonicalName(), null),
                    ("@visibility", "ON_REQUEST", null), ("@isSystem", true, DbType.Boolean), ("@createdBy", UnassignedCreatedBy, null),
                    ("@createdAt", now, DbType.DateTimeOffset), ("@updatedAt", now, DbType.DateTimeOffset));
                var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                var bumped = affected > 0 ? await BumpEpochInTxAsync(conn, tx, tenantId, now, ct).ConfigureAwait(false) : 0L;
                var row = await ReadByIdAsync(conn, tx, tenantId, tenant, Guid.Empty, ct).ConfigureAwait(false);
                return (affected > 0, (affected > 0, bumped, row));
            }, ct).ConfigureAwait(false);

            if (inserted)
            {
                await NotifyChangedAsync(tenantId, epoch, null, now).ConfigureAwait(false);
            }

            if (loaded is not null)
            {
                return loaded;
            }
        }
        catch (DbException ex) when (_dialect.IsUniqueViolation(ex))
        {
            // Concurrent caller created the system Unassigned row first.
        }

        await using var readConn = await OpenAsync(ct).ConfigureAwait(false);
        return await ReadByIdAsync(readConn, null, tenantId, tenant, Guid.Empty, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("System Unassigned domain could not be loaded.");
    }

    public async Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceDomainTables);
        ArgumentNullException.ThrowIfNull(tableIds);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(tableIds.Count, IGovernanceDomainRepository.MaxBatchAssignCount);
        var actorValue = RequireBounded(actor.Value, 256, nameof(actor));
        var ordered = tableIds.Distinct().ToList();
        if (ordered.Any(id => id == Guid.Empty))
        {
            throw new ArgumentException("TableId cannot be empty.", nameof(tableIds));
        }

        var now = _time.GetUtcNow().ToUniversalTime();
        var (changed, epoch) = await RunInTxAsync(async (conn, tx) =>
        {
            if (!await DomainExistsAsync(conn, tx, tenantId, domainId, ct).ConfigureAwait(false))
            {
                throw new KeyNotFoundException($"Governance domain '{domainId}' was not found for tenant.");
            }

            if (ordered.Count == 0)
            {
                return (false, (false, 0L));
            }

            await using var cmd = Cmd(conn, tx, IsSqlServer ? UpsertDomainTableSsSql : UpsertDomainTablePgSql, tenantId,
                ("@domainId", domainId.ToString("D"), null), ("@assignedBy", actorValue, null), ("@assignedAt", now, DbType.DateTimeOffset));
            var tableIdParam = cmd.AddBound("@tableId", string.Empty);
            foreach (var tableId in ordered)
            {
                tableIdParam.Value = tableId.ToString("D");
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            var bumped = await BumpEpochInTxAsync(conn, tx, tenantId, now, ct).ConfigureAwait(false);
            return (true, (true, bumped));
        }, ct).ConfigureAwait(false);

        if (changed)
        {
            Guid? singleTable = ordered.Count == 1 ? ordered[0] : null;
            await NotifyChangedAsync(tenantId, epoch, singleTable, now).ConfigureAwait(false);
        }
    }

    public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
    {
        var tenantId = RequireTableScope(tenant, tableId, GovernanceTable.ObjectProtection);
        return RunWithReadConnAsync(async (conn, tx) =>
        {
            await using var cmd = Cmd(conn, tx, GetProtectionSql, tenantId, ("@tableId", tableId.ToString("D"), null));
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            var acc = new ProtectionAccumulator();
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                acc.Add(reader, 0);
            }

            return acc.Result();
        }, ct);
    }

    public async Task<IReadOnlyDictionary<Guid, (ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)>> GetProtectionBatchAsync(
        TenantId tenant, IReadOnlyCollection<Guid> tableIds, CancellationToken ct = default)
    {
        var (tenantId, ids) = RequireBatchScope(tenant, tableIds, GovernanceTable.ObjectProtection);
        var accumulators = ids.ToDictionary(static id => id, static _ => new ProtectionAccumulator());
        if (ids.Count > 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            foreach (var chunk in ids.Chunk(BatchChunkSize))
            {
                await using var cmd = Cmd(conn, null, string.Empty, tenantId);
                cmd.CommandText = GetProtectionBatchSqlPrefix + BindTableIds(cmd, chunk) + GetProtectionBatchSqlSuffix;
                await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (Guid.TryParse(reader.GetString(0), out var id) && accumulators.TryGetValue(id, out var acc))
                    {
                        acc.Add(reader, 1);
                    }
                }
            }
        }

        return accumulators.ToDictionary(static kv => kv.Key, static kv => kv.Value.Result());
    }

    public async Task SetTableProtectionAsync(TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default)
    {
        var (tenantId, _, normProt, actorValue) = ValidateProtectionWrite(tenant, tableId, string.Empty, protection, actor);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(clearColumns?.Count ?? 0, IGovernanceDomainRepository.MaxBatchAssignCount);
        var clear = (clearColumns ?? []).Select(c => RequireBounded(c, 256, nameof(clearColumns))).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var now = _time.GetUtcNow().ToUniversalTime();
        var epoch = await RunInTxAsync(async (conn, tx) =>
        {
            await WriteProtectionAsync(conn, tx, tenantId, tableId, string.Empty, normProt, actorValue, now, ct).ConfigureAwait(false);
            if (clear.Count > 0)
            {
                await using var upd = Cmd(conn, tx, ClearColumnClassSql, tenantId, ("@tableId", tableId.ToString("D"), null), ("@updatedBy", actorValue, null), ("@updatedAt", now, DbType.DateTimeOffset));
                var updCol = upd.AddBound("@columnName", string.Empty);
                await using var del = Cmd(conn, tx, DeleteEmptyColumnProtectionSql, tenantId, ("@tableId", tableId.ToString("D"), null));
                var delCol = del.AddBound("@columnName", string.Empty);
                foreach (var col in clear)
                {
                    updCol.Value = col;
                    await upd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                    delCol.Value = col;
                    await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }
            }

            var bumped = await BumpEpochInTxAsync(conn, tx, tenantId, now, ct).ConfigureAwait(false);
            return (true, bumped);
        }, ct).ConfigureAwait(false);

        await NotifyChangedAsync(tenantId, epoch, tableId, now).ConfigureAwait(false);
    }

    public async Task<bool> IsMaskCategoryReferencedAsync(TenantId? tenant, string category, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(category);
        var normalized = category.Trim().ToUpperInvariant();
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = tenant is { } scoped
            ? Cmd(conn, null, MaskCategoryReferencedSql, scoped.Value, ("@category", normalized, null))
            : conn.CreateCommand();
        if (tenant is null)
        {
            // Retiring a global category: a reference in any tenant keeps it in use.
            cmd.CommandText = MaskCategoryReferencedAnyTenantSql;
            cmd.AddBound("@category", normalized);
        }

        var count = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return count is not null and not DBNull && Convert.ToInt64(count, CultureInfo.InvariantCulture) > 0;
    }

    public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
    {
        var tenantId = RequireTableScope(tenant, tableId, GovernanceTable.GovernanceDomainTables);
        return RunWithReadConnAsync(async (conn, tx) =>
        {
            await using var cmd = Cmd(conn, tx, GetContainerForTableSql, tenantId, ("@tableId", tableId.ToString("D"), null), ("@unassignedId", UnassignedId, null));
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadContainer(reader, 0) : ContainerDefaults.Unassigned;
        }, ct);
    }

    /// <summary>
    /// Same result per table as <see cref="GetContainerForTableAsync"/>: the assigned domain (the Unassigned sentinel when its domain row
    /// is missing); for a table without assignment the tenant's Unassigned domain row, else <see cref="ContainerDefaults.Unassigned"/>.
    /// </summary>
    public async Task<IReadOnlyDictionary<Guid, ContainerDefaults>> GetContainersForTablesAsync(
        TenantId tenant, IReadOnlyCollection<Guid> tableIds, CancellationToken ct = default)
    {
        var (tenantId, ids) = RequireBatchScope(tenant, tableIds, GovernanceTable.GovernanceDomainTables);
        var result = new Dictionary<Guid, ContainerDefaults>(ids.Count);
        if (ids.Count == 0)
        {
            return result;
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        foreach (var chunk in ids.Chunk(BatchChunkSize))
        {
            await using var cmd = Cmd(conn, null, string.Empty, tenantId);
            cmd.CommandText = GetContainersForTablesSqlPrefix + BindTableIds(cmd, chunk) + GetContainersForTablesSqlSuffix;
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                // An assignment whose domain row is missing resolves to the Unassigned sentinel, as the per-table read does.
                if (Guid.TryParse(reader.GetString(0), out var id))
                {
                    result.TryAdd(id, reader.IsDBNull(1) ? ContainerDefaults.Unassigned : ReadContainer(reader, 1));
                }
            }
        }

        if (result.Count < ids.Count)
        {
            await using var cmd = Cmd(conn, null, GetUnassignedContainerSql, tenantId, ("@unassignedId", UnassignedId, null));
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            var unassigned = await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadContainer(reader, 0) : ContainerDefaults.Unassigned;
            foreach (var id in ids)
            {
                result.TryAdd(id, unassigned);
            }
        }

        return result;
    }

    private static ContainerDefaults ReadContainer(DbDataReader reader, int o)
    {
        var ownerSid = reader.IsDBNull(o + 1) || string.IsNullOrWhiteSpace(reader.GetString(o + 1)) ? (Sid?)null : new Sid(reader.GetString(o + 1));
        ProtectionClass? defaultClass = reader.IsDBNull(o + 2) ? null : ProtectionClassExtensions.ParseStoredOrConfidential(reader.GetString(o + 2));
        return new ContainerDefaults(
            new(ContainerKind.Domain, Guid.Parse(reader.GetString(o))),
            ownerSid,
            defaultClass,
            CatalogVisibilityModeExtensions.ParseStoredOrOnRequest(reader.IsDBNull(o + 3) ? null : reader.GetString(o + 3)),
            IsValid: true);
    }

    private static string BindTableIds(DbCommand cmd, Guid[] ids)
    {
        var names = new string[ids.Length];
        for (var i = 0; i < ids.Length; i++)
        {
            names[i] = "@tid" + i.ToString(CultureInfo.InvariantCulture);
            cmd.AddBound(names[i], ids[i].ToString("D"));
        }

        return string.Join(",", names);
    }

    private static (string TenantId, List<Guid> Ids) RequireBatchScope(TenantId tenant, IReadOnlyCollection<Guid> tableIds, GovernanceTable table)
    {
        ArgumentNullException.ThrowIfNull(tableIds);
        var tenantId = RequireTenant(tenant, table);
        var ids = tableIds.Distinct().ToList();
        return ids.Contains(Guid.Empty)
            ? throw new ArgumentException("TableId cannot be empty.", nameof(tableIds))
            : (tenantId, ids);
    }

    /// <summary>Merges OBJECT_PROTECTION rows of one table (empty column name = table row) like the per-table read always has.</summary>
    private sealed class ProtectionAccumulator
    {
        private readonly Dictionary<string, ObjectProtection> _columns = new(StringComparer.OrdinalIgnoreCase);
        private ObjectProtection? _table;

        public void Add(DbDataReader reader, int o)
        {
            var col = reader.GetString(o);
            ProtectionClass? cls = reader.IsDBNull(o + 1) ? null : ProtectionClassExtensions.ParseStoredOrConfidential(reader.GetString(o + 1));
            var mask = reader.IsDBNull(o + 2) || string.IsNullOrWhiteSpace(reader.GetString(o + 2)) || string.Equals(reader.GetString(o + 2).Trim(), "PUBLIC", StringComparison.OrdinalIgnoreCase)
                ? null
                : reader.GetString(o + 2).Trim();
            var source = reader.FieldCount > o + 3 && !reader.IsDBNull(o + 3) ? reader.GetString(o + 3) : null;
            var prot = new ObjectProtection(cls, mask, source);
            if (col.Length == 0)
            {
                _table = prot;
            }
            else
            {
                _columns[col] = _columns.TryGetValue(col, out var ex)
                    ? new(ex.Class is { } a && cls is { } b ? ProtectionClassExtensions.Max(a, b) : ex.Class ?? cls, ex.MaskCategory ?? mask, HigherRanked(ex.Source, source))
                    : prot;
            }
        }

        private static string? HigherRanked(string? a, string? b) =>
            ClassificationSource.Rank(a) >= ClassificationSource.Rank(b) ? a : b;

        public (ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns) Result() => (_table, _columns.AsReadOnly());
    }

    public async Task<IReadOnlyList<Guid>> ListDomainTableIdsAsync(TenantId tenant, Guid domainId, int limit, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceDomainTables);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Cmd(
            conn, null, IsSqlServer ? ListDomainTableIdsSsSql : ListDomainTableIdsPgSql, tenantId,
            ("@domainId", domainId.ToString("D"), null),
            ("@limit", Math.Min(limit, IGovernanceDomainRepository.MaxPageSize * 10), DbType.Int32));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var ids = new List<Guid>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (Guid.TryParse(reader.GetString(0), out var id))
            {
                ids.Add(id);
            }
        }

        return ids;
    }

    public async Task<IReadOnlyList<TableIdentifier>> ListDomainTablesAsync(TenantId tenant, Guid domainId, int limit, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceDomainTables);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Cmd(
            conn, null, IsSqlServer ? ListDomainTablesSsSql : ListDomainTablesPgSql, tenantId,
            ("@domainId", domainId.ToString("D"), null),
            ("@limit", Math.Min(limit, IGovernanceDomainRepository.MaxPageSize * 10), DbType.Int32));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var tables = new List<TableIdentifier>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (TableIdentifier.TryCreate(reader.GetString(0), reader.GetString(1), reader.GetString(2), out var table))
            {
                tables.Add(table);
            }
        }

        return tables;
    }

    public async Task<long> GetEpochAsync(TenantId tenant, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceEpochs);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Cmd(conn, null, GetEpochSql, tenantId);
        var scalar = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    public async Task<long> BumpEpochAsync(TenantId tenant, CancellationToken ct = default)
    {
        var tenantId = RequireTenant(tenant, GovernanceTable.GovernanceEpochs);
        var now = _time.GetUtcNow().ToUniversalTime();
        var epoch = await RunInTxAsync(async (conn, tx) =>
        {
            var bumped = await BumpEpochInTxAsync(conn, tx, tenantId, now, ct).ConfigureAwait(false);
            return (true, bumped);
        }, ct).ConfigureAwait(false);

        await NotifyChangedAsync(tenantId, epoch, null, now).ConfigureAwait(false);
        return epoch;
    }

    private async Task<long> BumpEpochInTxAsync(DbConnection conn, DbTransaction tx, string tenantId, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = Cmd(conn, tx, IsSqlServer ? BumpEpochSsSql : BumpEpochPgSql, tenantId, ("@updatedAt", now, DbType.DateTimeOffset));
        var scalar = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        if (scalar is null or DBNull)
        {
            throw new InvalidOperationException("Governance epoch increment returned no value.");
        }

        return Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private Task NotifyChangedAsync(string tenantId, long epoch, Guid? tableId, DateTimeOffset occurredAtUtc)
    {
        if (_ambientTx.Value is { } state)
        {
            state.Notifications.Add((tenantId, epoch, tableId, occurredAtUtc));
            return Task.CompletedTask;
        }

        return BroadcastChangeAsync(tenantId, epoch, tableId, occurredAtUtc);
    }

    private Task BroadcastChangeAsync(string tenantId, long epoch, Guid? tableId, DateTimeOffset occurredAtUtc) =>
        _writeInvalidator.InvalidateWideAsync(
            TenantId.TryParse(tenantId, out var parsed) ? parsed : (TenantId?)null,
            governanceEpoch: epoch,
            tableId: tableId,
            occurredAtUtc: occurredAtUtc,
            ct: CancellationToken.None);

    private async Task<T> RunWithReadConnAsync<T>(Func<DbConnection, DbTransaction?, Task<T>> work, CancellationToken ct)
    {
        if (_ambientTx.Value is { } state)
        {
            return await work(state.Conn, state.Tx).ConfigureAwait(false);
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        return await work(conn, null).ConfigureAwait(false);
    }

    private async Task<DbConnection> OpenAsync(CancellationToken ct)
    {
        var conn = _dialect.CreateConnection();
        try { await conn.OpenAsync(ct).ConfigureAwait(false); return conn; }
        catch { await conn.DisposeAsync().ConfigureAwait(false); throw; }
    }

    private async Task<T> RunInTxAsync<T>(Func<DbConnection, DbTransaction, Task<(bool Commit, T Result)>> work, CancellationToken ct)
    {
        if (_ambientTx.Value is { } state)
        {
            var (commit, result) = await work(state.Conn, state.Tx).ConfigureAwait(false);
            if (!commit)
            {
                state.RollbackRequested = true;
            }

            return result;
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var (commit, result) = await work(conn, tx).ConfigureAwait(false);
            if (commit)
            {
                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            else
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            }

            return result;
        }
        catch
        {
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            throw;
        }
    }

    private static DbCommand Cmd(DbConnection conn, DbTransaction? tx, string sql, string tenantId, params (string Name, object? Value, DbType? Type)[] parameters)
    {
        var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.AddBound("@tenantId", tenantId);
        foreach (var (name, value, type) in parameters)
        {
            cmd.AddBound(name, value, type);
        }

        return cmd;
    }

    private static async Task<bool> DomainExistsAsync(DbConnection conn, DbTransaction? tx, string tenantId, Guid domainId, CancellationToken ct)
    {
        await using var cmd = Cmd(conn, tx, ExistsDomainSql, tenantId, ("@id", domainId.ToString("D"), null));
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null and not DBNull;
    }

    private static async Task<GovernanceDomain?> ReadByIdAsync(DbConnection conn, DbTransaction? tx, string tenantId, TenantId tenant, Guid domainId, CancellationToken ct)
    {
        await using var cmd = Cmd(conn, tx, GetSql, tenantId, ("@id", domainId.ToString("D"), null));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadDomain(reader, tenant) : null;
    }

    private static GovernanceDomain ReadDomain(DbDataReader r, TenantId tenant) => new(
        Guid.Parse(r.GetString(0)),
        tenant,
        r.GetString(1),
        r.IsDBNull(2) ? null : r.GetString(2),
        r.IsDBNull(3) ? null : r.GetString(3),
        r.IsDBNull(4) || string.IsNullOrWhiteSpace(r.GetString(4)) ? (Sid?)null : new Sid(r.GetString(4)),
        r.IsDBNull(5) ? null : ProtectionClassExtensions.ParseStoredOrConfidential(r.GetString(5)),
        CatalogVisibilityModeExtensions.ParseStoredOrOnRequest(r.IsDBNull(6) ? null : r.GetString(6)),
        r.GetBoolean(7),
        r.GetInt32(8),
        r.GetFieldValue<DateTimeOffset>(9),
        r.GetFieldValue<DateTimeOffset>(10));

    private static (string, object?, DbType?)[] DomainParams(GovernanceDomain d, DateTimeOffset updatedAt) =>
    [
        ("@id", d.Id.ToString("D"), null),
        ("@name", d.Name, null),
        ("@description", (object?)d.Description ?? DBNull.Value, DbType.String),
        ("@contact", (object?)d.Contact ?? DBNull.Value, DbType.String),
        ("@ownerGroupSid", (object?)d.OwnerGroupSid?.Value ?? DBNull.Value, DbType.String),
        ("@defaultClass", (object?)d.DefaultClass?.NormalizeOrConfidential().ToCanonicalName() ?? DBNull.Value, DbType.String),
        ("@visibility", d.Visibility == CatalogVisibilityMode.Open ? "OPEN" : "ON_REQUEST", null),
        ("@updatedAt", updatedAt, DbType.DateTimeOffset)
    ];

    private async Task WriteProtectionAsync(DbConnection conn, DbTransaction? tx, string tenantId, Guid tableId, string col, ObjectProtection p, string actor, DateTimeOffset now, CancellationToken ct)
    {
        if (p.Class is null && p.MaskCategory is null)
        {
            await using var del = Cmd(conn, tx, DeleteProtectionSql, tenantId, ("@tableId", tableId.ToString("D"), null), ("@columnName", col, null));
            await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return;
        }

        await using var cmd = Cmd(conn, tx, IsSqlServer ? UpsertProtectionSsSql : UpsertProtectionPgSql, tenantId,
            ("@tableId", tableId.ToString("D"), null), ("@columnName", col, null),
            ("@protectionClass", (object?)p.Class?.ToCanonicalName() ?? DBNull.Value, DbType.String),
            ("@maskCategory", (object?)p.MaskCategory ?? DBNull.Value, DbType.String), ("@source", ClassificationSource.Admin, null), ("@updatedBy", actor, null), ("@updatedAt", now, DbType.DateTimeOffset));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static string RequireTenant(TenantId tenant, GovernanceTable table) =>
        TenantId.TryParse(TenantScope.RequireTenant(tenant, table.ToSqlName()).Value, out var valid)
            ? valid.Value
            : throw new ArgumentException("A valid non-reserved TenantId is required.", nameof(tenant));

    private static string RequireTableScope(TenantId tenant, Guid tableId, GovernanceTable table) =>
        tableId == Guid.Empty ? throw new ArgumentException("TableId cannot be empty.", nameof(tableId)) : RequireTenant(tenant, table);

    private static (string TenantId, string Column, ObjectProtection Protection, string Actor) ValidateProtectionWrite(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor)
    {
        var tenantId = RequireTableScope(tenant, tableId, GovernanceTable.ObjectProtection);
        ArgumentNullException.ThrowIfNull(column);
        ArgumentNullException.ThrowIfNull(protection);
        var maskResult = ProtectionWriteValidator.ValidateMaskCategory(protection.MaskCategory);
        if (!maskResult.IsValid)
        {
            throw new ArgumentException(maskResult.ErrorMessage, nameof(protection));
        }

        return (
            tenantId,
            column.Length == 0 ? string.Empty : RequireBounded(column, 256, nameof(column)),
            new ObjectProtection(protection.Class?.NormalizeOrConfidential(), maskResult.NormalizedProtection?.MaskCategory),
            RequireBounded(actor.Value, 256, nameof(actor)));
    }

    /// <summary>
    /// SQL of the rank-aware column classification write. The rank expression exists once (<see cref="RankOf"/>); every dialect and every write
    /// statement composes it, so an unknown or NULL stored source ranks as manual (3) everywhere. Each write statement carries the blocker
    /// predicate (a higher-ranked row exists for the column in either table) and the rank guard on the conflicting or matched row, so the
    /// precedence decision is made by the statement itself and never from a prior read.
    /// </summary>
    internal static class ColumnClassificationSql
    {
        /// <summary>Rank of the source column of <paramref name="alias"/>: INGESTION 1, PROPOSAL 2, anything else 3.</summary>
        internal static string RankOf(string alias) =>
            "CASE " + alias + ".source WHEN 'INGESTION' THEN 1 WHEN 'PROPOSAL' THEN 2 ELSE 3 END";

        /// <summary>True when a row of higher rank than @rank exists for the column (any tenant when @global = 1).</summary>
        internal static readonly string Blocker =
            "EXISTS (SELECT 1 FROM COLUMN_CLASSIFICATIONS bc WHERE bc.table_column_id = @colId AND (@global = 1 OR bc.scope IN ('*', @blockTenant)) AND " + RankOf("bc") + " > @rank) "
            + "OR EXISTS (SELECT 1 FROM OBJECT_PROTECTION bp WHERE bp.table_id = @tableId AND LOWER(bp.column_name) = LOWER(@col) AND (@global = 1 OR bp.tenant_id = @blockTenant) AND " + RankOf("bp") + " > @rank)";

        internal const string SetLockTimeoutPgSql = "SET LOCAL lock_timeout = '10s'";
        internal const string SetLockTimeoutSsSql = "SET LOCK_TIMEOUT 10000";

        /// <summary>SET LOCK_TIMEOUT is session scoped on SQL Server: the previous value is read first and restored after the locked section.</summary>
        internal const string ReadLockTimeoutSsSql = "SELECT @@LOCK_TIMEOUT";

        internal static string RestoreLockTimeoutSsSql(long previousMilliseconds) =>
            "SET LOCK_TIMEOUT " + previousMilliseconds.ToString(System.Globalization.CultureInfo.InvariantCulture);

        internal const string LockColumnPgSql = "SELECT table_id, column_name FROM TABLE_COLUMNS WHERE id = @colId FOR UPDATE";
        internal const string LockColumnSsSql = "SELECT table_id, column_name FROM TABLE_COLUMNS WITH (UPDLOCK, HOLDLOCK, ROWLOCK) WHERE id = @colId";

        internal const string ReadCodesSql = "SELECT scope, code, source FROM COLUMN_CLASSIFICATIONS WHERE table_column_id = @colId AND scope = @scope ORDER BY code";
        internal const string ReadTableProtectionSnapshotSql = "SELECT protection_class, mask_category, source FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = @col";

        internal const string ReadProtectionSql = "SELECT protection_class, mask_category, source FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = @col";

        internal static readonly string BlockedProbeSql = "SELECT CASE WHEN (" + Blocker + ") THEN 1 ELSE 0 END";

        internal static readonly string UpsertCodePgSql =
            "INSERT INTO COLUMN_CLASSIFICATIONS (scope, table_column_id, code, source, assigned_by, assigned_at) "
            + "SELECT @scope, @colId, @code, @source, @by, @at WHERE NOT (" + Blocker + ") "
            + "ON CONFLICT (scope, table_column_id, code) DO UPDATE SET source = EXCLUDED.source, assigned_by = EXCLUDED.assigned_by, assigned_at = EXCLUDED.assigned_at "
            + "WHERE " + RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank AND " + OwnSourceKeep("COLUMN_CLASSIFICATIONS");

        internal static readonly string UpsertCodeSsSql =
            "MERGE COLUMN_CLASSIFICATIONS WITH (HOLDLOCK) AS t "
            + "USING (SELECT @scope AS scope, @colId AS table_column_id, @code AS code WHERE NOT (" + Blocker + ")) AS s "
            + "ON t.scope = s.scope AND t.table_column_id = s.table_column_id AND t.code = s.code "
            + "WHEN MATCHED AND " + RankOf("t") + " <= @rank AND " + OwnSourceKeep("t") + " THEN UPDATE SET source = @source, assigned_by = @by, assigned_at = @at "
            + "WHEN NOT MATCHED THEN INSERT (scope, table_column_id, code, source, assigned_by, assigned_at) VALUES (@scope, @colId, @code, @source, @by, @at);";

        /// <summary>
        /// An automated writer (@ownOnly = 1) replaces only a lower-ranked row or a row it wrote itself, so an equal-rank manual row of another
        /// source (an ADMIN row against the product sync) keeps its row and its source.
        /// </summary>
        internal static string OwnSourceKeep(string alias) =>
            "(@ownOnly = 0 OR " + RankOf(alias) + " < @rank OR " + alias + ".source = @source)";

        private static readonly string DeleteCodeGuard =
            " AND " + RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank AND NOT (" + Blocker + ") AND (@ownOnly = 0 OR source = @source)";

        internal static readonly string DeleteCodeSql =
            "DELETE FROM COLUMN_CLASSIFICATIONS WHERE scope = @scope AND table_column_id = @colId AND code = @code" + DeleteCodeGuard;

        internal static readonly string DeleteCodesNotInPrefix =
            "DELETE FROM COLUMN_CLASSIFICATIONS WHERE scope = @scope AND table_column_id = @colId";

        /// <summary>Appends the guard to <see cref="DeleteCodesNotInPrefix"/> (after the optional NOT IN list).</summary>
        internal static readonly string DeleteCodesGuardSuffix = DeleteCodeGuard;

        internal static readonly string UpsertProtectionPgSql =
            "INSERT INTO OBJECT_PROTECTION (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) "
            + "SELECT @tenantId, @tableId, @col, @protectionClass, @maskCategory, @source, @by, @at WHERE NOT (" + Blocker + ") "
            + "ON CONFLICT (tenant_id, table_id, column_name) DO UPDATE SET protection_class = EXCLUDED.protection_class, mask_category = EXCLUDED.mask_category, source = EXCLUDED.source, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at "
            + "WHERE " + RankOf("OBJECT_PROTECTION") + " <= @rank AND " + OwnSourceKeep("OBJECT_PROTECTION");

        internal static readonly string UpsertProtectionSsSql =
            "MERGE OBJECT_PROTECTION WITH (HOLDLOCK) AS t "
            + "USING (SELECT @tenantId AS tenant_id, @tableId AS table_id, @col AS column_name WHERE NOT (" + Blocker + ")) AS s "
            + "ON t.tenant_id = s.tenant_id AND t.table_id = s.table_id AND t.column_name = s.column_name "
            + "WHEN MATCHED AND " + RankOf("t") + " <= @rank AND " + OwnSourceKeep("t") + " THEN UPDATE SET protection_class = @protectionClass, mask_category = @maskCategory, source = @source, updated_by = @by, updated_at = @at "
            + "WHEN NOT MATCHED THEN INSERT (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) VALUES (@tenantId, @tableId, @col, @protectionClass, @maskCategory, @source, @by, @at);";

        internal static readonly string DeleteProtectionSql =
            "DELETE FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = @col AND " + RankOf("OBJECT_PROTECTION") + " <= @rank AND NOT (" + Blocker + ") AND (@ownOnly = 0 OR source = @source)";

        // Table protection (the table row has column_name = ''). Column rows never block a table write, so none of these statements carries
        // the blocker predicate; the rank guard and the own-source keep sit on the conflicting or matched row itself.
        internal const string LockTablePgSql = "SELECT id FROM TABLES WHERE id = @tableId FOR UPDATE";
        internal const string LockTableSsSql = "SELECT id FROM TABLES WITH (UPDLOCK, HOLDLOCK, ROWLOCK) WHERE id = @tableId";

        internal const string ReadColumnOverridesSql =
            "SELECT column_name, protection_class FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name <> '' AND protection_class IS NOT NULL ORDER BY column_name";

        internal static readonly string UpsertTableProtectionPgSql =
            "INSERT INTO OBJECT_PROTECTION (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) "
            + "VALUES (@tenantId, @tableId, '', @protectionClass, @maskCategory, @source, @by, @at) "
            + "ON CONFLICT (tenant_id, table_id, column_name) DO UPDATE SET protection_class = EXCLUDED.protection_class, mask_category = EXCLUDED.mask_category, source = EXCLUDED.source, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at "
            + "WHERE " + RankOf("OBJECT_PROTECTION") + " <= @rank AND " + OwnSourceKeep("OBJECT_PROTECTION");

        internal static readonly string UpsertTableProtectionSsSql =
            "MERGE OBJECT_PROTECTION WITH (HOLDLOCK) AS t "
            + "USING (SELECT @tenantId AS tenant_id, @tableId AS table_id, '' AS column_name) AS s "
            + "ON t.tenant_id = s.tenant_id AND t.table_id = s.table_id AND t.column_name = s.column_name "
            + "WHEN MATCHED AND " + RankOf("t") + " <= @rank AND " + OwnSourceKeep("t") + " THEN UPDATE SET protection_class = @protectionClass, mask_category = @maskCategory, source = @source, updated_by = @by, updated_at = @at "
            + "WHEN NOT MATCHED THEN INSERT (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) VALUES (@tenantId, @tableId, '', @protectionClass, @maskCategory, @source, @by, @at);";

        /// <summary>Removes the table row (back to the container default) when the writer outranks or equals its source.</summary>
        internal static readonly string DeleteTableProtectionSql =
            "DELETE FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = '' AND " + RankOf("OBJECT_PROTECTION") + " <= @rank AND " + OwnSourceKeep("OBJECT_PROTECTION");

        /// <summary>Protection class order of the class column of <paramref name="alias"/> (unknown values rank as CONFIDENTIAL, like the parser).</summary>
        internal static string ClassRankOf(string alias) =>
            "CASE UPPER(" + alias + ".protection_class) WHEN 'PUBLIC' THEN 0 WHEN 'INTERNAL' THEN 1 WHEN 'CONFIDENTIAL' THEN 2 WHEN 'SECRET' THEN 3 ELSE 2 END";

        /// <summary>
        /// Guard of the redundant column cleanup: only a row the writer outranks (and, for an automated writer, only rows of its own source),
        /// and only while the override is still redundant (class not above the declared table class). Evaluated by the statement itself.
        /// </summary>
        internal static readonly string TableCleanupGuard =
            " AND " + RankOf("OBJECT_PROTECTION") + " <= @rank AND (@ownOnly = 0 OR source = @source)"
            + " AND protection_class IS NOT NULL AND " + ClassRankOf("OBJECT_PROTECTION") + " <= @declared";

        internal static readonly string ClearRedundantColumnClassSql = GovernanceDomainStore.ClearColumnClassSql + TableCleanupGuard;

        internal static readonly string DeleteRedundantColumnProtectionSql = GovernanceDomainStore.DeleteEmptyColumnProtectionSql + TableCleanupGuard;

        /// <summary>Every statement that writes a row (the dry-run and precedence tests assert the shared rank expression and the blocker on each).</summary>
        internal static IReadOnlyList<string> AllWriteStatements(bool sqlServer) =>
        [
            sqlServer ? UpsertCodeSsSql : UpsertCodePgSql,
            DeleteCodeSql,
            DeleteCodesNotInPrefix + DeleteCodesGuardSuffix,
            sqlServer ? UpsertProtectionSsSql : UpsertProtectionPgSql,
            DeleteProtectionSql
        ];

        /// <summary>Every statement of the table protection write: none carries the column blocker; each carries the rank guard.</summary>
        internal static IReadOnlyList<string> AllTableWriteStatements(bool sqlServer) =>
        [
            sqlServer ? UpsertTableProtectionSsSql : UpsertTableProtectionPgSql,
            DeleteTableProtectionSql,
            ClearRedundantColumnClassSql,
            DeleteRedundantColumnProtectionSql
        ];
    }
}
