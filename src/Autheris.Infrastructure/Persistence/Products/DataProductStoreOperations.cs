namespace Autheris.Infrastructure.Persistence.Products;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

internal static class DataProductStoreOperations
{
    public static async Task<DataProduct?> GetAsync(IGovernanceDbSession repo, string schema, string name, CancellationToken ct)
    {
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await ReadOneAsync(repo, conn, null, DataProductStoreSql.Normalize(schema), DataProductStoreSql.Normalize(name), ct).ConfigureAwait(false);
    }

    public static async Task<DataProduct?> GetByIdAsync(IGovernanceDbSession repo, Guid productId, CancellationToken ct)
    {
        if (productId == Guid.Empty)
        {
            return null;
        }
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, DataProductStoreSql.GetByIdSql);
        cmd.AddBound("@id", productId.ToString("D"));
        await using var r = await repo.ExecuteReaderAsync(cmd, "Governance.Products.GetById", ct).ConfigureAwait(false);
        return await r.ReadAsync(ct).ConfigureAwait(false) ? DataProductStoreSql.ReadProduct(r) : null;
    }

    private static async Task<DataProduct?> ReadOneAsync(IGovernanceDbSession repo, DbConnection conn, DbTransaction? tx, string schema, string name, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.GetSql);
        DataProductStoreSql.BindKey(cmd, schema, name);
        await using var r = await repo.ExecuteReaderAsync(cmd, "Governance.Products.Get", ct).ConfigureAwait(false);
        return await r.ReadAsync(ct).ConfigureAwait(false) ? DataProductStoreSql.ReadProduct(r) : null;
    }

    public static async Task<IReadOnlyList<DataProduct>> ListAsync(IGovernanceDbSession repo, string? afterKey, int limit, CancellationToken ct)
    {
        var (afterSchema, afterName) = SplitKey(afterKey);
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, repo.Dialect is PostgreSqlGovernanceDialect ? DataProductStoreSql.ListPgSql : DataProductStoreSql.ListSsSql);
        cmd.AddBound("@after_schema", afterSchema);
        cmd.AddBound("@after_name", afterName);
        cmd.AddBound("@limit", Math.Clamp(limit, 1, 200), DbType.Int32);
        await using var r = await repo.ExecuteReaderAsync(cmd, "Governance.Products.List", ct).ConfigureAwait(false);
        var items = new List<DataProduct>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(DataProductStoreSql.ReadProduct(r));
        }

        return items;
    }

    public static async Task<IReadOnlyList<DataProduct>> ListOwnerGrantMismatchesAsync(IGovernanceDbSession repo, Guid? afterId, int limit, CancellationToken ct)
    {
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, repo.Dialect.SelectSql(DataProductStoreSql.ListOwnerGrantMismatchesPgSql, DataProductStoreSql.ListOwnerGrantMismatchesSsSql));
        cmd.AddBound("@after_id", afterId is { } after ? after.ToString("D") : string.Empty);
        foreach (var (name, value, type) in OwnerGrantMismatchSql.Parameters())
        {
            cmd.AddBound(name, value, type);
        }

        cmd.AddBound("@limit", Math.Clamp(limit, 1, 200), DbType.Int32);
        await using var r = await repo.ExecuteReaderAsync(cmd, "Governance.Products.ListOwnerGrantMismatches", ct).ConfigureAwait(false);
        var items = new List<DataProduct>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(DataProductStoreSql.ReadProduct(r));
        }

        return items;
    }

    public static async Task<IReadOnlyList<DataProduct>> ListScheduledAsync(IGovernanceDbSession repo, DataProduct? after, int limit, CancellationToken ct)
    {
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, repo.Dialect is PostgreSqlGovernanceDialect ? DataProductStoreSql.ListScheduledPgSql : DataProductStoreSql.ListScheduledSsSql);
        cmd.AddBound("@after_schema", after?.Schema ?? string.Empty);
        cmd.AddBound("@after_name", after?.Name ?? string.Empty);
        cmd.AddBound("@limit", Math.Clamp(limit, 1, 200), DbType.Int32);
        await using var r = await repo.ExecuteReaderAsync(cmd, "Governance.Products.ListScheduled", ct).ConfigureAwait(false);
        var items = new List<DataProduct>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(DataProductStoreSql.ReadProduct(r));
        }

        return items;
    }

    private static (string Schema, string Name) SplitKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return (string.Empty, string.Empty);
        }

        var at = key.IndexOf('/', StringComparison.Ordinal);
        return at < 0 ? (DataProductStoreSql.Normalize(key), string.Empty) : (DataProductStoreSql.Normalize(key[..at]), DataProductStoreSql.Normalize(key[(at + 1)..]));
    }

    public static Task<ProductWriteOutcome> CreateAsync(IGovernanceDbSession repo, DataProduct product, DataProductVersion first, CancellationToken ct)
    {
        return RunInTxAsync(repo, async (conn, tx) =>
        {
            try
            {
                await using (var cmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.InsertSql))
                {
                    DataProductStoreSql.BindProduct(cmd, product);
                    await repo.ExecuteNonQueryAsync(cmd, "Governance.Products.Create", ct).ConfigureAwait(false);
                }

                await InsertVersionAsync(repo, conn, tx, first, ct).ConfigureAwait(false);
            }
            catch (DbException ex) when (repo.Dialect.IsUniqueViolation(ex))
            {
                return (false, new ProductWriteOutcome(ProductWriteStatus.AlreadyExists));
            }

            return (true, new ProductWriteOutcome(ProductWriteStatus.Created, product));
        }, ct);
    }

    public static Task<ProductWriteOutcome> ReplaceAsync(IGovernanceDbSession repo, DataProduct product, int expectedVersion, DataProductVersion? revision, CancellationToken ct)
    {
        return RunInTxAsync(repo, async (conn, tx) =>
        {
            int affected;
            await using (var cmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.UpdateSql))
            {
                DataProductStoreSql.BindProduct(cmd, product with { Version = expectedVersion + 1 });
                cmd.AddBound("@expected_version", expectedVersion, DbType.Int32);
                affected = await repo.ExecuteNonQueryAsync(cmd, "Governance.Products.Replace", ct).ConfigureAwait(false);
            }

            if (affected == 0)
            {
                await using var probe = conn.CreateGovernanceCommand(tx, DataProductStoreSql.ExistsSql);
                DataProductStoreSql.BindKey(probe, product.Schema, product.Name);
                var exists = await repo.ExecuteScalarAsync(probe, "Governance.Products.Exists", ct).ConfigureAwait(false) is not null;
                return (false, new ProductWriteOutcome(exists ? ProductWriteStatus.VersionMismatch : ProductWriteStatus.NotFound));
            }

            if (revision is not null)
            {
                await InsertVersionAsync(repo, conn, tx, revision with { Version = expectedVersion + 1 }, ct).ConfigureAwait(false);
            }

            return (true, new ProductWriteOutcome(ProductWriteStatus.Replaced, product with { Version = expectedVersion + 1 }));
        }, ct);
    }

    private static async Task InsertVersionAsync(IGovernanceDbSession repo, DbConnection conn, DbTransaction tx, DataProductVersion version, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.InsertVersionSql);
        DataProductStoreSql.BindVersion(cmd, version);
        await repo.ExecuteNonQueryAsync(cmd, "Governance.Products.InsertVersion", ct).ConfigureAwait(false);
    }

    public static async Task<IReadOnlyList<DataProductVersion>> GetVersionsAsync(IGovernanceDbSession repo, Guid productId, CancellationToken ct)
    {
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, DataProductStoreSql.SelectVersionsSql);
        cmd.AddBound("@product_id", productId.ToString("D"));
        await using var r = await repo.ExecuteReaderAsync(cmd, "Governance.Products.GetVersions", ct).ConfigureAwait(false);
        var items = new List<DataProductVersion>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(DataProductStoreSql.ReadVersion(r));
        }

        return items;
    }

    public static Task<bool> DeleteCreatedAsync(IGovernanceDbSession repo, Guid productId, int expectedVersion, CancellationToken ct)
    {
        return RunInTxAsync(repo, async (conn, tx) =>
        {
            int affected;
            await using (var cmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.DeleteCreatedSql))
            {
                cmd.AddBound("@id", productId.ToString("D"));
                cmd.AddBound("@expected_version", expectedVersion, DbType.Int32);
                affected = await repo.ExecuteNonQueryAsync(cmd, "Governance.Products.DeleteCreated", ct).ConfigureAwait(false);
            }

            if (affected == 0)
            {
                return (false, false);
            }

            await using (var vcmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.DeleteAllVersionsSql))
            {
                vcmd.AddBound("@product_id", productId.ToString("D"));
                await repo.ExecuteNonQueryAsync(vcmd, "Governance.Products.DeleteCreatedVersions", ct).ConfigureAwait(false);
            }

            return (true, true);
        }, ct);
    }

    public static Task<bool> RevertReplacedAsync(IGovernanceDbSession repo, DataProduct previous, int expectedVersion, int? removeVersion, CancellationToken ct)
    {
        return RunInTxAsync(repo, async (conn, tx) =>
        {
            int affected;
            await using (var cmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.UpdateSql))
            {
                DataProductStoreSql.BindProduct(cmd, previous);
                cmd.AddBound("@expected_version", expectedVersion, DbType.Int32);
                affected = await repo.ExecuteNonQueryAsync(cmd, "Governance.Products.RevertReplaced", ct).ConfigureAwait(false);
            }

            if (affected == 0)
            {
                return (false, false);
            }

            if (removeVersion is { } versionToDelete)
            {
                await using var vcmd = conn.CreateGovernanceCommand(tx, DataProductStoreSql.DeleteSingleVersionSql);
                vcmd.AddBound("@product_id", previous.Id.ToString("D"));
                vcmd.AddBound("@version", versionToDelete, DbType.Int32);
                await repo.ExecuteNonQueryAsync(vcmd, "Governance.Products.DeleteRevertedVersion", ct).ConfigureAwait(false);
            }

            return (true, true);
        }, ct);
    }

    private static async Task<T> RunInTxAsync<T>(IGovernanceDbSession repo, Func<DbConnection, DbTransaction, Task<(bool Commit, T Result)>> work, CancellationToken ct)
    {
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var (commit, result) = await work(conn, tx).ConfigureAwait(false);
            if (commit) await repo.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            else await repo.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            return result;
        }
        catch
        {
            await repo.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }
}
