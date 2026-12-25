namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Catalog;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Standalone table-relation store implementing <see cref="ITableRelationRepository"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceTableRelationRepository(IGovernanceDbSession session) : ITableRelationRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    /// <inheritdoc />
    public bool BulkRelationsAuthoritative => true;

    public async Task<IReadOnlyList<TableRelation>> GetRelationsForTableAsync(TableIdentifier parentTable, CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = _session.Dialect.SelectSql(
            GovernanceRepository.CatalogSql.RelationsForParentTableSqlPg,
            GovernanceRepository.CatalogSql.RelationsForParentTableSqlSs);
        return await CatalogRowHydrator.GetRelationsForTableAsync(conn, sql, parentTable, _session.CatalogLogger, ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<TableRelation>> GetAllRelationsAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = _session.Dialect.SelectSql(
            GovernanceRepository.CatalogSql.AllRelationsSqlPg,
            GovernanceRepository.CatalogSql.AllRelationsSqlSs);
        return await CatalogRowHydrator.GetAllRelationsAsync(conn, sql, _session.CatalogLogger, ct).ConfigureAwait(false);
    }

    private async Task<RelationWriteResult> CreateRelationAsync(TableRelation relation, bool onlyIfAbsent, CancellationToken ct)
    {
        // Rule check before any connection is opened.
        RelationWriteSupport.ValidateKeysOrThrow(relation);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        // One connection, one explicit transaction; disposing it uncommitted (failure or cancellation) rolls back all rows.
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        var parentTableId = await ResolveActiveTableIdAsync(conn, tx, relation.RelationName, relation.ParentTableIdentifier, ct).ConfigureAwait(false);
        var childTableId = await ResolveActiveTableIdAsync(conn, tx, relation.RelationName, relation.ChildTableIdentifier, ct).ConfigureAwait(false);
        var parentKeys = RelationWriteSupport.Canonicalize(
            relation.RelationName,
            "parent",
            relation.JoinKeysParent,
            await CatalogRowHydrator.LoadColumnNamesAsync(conn, tx, parentTableId, ct).ConfigureAwait(false));
        var childKeys = RelationWriteSupport.Canonicalize(
            relation.RelationName,
            "child",
            relation.JoinKeysChild,
            await CatalogRowHydrator.LoadColumnNamesAsync(conn, tx, childTableId, ct).ConfigureAwait(false));

        string? existingCardinality = null;
        await using (var cmd = conn.CreateGovernanceCommand(tx, GovernanceRepository.CatalogSql.SelectExistingRelationSql))
        {
            cmd.AddBound("@pId", parentTableId);
            cmd.AddBound("@cId", childTableId);
            cmd.AddBound("@relName", relation.RelationName);
            var existingObj = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            if (existingObj is string s)
            {
                existingCardinality = s;
            }
        }

        string storedId;
        bool created;
        var isPg = _session.Dialect.Select(true, false);
        var insertSql = _session.Dialect.SelectSql(
            GovernanceRepository.CatalogSql.InsertRelationSqlPg,
            GovernanceRepository.CatalogSql.InsertRelationSqlSs);
        // Natural-key upsert: only discovery-owned columns are in the update list (I-18 keeps allow_cross_data_source out of it).
        await using (var cmd = conn.CreateGovernanceCommand(tx, insertSql))
        {
            cmd.AddBound("@id", relation.Id.ToString());
            cmd.AddBound("@pId", parentTableId);
            cmd.AddBound("@cId", childTableId);
            cmd.AddBound("@relName", relation.RelationName);
            cmd.AddBound("@card", PersistedVocabularies.RelationCardinality.ToStored(relation.Cardinality));
            cmd.AddBound("@allowCross", isPg ? relation.AllowCrossDataSource : (relation.AllowCrossDataSource ? 1 : 0));
            cmd.AddBound("@relSource", ToRelationSourceWire(relation.Source));
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await reader.ReadAsync(ct).ConfigureAwait(false);
            storedId = reader.GetString(0);
            created = isPg ? reader.GetBoolean(1) : string.Equals(reader.GetString(1), "INSERT", StringComparison.OrdinalIgnoreCase);
        }

        var keysChanged = await CatalogRowHydrator.ReplaceRelationKeysAsync(conn, tx, storedId, created, parentKeys, childKeys, ct).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();
        var cardinalityUnchanged = !created && string.Equals(existingCardinality, PersistedVocabularies.RelationCardinality.ToStored(relation.Cardinality), StringComparison.Ordinal);
        if ((cardinalityUnchanged && !keysChanged) || (onlyIfAbsent && !created))
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new RelationWriteResult(Guid.Parse(storedId), false, keysChanged);
        }

        var relationScope = _session.TryGetActiveCatalogWriteScope();
        CatalogVersion? relationVersion = null;
        long? changeVersion = null;
        if (relationScope is null)
        {
            relationVersion = await _session.BumpCatalogVersionAsync(conn, tx, 1, 0, ct).ConfigureAwait(false);
            changeVersion = relationVersion.Value.StructureVersion + relationVersion.Value.ContentVersion;
        }

        await BumpRelationTableEpochsInternalAsync(
            conn, tx, relation.ParentTableIdentifier, relation.ChildTableIdentifier, changeVersion, ct).ConfigureAwait(false);

        await tx.CommitAsync(ct).ConfigureAwait(false);
        if (relationVersion.HasValue)
        {
            await _session.PublishCatalogChangedEventAsync(relationVersion.Value, ct).ConfigureAwait(false);
        }
        else
        {
            RecordDeferredRelationEpochTables(relation.ParentTableIdentifier, relation.ChildTableIdentifier);
            // A relation add is additive: its version bump and event are coalesced by the active write scope.
            await relationScope!.RecordAdditiveWriteAsync(1, 0, ct).ConfigureAwait(false);
        }

        await InvalidateRelationEpochsAsync(relation.ParentTableIdentifier, relation.ChildTableIdentifier, ct).ConfigureAwait(false);
        return new RelationWriteResult(Guid.Parse(storedId), created, keysChanged);
    }

    public Task<RelationWriteResult> CreateRelationAsync(TableRelation relation, CancellationToken ct = default) => CreateRelationAsync(relation, onlyIfAbsent: false, ct);

    public Task<RelationWriteResult> CreateRelationIfAbsentAsync(TableRelation relation, CancellationToken ct = default) => CreateRelationAsync(relation, onlyIfAbsent: true, ct);

    public async Task<bool> SetRelationCrossDataSourceOptInAsync(Guid relationId, bool allowCrossDataSource, CancellationToken ct = default)
    {
        (TableIdentifier Parent, TableIdentifier Child)? endpoints = null;
        var isPg = _session.Dialect.Select(true, false);
        await using (var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            try
            {
                var updated = await CatalogRowHydrator.UpdateRelationCrossDataSourceAsync(
                    conn, tx, relationId, isPg ? allowCrossDataSource : (allowCrossDataSource ? 1 : 0), ct).ConfigureAwait(false);
                if (updated)
                {
                    endpoints = await LoadRelationTableIdentifiersAsync(conn, tx, relationId, ct).ConfigureAwait(false);
                    var newVersion = await _session.BumpCatalogVersionAsync(conn, tx, 1, 0, ct).ConfigureAwait(false);
                    var changeVersion = newVersion.StructureVersion + newVersion.ContentVersion;
                    if (endpoints.HasValue)
                    {
                        await BumpRelationTableEpochsInternalAsync(
                            conn, tx, endpoints.Value.Parent, endpoints.Value.Child, changeVersion, ct).ConfigureAwait(false);
                    }

                    await tx.CommitAsync(ct).ConfigureAwait(false);
                    await _session.PublishCatalogChangedEventAsync(newVersion, ct).ConfigureAwait(false);
                    await _session.FlushScopePendingAsync(ct).ConfigureAwait(false);
                }
                else
                {
                    await tx.RollbackAsync(ct).ConfigureAwait(false);
                    return false;
                }
            }
            catch
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                throw;
            }
        }

        if (endpoints.HasValue)
        {
            await InvalidateRelationEpochsAsync(endpoints.Value.Parent, endpoints.Value.Child, ct).ConfigureAwait(false);
        }

        return true;
    }

    public async Task<bool> DeleteRelationAsync(Guid relationId, RelationSource? requiredSource = null, CancellationToken ct = default)
    {
        (TableIdentifier Parent, TableIdentifier Child)? endpoints;
        CatalogVersion? relationVersion = null;
        var relationScope = _session.TryGetActiveCatalogWriteScope();

        await using (var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            try
            {
                endpoints = await LoadRelationTableIdentifiersAsync(conn, tx, relationId, ct).ConfigureAwait(false);
                if (!endpoints.HasValue)
                {
                    await tx.RollbackAsync(ct).ConfigureAwait(false);
                    return false;
                }

                var delSql = requiredSource.HasValue
                    ? GovernanceRepository.CatalogSql.DeleteRelationByIdAndSourceSql
                    : GovernanceRepository.CatalogSql.DeleteRelationByIdSql;
                await using (var delCmd = conn.CreateGovernanceCommand(tx, delSql))
                {
                    delCmd.AddBound("@id", relationId.ToString());
                    if (requiredSource.HasValue)
                    {
                        delCmd.AddBound("@relSource", ToRelationSourceWire(requiredSource.Value));
                    }

                    var deleted = await delCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                    if (deleted <= 0)
                    {
                        await tx.RollbackAsync(ct).ConfigureAwait(false);
                        return false;
                    }
                }

                await using (var delKeysCmd = conn.CreateGovernanceCommand(tx, GovernanceRepository.CatalogSql.DeleteRelationKeysByRelationIdSql))
                {
                    delKeysCmd.AddBound("@id", relationId.ToString());
                    await delKeysCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }

                long? changeVersion = null;
                if (relationScope is null)
                {
                    relationVersion = await _session.BumpCatalogVersionAsync(conn, tx, 1, 0, ct).ConfigureAwait(false);
                    changeVersion = relationVersion.Value.StructureVersion + relationVersion.Value.ContentVersion;
                }

                await BumpRelationTableEpochsInternalAsync(
                    conn, tx, endpoints.Value.Parent, endpoints.Value.Child, changeVersion, ct).ConfigureAwait(false);

                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                throw;
            }
        }

        if (relationVersion.HasValue)
        {
            await _session.PublishCatalogChangedEventAsync(relationVersion.Value, ct).ConfigureAwait(false);
        }
        else
        {
            RecordDeferredRelationEpochTables(endpoints.Value.Parent, endpoints.Value.Child);
            await relationScope!.RecordAdditiveWriteAsync(1, 0, ct).ConfigureAwait(false);
        }

        await InvalidateRelationEpochsAsync(endpoints.Value.Parent, endpoints.Value.Child, ct).ConfigureAwait(false);
        return true;
    }

    /// <summary>Resolves an active table id from its identifier: zero or several matches throw (no LIMIT 1).</summary>
    private static Task<string> ResolveActiveTableIdAsync(DbConnection conn, DbTransaction tx, string relationName, TableIdentifier table, CancellationToken ct) =>
        CatalogRowHydrator.ResolveActiveTableIdAsync(conn, tx, GovernanceRepository.CatalogSql.ResolveActiveTableIdSql, relationName, table, ct);

    private static string ToRelationSourceWire(RelationSource source) =>
        source == RelationSource.Dbt ? "dbt" : "manual";

    private async Task BumpRelationTableEpochsInternalAsync(
        DbConnection conn,
        DbTransaction tx,
        TableIdentifier parent,
        TableIdentifier child,
        long? changeVersion,
        CancellationToken ct)
    {
        await _session.IncrementTableEpochAsync(conn, tx, parent, ct, changeVersion).ConfigureAwait(false);
        if (!child.Equals(parent))
        {
            await _session.IncrementTableEpochAsync(conn, tx, child, ct, changeVersion).ConfigureAwait(false);
        }
    }

    private void RecordDeferredRelationEpochTables(TableIdentifier parent, TableIdentifier child)
    {
        _session.RecordDeferredEpochTables(child.Equals(parent) ? [parent] : [parent, child]);
    }

    private Task InvalidateRelationEpochsAsync(TableIdentifier parent, TableIdentifier child, CancellationToken ct) =>
        _session.InvalidateTableEpochsAsync(child.Equals(parent) ? [parent] : [parent, child], ct);

    private static async Task<(TableIdentifier Parent, TableIdentifier Child)?> LoadRelationTableIdentifiersAsync(
        DbConnection conn,
        DbTransaction tx,
        Guid relationId,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, GovernanceRepository.CatalogSql.SelectRelationTableIdentifiersSql);
        cmd.AddBound("@id", relationId.ToString());

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        var parent = new TableIdentifier(reader.GetString(0), reader.GetString(1), reader.GetString(2));
        var child = new TableIdentifier(reader.GetString(3), reader.GetString(4), reader.GetString(5));
        return (parent, child);
    }
}
