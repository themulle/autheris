namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Governance;
using Autheris.Domain.Interfaces;

internal enum RightsAndPoliciesDialect
{
    PostgreSql,
    SqlServer
}

internal sealed class RightsAndPoliciesScope(DbConnection connection, Func<ValueTask> dispose) : IAsyncDisposable
{
    public DbConnection Connection { get; } = connection;
    public ValueTask DisposeAsync() => dispose();
}

internal sealed class RightsAndPoliciesStore(
    RightsAndPoliciesDialect dialect,
    Func<bool, CancellationToken, Task<RightsAndPoliciesScope>> open)
{
    private SqlDialect Sql => dialect switch
    {
        RightsAndPoliciesDialect.PostgreSql => SqlDialect.PostgreSql,
        _ => SqlDialect.SqlServer
    };

    // ---------------------------------------------------- FUNCTIONAL RIGHTS

    public async Task<IReadOnlyList<FunctionalRightMapping>> GetMappingsAsync(string realmId, CancellationToken ct = default)
    {
        await using var scope = await open(false, ct).ConfigureAwait(false);
        await using var cmd = scope.Connection.CreateCommand();
        cmd.CommandText = "SELECT realm_id, group_or_role, functional_right, approved_by, approved_at, recert_class, created_by, created_at FROM FUNCTIONAL_RIGHT_MAPPINGS WHERE realm_id = @realmId";
        AddParam(cmd, "@realmId", realmId);

        var list = new List<FunctionalRightMapping>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(ReadMapping(reader));
        }
        return list;
    }

    public async Task<IReadOnlyList<FunctionalRightMapping>> GetApprovedMappingsForGroupsAndRolesAsync(string realmId, IReadOnlyCollection<string> groupsAndRoles, CancellationToken ct = default)
    {
        if (groupsAndRoles == null || groupsAndRoles.Count == 0)
        {
            return Array.Empty<FunctionalRightMapping>();
        }

        await using var scope = await open(false, ct).ConfigureAwait(false);
        var list = new List<FunctionalRightMapping>();

        // Query in batches. PERS-09: defense in depth behind FunctionalRightMapper (the single authority): unapproved mappings are never
        // returned, and the group match is case-insensitive.
        var items = new List<string>(groupsAndRoles);
        for (int i = 0; i < items.Count; i += 50)
        {
            var chunk = items.GetRange(i, Math.Min(50, items.Count - i));
            await using var cmd = scope.Connection.CreateCommand();
            var paramNames = new List<string>();
            for (int j = 0; j < chunk.Count; j++)
            {
                var pName = $"@p{j}";
                paramNames.Add(pName);
                AddParam(cmd, pName, chunk[j].ToUpperInvariant());
            }

            cmd.CommandText = $"SELECT realm_id, group_or_role, functional_right, approved_by, approved_at, recert_class, created_by, created_at FROM FUNCTIONAL_RIGHT_MAPPINGS WHERE realm_id = @realmId AND UPPER(group_or_role) IN ({string.Join(",", paramNames)}) AND approved_by IS NOT NULL AND approved_at IS NOT NULL";
            AddParam(cmd, "@realmId", realmId);

            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                list.Add(ReadMapping(reader));
            }
        }

        return list;
    }

    public async Task<FunctionalRightMapping?> GetMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default)
    {
        await using var scope = await open(false, ct).ConfigureAwait(false);
        await using var cmd = scope.Connection.CreateCommand();
        cmd.CommandText = "SELECT realm_id, group_or_role, functional_right, approved_by, approved_at, recert_class, created_by, created_at FROM FUNCTIONAL_RIGHT_MAPPINGS WHERE realm_id = @realmId AND group_or_role = @groupOrRole AND functional_right = @right";
        AddParam(cmd, "@realmId", realmId);
        AddParam(cmd, "@groupOrRole", groupOrRole);
        AddParam(cmd, "@right", functionalRight.Value);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return ReadMapping(reader);
        }
        return null;
    }

    public async Task CreateMappingAsync(FunctionalRightMapping mapping, CancellationToken ct = default)
    {
        await using var scope = await open(true, ct).ConfigureAwait(false);
        await using var cmd = scope.Connection.CreateCommand();
        if (dialect == RightsAndPoliciesDialect.PostgreSql)
        {
            cmd.CommandText = @"INSERT INTO FUNCTIONAL_RIGHT_MAPPINGS (realm_id, group_or_role, functional_right, approved_by, approved_at, recert_class, created_by, created_at)
VALUES (@realmId, @groupOrRole, @right, @approvedBy, @approvedAt, @recertClass, @createdBy, @createdAt)
ON CONFLICT (realm_id, group_or_role, functional_right) DO UPDATE SET
  approved_by = EXCLUDED.approved_by,
  approved_at = EXCLUDED.approved_at,
  recert_class = EXCLUDED.recert_class";
        }
        else
        {
            cmd.CommandText = @"MERGE INTO dbo.FUNCTIONAL_RIGHT_MAPPINGS WITH (HOLDLOCK) AS target
USING (VALUES (@realmId, @groupOrRole, @right, @approvedBy, @approvedAt, @recertClass, @createdBy, @createdAt))
  AS source (realm_id, group_or_role, functional_right, approved_by, approved_at, recert_class, created_by, created_at)
ON target.realm_id = source.realm_id AND target.group_or_role = source.group_or_role AND target.functional_right = source.functional_right
WHEN MATCHED THEN UPDATE SET
  target.approved_by = source.approved_by,
  target.approved_at = source.approved_at,
  target.recert_class = source.recert_class
WHEN NOT MATCHED THEN INSERT (realm_id, group_or_role, functional_right, approved_by, approved_at, recert_class, created_by, created_at)
  VALUES (source.realm_id, source.group_or_role, source.functional_right, source.approved_by, source.approved_at, source.recert_class, source.created_by, source.created_at);";
        }

        AddParam(cmd, "@realmId", mapping.RealmId);
        AddParam(cmd, "@groupOrRole", mapping.GroupOrRole);
        AddParam(cmd, "@right", mapping.FunctionalRight.Value);
        AddParam(cmd, "@approvedBy", (object?)mapping.ApprovedBy ?? DBNull.Value);
        AddParam(cmd, "@approvedAt", DialectValueCodec.Ts(Sql, mapping.ApprovedAt));
        AddParam(cmd, "@recertClass", mapping.RecertClass);
        AddParam(cmd, "@createdBy", mapping.CreatedBy);
        AddParam(cmd, "@createdAt", DialectValueCodec.Ts(Sql, mapping.CreatedAt));

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task DeleteMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default)
    {
        await using var scope = await open(true, ct).ConfigureAwait(false);
        await using var cmd = scope.Connection.CreateCommand();
        cmd.CommandText = "DELETE FROM FUNCTIONAL_RIGHT_MAPPINGS WHERE realm_id = @realmId AND group_or_role = @groupOrRole AND functional_right = @right";
        AddParam(cmd, "@realmId", realmId);
        AddParam(cmd, "@groupOrRole", groupOrRole);
        AddParam(cmd, "@right", functionalRight.Value);

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private FunctionalRightMapping ReadMapping(DbDataReader reader)
    {
        var realmId = reader.GetString(0);
        var groupOrRole = reader.GetString(1);
        var right = new FunctionalRight(reader.GetString(2));
        var approvedBy = reader.IsDBNull(3) ? null : reader.GetString(3);
        var approvedAt = DialectValueCodec.ReadTs(Sql, reader, 4);
        var recertClass = reader.GetString(5);
        var createdBy = reader.GetString(6);
        var createdAt = DialectValueCodec.ReadRequiredTs(Sql, reader, 7);

        return new FunctionalRightMapping(realmId, groupOrRole, right, approvedBy, approvedAt, recertClass, createdBy, createdAt);
    }

    private static void AddParam(DbCommand cmd, string name, object? value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value ?? DBNull.Value;
        cmd.Parameters.Add(p);
    }
}
