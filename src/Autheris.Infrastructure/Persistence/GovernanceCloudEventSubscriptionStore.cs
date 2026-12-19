namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Events.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Outbound CloudEvent webhook subscription store in the governance database. A standalone store over
/// <see cref="IGovernanceDbSession"/>, registered directly on <see cref="ICloudEventSubscriptionStore"/>.
/// </summary>
public sealed class GovernanceCloudEventSubscriptionStore(IGovernanceDbSession session) : ICloudEventSubscriptionStore
{
    // Executed only inside RegisterSubscriptionPgAsync after acquiring the subscription pg_advisory_xact_lock
    // in the same transaction; running the lock as a prior statement ensures READ COMMITTED takes a post-lock snapshot.
    private const string InsertPg = @"
                INSERT INTO CLOUDEVENT_SUBSCRIPTIONS (id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms)
                SELECT @id, @url, @filter, @ops, @secret, @enabled, @headers, @sid, @groups, @roles, @created
                 WHERE (SELECT COUNT(*) FROM CLOUDEVENT_SUBSCRIPTIONS) < @max
                ON CONFLICT (id) DO NOTHING;";

    private const string InsertSs = @"
            INSERT INTO dbo.CLOUDEVENT_SUBSCRIPTIONS (id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms)
            SELECT @id, @url, @filter, @ops, @secret, @enabled, @headers, @sid, @groups, @roles, @created
             WHERE NOT EXISTS (SELECT 1 FROM dbo.CLOUDEVENT_SUBSCRIPTIONS WITH (UPDLOCK, HOLDLOCK) WHERE id = @id)
               AND (SELECT COUNT(*) FROM dbo.CLOUDEVENT_SUBSCRIPTIONS WITH (UPDLOCK, HOLDLOCK)) < @max;";

    private const string SelectPgAll = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM CLOUDEVENT_SUBSCRIPTIONS ORDER BY created_ms, id;";
    private const string SelectPgEnabled = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM CLOUDEVENT_SUBSCRIPTIONS WHERE is_enabled = TRUE ORDER BY created_ms, id;";
    private const string SelectPgById = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id ORDER BY created_ms, id;";
    private const string SelectPgByIdEnabled = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id AND is_enabled = TRUE ORDER BY created_ms, id;";

    private const string SelectSsAll = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM dbo.CLOUDEVENT_SUBSCRIPTIONS ORDER BY created_ms, id;";
    private const string SelectSsEnabled = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM dbo.CLOUDEVENT_SUBSCRIPTIONS WHERE is_enabled = 1 ORDER BY created_ms, id;";
    private const string SelectSsById = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM dbo.CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id ORDER BY created_ms, id;";
    private const string SelectSsByIdEnabled = "SELECT id, target_url, filter_table, filter_operations, hmac_secret_protected, is_enabled, custom_headers_json, created_by_sid, created_by_groups_json, created_by_roles_json, created_ms FROM dbo.CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id AND is_enabled = 1 ORDER BY created_ms, id;";

    private const string DeletePg = "DELETE FROM CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id;";
    private const string DeleteSs = "DELETE FROM dbo.CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id;";

    private const string ProbePg = "SELECT 1 FROM CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id;";
    private const string ProbeSs = "SELECT 1 FROM dbo.CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id;";

    private const string ReplaceSecretPg = "UPDATE CLOUDEVENT_SUBSCRIPTIONS SET hmac_secret_protected = @replacement WHERE id = @id AND hmac_secret_protected = @expected;";
    private const string ReplaceSecretSs = "UPDATE dbo.CLOUDEVENT_SUBSCRIPTIONS SET hmac_secret_protected = @replacement WHERE id = @id AND hmac_secret_protected = @expected;";

    private const string ReplaceHeadersPg = "UPDATE CLOUDEVENT_SUBSCRIPTIONS SET custom_headers_json = @replacement WHERE id = @id AND custom_headers_json = @expected;";
    private const string ReplaceHeadersSs = "UPDATE dbo.CLOUDEVENT_SUBSCRIPTIONS SET custom_headers_json = @replacement WHERE id = @id AND custom_headers_json = @expected;";

    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public ValueTask RegisterSubscriptionAsync(CloudEventWebhookSubscription subscription, int maxSubscriptionsPerTenant, CancellationToken ct = default)
    {
        CloudEventSubscriptionMapping.Validate(subscription);

        return _session.Dialect.Select(true, false)
            ? RegisterSubscriptionPgAsync(subscription, maxSubscriptionsPerTenant, ct)
            : RegisterSubscriptionSsAsync(subscription, maxSubscriptionsPerTenant, ct);
    }

    private async ValueTask RegisterSubscriptionPgAsync(CloudEventWebhookSubscription subscription, int maxSubscriptionsPerTenant, CancellationToken ct)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        await using (var lockCmd = conn.CreateGovernanceCommand(tx, "SELECT pg_advisory_xact_lock(hashtext(@key));"))
        {
            lockCmd.AddBound("@key", "cloudevent_subs");
            await lockCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        int affected;
        await using (var cmd = conn.CreateGovernanceCommand(tx, InsertPg))
        {
            BindSubscriptionParameters(cmd, subscription, maxSubscriptionsPerTenant);
            affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (affected == 1)
        {
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return;
        }

        await using var probe = conn.CreateGovernanceCommand(tx, ProbePg);
        probe.AddBound("@id", subscription.Id);
        throw await probe.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null
            ? CloudEventSubscriptionMapping.Duplicate()
            : CloudEventSubscriptionMapping.QuotaExceeded(maxSubscriptionsPerTenant);
    }

    private async ValueTask RegisterSubscriptionSsAsync(CloudEventWebhookSubscription subscription, int maxSubscriptionsPerTenant, CancellationToken ct)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        await using (var lockCmd = conn.CreateGovernanceCommand(
            tx,
            "DECLARE @r int; EXEC @r = sp_getapplock @Resource = @res, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 10000; SELECT @r;"))
        {
            var pRes = lockCmd.CreateParameter();
            pRes.ParameterName = "@res";
            pRes.Value = "cloudevent_subs";
            lockCmd.Parameters.Add(pRes);
            await lockCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        int affected;
        try
        {
            await using var cmd = conn.CreateGovernanceCommand(tx, InsertSs);
            BindSubscriptionParameters(cmd, subscription, maxSubscriptionsPerTenant);
            affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (DbException ex) when (_session.Dialect.IsUniqueViolation(ex))
        {
            throw CloudEventSubscriptionMapping.Duplicate();
        }

        if (affected == 1)
        {
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return;
        }

        await using var probe = conn.CreateGovernanceCommand(tx, ProbeSs);
        probe.AddBound("@id", subscription.Id);
        throw await probe.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null
            ? CloudEventSubscriptionMapping.Duplicate()
            : CloudEventSubscriptionMapping.QuotaExceeded(maxSubscriptionsPerTenant);
    }

    private static void BindSubscriptionParameters(DbCommand cmd, CloudEventWebhookSubscription subscription, int maxSubscriptionsPerTenant)
    {
        cmd.AddBound("@id", subscription.Id);
        cmd.AddBound("@url", subscription.TargetUrl);
        cmd.AddBound("@filter", subscription.FilterTable);
        cmd.AddBound("@ops", (object?)CloudEventSubscriptionMapping.OperationsJson(subscription.FilterOperations) ?? DBNull.Value);
        cmd.AddBound("@secret", string.IsNullOrEmpty(subscription.HmacSecret) ? DBNull.Value : subscription.HmacSecret);
        cmd.AddBound("@enabled", subscription.IsEnabled);
        cmd.AddBound("@headers", (object?)CloudEventSubscriptionMapping.HeadersJson(subscription.CustomHeaders) ?? DBNull.Value);
        cmd.AddBound("@sid", (object?)subscription.CreatedBySid ?? DBNull.Value);
        cmd.AddBound("@groups", (object?)CloudEventSubscriptionMapping.ListJson(subscription.CreatedByGroupSids) ?? DBNull.Value);
        cmd.AddBound("@roles", (object?)CloudEventSubscriptionMapping.ListJson(subscription.CreatedByRoles) ?? DBNull.Value);
        cmd.AddBound("@created", CloudEventSubscriptionMapping.CreatedMs(subscription));
        cmd.AddBound("@max", maxSubscriptionsPerTenant);
    }

    public async ValueTask<bool> RemoveSubscriptionAsync(string subscriptionId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);

        var sql = _session.Dialect.SelectSql(DeletePg, DeleteSs);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@id", subscriptionId);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async ValueTask<CloudEventWebhookSubscription?> GetSubscriptionAsync(string subscriptionId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        var rows = await QuerySubscriptionsAsync(subscriptionId, enabledOnly: false, ct).ConfigureAwait(false);
        return rows.Count == 0 ? null : rows[0];
    }

    public async ValueTask<IReadOnlyList<CloudEventWebhookSubscription>> ListSubscriptionsAsync(CancellationToken ct = default)
    {
        return await QuerySubscriptionsAsync(null, enabledOnly: false, ct).ConfigureAwait(false);
    }

    public async ValueTask<IReadOnlyList<CloudEventWebhookSubscription>> GetSubscriptionsAsync(string tableName, CdcOperation operation, CancellationToken ct = default)
    {
        var rows = await QuerySubscriptionsAsync(null, enabledOnly: true, ct).ConfigureAwait(false);
        return CloudEventSubscriptionMapping.Filter(rows, tableName, operation);
    }

    public async ValueTask<IReadOnlyList<CloudEventWebhookSubscription>> GetSubscriptionsAsync(TableIdentifier table, CdcOperation operation, CancellationToken ct = default)
    {
        var rows = await QuerySubscriptionsAsync(null, enabledOnly: true, ct).ConfigureAwait(false);
        return CloudEventSubscriptionMapping.Filter(rows, table, operation);
    }

    public async ValueTask<bool> ReplaceProtectedSecretAsync(string subscriptionId, string expected, string replacement, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        ArgumentException.ThrowIfNullOrEmpty(expected);
        ArgumentException.ThrowIfNullOrEmpty(replacement);

        var sql = _session.Dialect.SelectSql(ReplaceSecretPg, ReplaceSecretSs);
        return await ExecuteCompareAndSetAsync(sql, subscriptionId, expected, replacement, ct).ConfigureAwait(false);
    }

    public async ValueTask<bool> ReplaceProtectedHeadersAsync(
        string subscriptionId,
        IReadOnlyDictionary<string, string> expected,
        IReadOnlyDictionary<string, string> replacement,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(replacement);

        var expectedJson = CloudEventSubscriptionMapping.HeadersJson(expected);
        var replacementJson = CloudEventSubscriptionMapping.HeadersJson(replacement);
        if (expectedJson is null || replacementJson is null)
        {
            return false;
        }

        var sql = _session.Dialect.SelectSql(ReplaceHeadersPg, ReplaceHeadersSs);
        return await ExecuteCompareAndSetAsync(sql, subscriptionId, expectedJson, replacementJson, ct).ConfigureAwait(false);
    }

    private async Task<bool> ExecuteCompareAndSetAsync(string sql, string id, string expected, string replacement, CancellationToken ct)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@id", id);
        cmd.AddBound("@expected", expected);
        cmd.AddBound("@replacement", replacement);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    private async Task<IReadOnlyList<CloudEventWebhookSubscription>> QuerySubscriptionsAsync(string? id, bool enabledOnly, CancellationToken ct)
    {
        var sql = _session.Dialect.SelectSql(
            (id, enabledOnly) switch
            {
                (not null, true) => SelectPgByIdEnabled,
                (not null, false) => SelectPgById,
                (null, true) => SelectPgEnabled,
                (null, false) => SelectPgAll,
            },
            (id, enabledOnly) switch
            {
                (not null, true) => SelectSsByIdEnabled,
                (not null, false) => SelectSsById,
                (null, true) => SelectSsEnabled,
                (null, false) => SelectSsAll,
            });

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        if (id is not null)
        {
            cmd.AddBound("@id", id);
        }

        var rows = new List<CloudEventWebhookSubscription>();
        await using var reader = await _session.ExecuteReaderAsync(cmd, "CloudEvents.Query", ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (CloudEventSubscriptionMapping.TryRead(reader) is { } parsed)
            {
                rows.Add(parsed);
            }
        }

        return rows;
    }
}
