namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Compare-and-set replacement of protected webhook values (CloudEvent subscription secret and headers, external workflow system
/// secret). Used to re-wrap values protected before the single-domain conversion; the row version of an external workflow system is
/// left unchanged, so a concurrent admin edit never fails because of a re-wrap.
/// </summary>
public partial class GovernanceRepository
{
    public async ValueTask<bool> ReplaceProtectedSecretAsync(string subscriptionId, string expected, string replacement, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        ArgumentException.ThrowIfNullOrEmpty(expected);
        ArgumentException.ThrowIfNullOrEmpty(replacement);

        var sql = _dialect is PostgreSqlGovernanceDialect
            ? "UPDATE CLOUDEVENT_SUBSCRIPTIONS SET hmac_secret_protected = @replacement WHERE id = @id AND hmac_secret_protected = @expected;"
            : "UPDATE dbo.CLOUDEVENT_SUBSCRIPTIONS SET hmac_secret_protected = @replacement WHERE id = @id AND hmac_secret_protected = @expected;";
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

        var sql = _dialect is PostgreSqlGovernanceDialect
            ? "UPDATE CLOUDEVENT_SUBSCRIPTIONS SET custom_headers_json = @replacement WHERE id = @id AND custom_headers_json = @expected;"
            : "UPDATE dbo.CLOUDEVENT_SUBSCRIPTIONS SET custom_headers_json = @replacement WHERE id = @id AND custom_headers_json = @expected;";
        return await ExecuteCompareAndSetAsync(sql, subscriptionId, expectedJson, replacementJson, ct).ConfigureAwait(false);
    }

    public async Task<bool> ReplaceExternalWorkflowSecretAsync(Guid systemId, string expected, string replacement, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(expected);
        ArgumentException.ThrowIfNullOrEmpty(replacement);

        var sql = _dialect is PostgreSqlGovernanceDialect
            ? "UPDATE EXTERNAL_WORKFLOW_SYSTEMS SET webhook_secret_protected = @replacement WHERE id = @id AND webhook_secret_protected = @expected;"
            : "UPDATE dbo.EXTERNAL_WORKFLOW_SYSTEMS SET webhook_secret_protected = @replacement WHERE id = @id AND webhook_secret_protected = @expected;";
        return await ExecuteCompareAndSetAsync(sql, systemId.ToString(), expected, replacement, ct).ConfigureAwait(false);
    }

    private async Task<bool> ExecuteCompareAndSetAsync(string sql, string id, string expected, string replacement, CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.AddBound("@id", id);
        cmd.AddBound("@expected", expected);
        cmd.AddBound("@replacement", replacement);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }
}
