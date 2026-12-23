namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Model;

/// <summary>
/// The grantees whose access depends on a row policy by name, read from the governance database (both engines): the active consents whose
/// row scopes (<c>CONSENT_ROW_SCOPES</c>, indexed by policy name) or write-rule row filters (<c>CONSENT_WRITE_RULES</c>) name the policy,
/// and the access profiles whose row scope (<c>ACCESS_PROFILES</c>) names it, with their assignees. The write-rule and profile row
/// filters are stored as JSON documents without an index; they are pre-filtered by a text match and confirmed on the parsed entries, and
/// the tables hold one row per rule or profile, not per grant or per query.
/// </summary>
public sealed class GovernanceRowPolicyUsageStore(IGovernanceDbSession session, TimeProvider? timeProvider = null) : IRowPolicyUsageReader
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    private const string ConsentRowScopeSql =
        "SELECT DISTINCT c.grantee_type, c.grantee_sid, c.valid_from, c.valid_to FROM CONSENT_ROW_SCOPES rs " +
        "JOIN CONSENTS c ON c.id = rs.consent_id WHERE rs.policy_name = @policy AND c.is_revoked = 0";

    private const string WriteRuleSql =
        "SELECT c.grantee_type, c.grantee_sid, c.valid_from, c.valid_to, w.row_filter_json FROM CONSENT_WRITE_RULES w " +
        "JOIN CONSENTS c ON c.id = w.consent_id WHERE c.is_revoked = 0 AND w.row_filter_json IS NOT NULL " +
        "AND w.row_filter_json LIKE @pattern ESCAPE '\\'";

    private const string ProfileSql =
        "SELECT profile_id, row_scope_json FROM ACCESS_PROFILES WHERE row_scope_json IS NOT NULL AND row_scope_json LIKE @pattern ESCAPE '\\'";

    private const string AssignmentSql =
        "SELECT subject, subject_type, expires_at FROM ACCESS_PROFILE_ASSIGNMENTS " +
        "WHERE profile_id = @profileId AND deactivated_reason IS NULL AND status <> 'REJECTED'";

    public async Task<IReadOnlyList<RowPolicyGrantee>> GetGranteesAsync(string policyName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(policyName);
        var now = _time.GetUtcNow();
        var grantees = new List<RowPolicyGrantee>();
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);

        await ReadConsentsAsync(conn, ConsentRowScopeSql, "consent_row_scopes", null, policyName, now, grantees, ct).ConfigureAwait(false);
        await ReadConsentsAsync(conn, WriteRuleSql, "consent_write_rules", LikePattern(policyName), policyName, now, grantees, ct).ConfigureAwait(false);
        await ReadProfilesAsync(conn, policyName, now, grantees, ct).ConfigureAwait(false);

        return grantees.Distinct().ToList();
    }

    private async Task ReadConsentsAsync(
        DbConnection conn, string sql, string fragmentId, string? likePattern, string policyName, DateTimeOffset now, List<RowPolicyGrantee> into, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        if (likePattern is null)
        {
            cmd.AddBound("@policy", policyName);
        }
        else
        {
            cmd.AddBound("@pattern", likePattern);
        }

        await using var reader = await _session.ExecuteReaderAsync(cmd, "row_policy_usage_" + fragmentId, ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var validTo = UtcTimestamp.Read(reader, 3);
            if (now >= validTo)
            {
                continue;
            }

            if (likePattern is not null && !NamesPolicy(reader.IsDBNull(4) ? null : reader.GetString(4), policyName))
            {
                continue;
            }

            if (reader.IsDBNull(1))
            {
                continue;
            }

            // A consent that has not started yet is included: it widens the writer's access as soon as it starts.
            var kind = PersistedVocabularies.GranteeType.FromStored(reader.GetString(0)) switch
            {
                GranteeType.Group => RowPolicyGranteeKind.Group,
                GranteeType.ServicePrincipal => RowPolicyGranteeKind.ServicePrincipal,
                _ => RowPolicyGranteeKind.User
            };
            into.Add(new RowPolicyGrantee(reader.GetString(1), kind));
        }
    }

    private async Task ReadProfilesAsync(DbConnection conn, string policyName, DateTimeOffset now, List<RowPolicyGrantee> into, CancellationToken ct)
    {
        var profileIds = new List<string>();
        await using (var cmd = conn.CreateGovernanceCommand(null, ProfileSql))
        {
            cmd.AddBound("@pattern", LikePattern(policyName));
            await using var reader = await _session.ExecuteReaderAsync(cmd, "row_policy_usage_access_profiles", ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (NamesPolicy(reader.GetString(1), policyName))
                {
                    profileIds.Add(reader.GetString(0));
                }
            }
        }

        foreach (var profileId in profileIds)
        {
            await using var cmd = conn.CreateGovernanceCommand(null, AssignmentSql);
            cmd.AddBound("@profileId", profileId);
            await using var reader = await _session.ExecuteReaderAsync(cmd, "row_policy_usage_assignments", ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var expires = UtcTimestamp.ReadNullable(reader, 2);
                if (expires is { } until && now >= until)
                {
                    continue;
                }

                var kind = PersistedVocabularies.AccessProfileSubjectType.FromStored(reader.GetString(1)) switch
                {
                    AccessProfileSubjectType.Group => RowPolicyGranteeKind.Group,
                    AccessProfileSubjectType.Role => RowPolicyGranteeKind.Role,
                    _ => RowPolicyGranteeKind.User
                };
                into.Add(new RowPolicyGrantee(reader.GetString(0), kind));
            }
        }
    }

    /// <summary>True when the stored JSON list of row-scope entries names <paramref name="policyName"/> (ordinal), as the engine reads it.</summary>
    internal static bool NamesPolicy(string? json, string policyName)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        // An unreadable document is treated as naming the policy: the lookup must never miss a use (fail closed).
        try
        {
            var entries = JsonSerializer.Deserialize<List<GrantRowScopeEntry>>(json);
            return entries is null || entries.Any(e => e is null || string.Equals(e.PolicyName, policyName, StringComparison.Ordinal));
        }
        catch (JsonException)
        {
            return true;
        }
    }

    /// <summary>A LIKE pattern that matches any text containing <paramref name="value"/>, with the escape character <c>\</c>.</summary>
    internal static string LikePattern(string value)
    {
        var sb = new StringBuilder(value.Length + 2).Append('%');
        foreach (var c in value)
        {
            if (c is '\\' or '%' or '_' or '[')
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }

        return sb.Append('%').ToString();
    }
}
