namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

public partial class GovernanceRepository
{
    internal const string SelectConsentPagePrefix =
        "SELECT c.id, c.table_id, c.consent_request_id, c.effect, c.grantee_type, c.grantee_sid, c.valid_from, c.valid_to, c.is_revoked, c.renewal_count, t.source_name, t.schema_name, t.table_name, c.grant_source, c.grant_record_seq, c.profile_assignment_id, c.expiry_notice_stage, c.grant_kind, c.approver_capacity, c.self_grant, c.target_columns, c.revoke_reason, c.object_pattern, c.data_source FROM CONSENTS c LEFT JOIN TABLES t ON c.table_id = t.id WHERE ";

    private const string SelectConsentPageSuffix =
        " ORDER BY c.id OFFSET 0 ROWS FETCH NEXT @take ROWS ONLY";

    public async Task<ConsentPage> GetConsentPageAsync(ConsentPageQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);

        var size = query.EffectivePageSize;
        var where = new StringBuilder("1 = 1");
        if (!query.IncludePatternGrants)
        {
            where.Append(" AND c.table_id IS NOT NULL");
        }

        if (query.Table is not null)
        {
            where.Append(" AND LOWER(t.source_name) = LOWER(@domain) AND LOWER(t.schema_name) = LOWER(@schema) AND LOWER(t.table_name) = LOWER(@table)");
        }

        if (query.DomainId is not null)
        {
            where.Append(" AND EXISTS (SELECT 1 FROM GOVERNANCE_DOMAIN_TABLES dt WHERE dt.table_id = c.table_id AND dt.domain_id = @domainId)");
        }

        if (query.GranteeType is not null)
        {
            where.Append(" AND c.grantee_type = @gtype");
        }

        List<string>? granteesNorm = null;
        if (query.Grantees is { Count: > 0 } rawGrantees)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            granteesNorm = new List<string>(Math.Min(rawGrantees.Count, ConsentPageQuery.MaxGranteeFilterCount));
            foreach (var raw in rawGrantees)
            {
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                var norm = ConsentSubjectFilter.Normalize(raw.Trim());
                if (seen.Add(norm))
                {
                    granteesNorm.Add(norm);
                    if (granteesNorm.Count >= ConsentPageQuery.MaxGranteeFilterCount)
                    {
                        break;
                    }
                }
            }
        }

        string? granteeNorm = null;
        if (granteesNorm is { Count: > 0 })
        {
            where.Append(" AND c.grantee_sid_norm IN (");
            for (int i = 0; i < granteesNorm.Count; i++)
            {
                if (i > 0)
                {
                    where.Append(", ");
                }

                where.Append("@gn").Append(i);
            }

            where.Append(')');
        }
        else
        {
            granteeNorm = string.IsNullOrWhiteSpace(query.Grantee) ? null : ConsentSubjectFilter.Normalize(query.Grantee.Trim());
            if (granteeNorm != null)
            {
                where.Append(" AND c.grantee_sid_norm = @gnorm");
            }
        }

        if (!query.IncludeInactive)
        {
            where.Append(" AND c.is_revoked = 0");
        }

        if (query.GrantKind is { } grantKind)
        {
            where.Append(" AND c.grant_kind = @gkind");
        }

        if (query.AfterId is not null)
        {
            where.Append(" AND c.id > @after");
        }

        var consents = new List<Consent>();
        var more = false;
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = SelectConsentPagePrefix + where.ToString() + SelectConsentPageSuffix;
            cmd.AddBound("@take", size + 1);
            if (query.Table is { } table)
            {
                cmd.AddBound("@domain", table.Domain);
                cmd.AddBound("@schema", table.Schema);
                cmd.AddBound("@table", table.TableName);
            }

            if (query.DomainId is { } domainId)
            {
                cmd.AddBound("@domainId", domainId.ToString("D"));
            }

            if (query.GranteeType is { } type)
            {
                cmd.AddBound("@gtype", PersistedVocabularies.GranteeType.ToStored(type));
            }

            if (granteesNorm is { Count: > 0 })
            {
                for (int i = 0; i < granteesNorm.Count; i++)
                {
                    cmd.AddBound($"@gn{i}", granteesNorm[i]);
                }
            }
            else if (granteeNorm != null)
            {
                cmd.AddBound("@gnorm", granteeNorm);
            }

            if (query.AfterId is { } after)
            {
                cmd.AddBound("@after", after.ToString());
            }

            if (query.GrantKind is { } gkind)
            {
                cmd.AddBound("@gkind", gkind.ToSqlString());
            }

            await using (var reader = await ExecuteReaderAsync(cmd, "ConsentPage.GetPage", ct).ConfigureAwait(false))
            {
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (consents.Count == size)
                    {
                        more = true;
                        break;
                    }

                    // A pattern grant has no table row: it is listed by its object pattern and data source.
                    var consent = ConsentWorkflowSql.BuildConsent(
                        Guid.Parse(reader.GetString(0)),
                        reader.IsDBNull(1) ? Guid.Empty : Guid.Parse(reader.GetString(1)),
                        reader.IsDBNull(10) ? default : new TableIdentifier(reader.GetString(10), reader.GetString(11), reader.GetString(12)),
                        reader.IsDBNull(2) ? null : Guid.Parse(reader.GetString(2)),
                        PersistedVocabularies.ConsentEffect.FromStored(reader.GetString(3)),
                        PersistedVocabularies.GranteeType.FromStored(reader.GetString(4)),
                        reader.IsDBNull(5) ? (Sid?)null : new Sid(reader.GetString(5)),
                        UtcTimestamp.Read(reader, 6),
                        UtcTimestamp.Read(reader, 7),
                        reader.GetInt32(8) == 1,
                        reader,
                        13,
                        renewalCount: reader.GetInt32(9), revokeReason: reader.FieldCount > 21 && !reader.IsDBNull(21) ? reader.GetString(21) : null,
                        objectPattern: ConsentWorkflowSql.ReadOptionalString(reader, 22),
                        dataSource: ConsentWorkflowSql.ReadOptionalString(reader, 23));
                    consents.Add(consent);
                }
            }
        }

        await HydrateConsentsBatchAsync(conn, consents, ct).ConfigureAwait(false);

        Guid? nextCursor = null;
        if (more && consents.Count > 0)
        {
            nextCursor = consents[^1].Id;
        }

        return new ConsentPage(consents, nextCursor);
    }
}
