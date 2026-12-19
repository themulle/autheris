namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Interfaces;

/// <summary>
/// Read-only authorization migration report queries over <see cref="IGovernanceDbSession"/>.
/// </summary>
public sealed class GovernanceAuthzMigrationReportStore(IGovernanceDbSession session)
{
    private const string DeactivatedAssignmentsSql = "SELECT profile_id, subject, subject_type, deactivated_reason FROM ACCESS_PROFILE_ASSIGNMENTS WHERE deactivated_reason IS NOT NULL ORDER BY profile_id, subject";
    private const string RevokedRowFilterConsentsSql = "SELECT id, table_id, revoke_reason FROM CONSENTS WHERE is_revoked = 1 AND revoke_reason = 'OD38_ROW_FILTER_NOT_CONVERTIBLE' ORDER BY id";

    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<IReadOnlyList<DeactivatedProfileAssignment>> GetDeactivatedAssignmentsAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, DeactivatedAssignmentsSql);
        var rows = new List<DeactivatedProfileAssignment>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new DeactivatedProfileAssignment(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3)));
        }

        return rows;
    }

    public async Task<IReadOnlyList<RevokedRowFilterConsent>> GetRevokedRowFilterConsentsAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, RevokedRowFilterConsentsSql);
        var rows = new List<RevokedRowFilterConsent>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new RevokedRowFilterConsent(reader.GetString(0), reader.GetString(1), reader.GetString(2)));
        }

        return rows;
    }
}
