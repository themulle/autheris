namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Caller-attribute definitions and service sets in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>,
/// registered directly on <see cref="ICallerAttributeRepository"/>.
/// </summary>
public sealed class GovernanceCallerAttributeRepository(IGovernanceDbSession session) : ICallerAttributeRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<CallerAttributeStoreSnapshot> LoadCallerAttributeSnapshotAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await CallerAttributeStore.LoadSnapshotAsync(conn, ct).ConfigureAwait(false);
    }

    public async Task<long> GetCallerAttributeGenerationAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await CallerAttributeStore.GetGenerationAsync(conn, ct).ConfigureAwait(false);
    }

    public async Task<CallerAttributeChangeResult> SaveDefinitionAsync(
        CallerAttributeDefinition definition, string actor, DateTimeOffset at, AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        return await _session.WriteWithAuditAsync(
            (c, tx) => CallerAttributeStore.SaveDefinitionAsync(c, tx, _session.Dialect, definition, actor, at, expectedHashes, ct),
            r => r == CallerAttributeChangeResult.Applied,
            audit is null ? [] : [audit],
            ct).ConfigureAwait(false);
    }

    public async Task<CallerAttributeChangeResult> DeleteDefinitionAsync(string name, AuditLogEntry? audit = null, CancellationToken ct = default)
    {
        return await _session.WriteWithAuditAsync(
            (c, tx) => CallerAttributeStore.DeleteDefinitionAsync(c, tx, name, ct),
            r => r == CallerAttributeChangeResult.Applied,
            audit is null ? [] : [audit],
            ct).ConfigureAwait(false);
    }

    public async Task<CallerAttributeChangeResult> SaveServiceSetAsync(
        string applicationId, string attributeName, IReadOnlyList<string> values, string actor, DateTimeOffset at,
        AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default)
    {
        return await _session.WriteWithAuditAsync(
            (c, tx) => CallerAttributeStore.SaveServiceSetAsync(c, tx, _session.Dialect, applicationId, attributeName, values, actor, at, expectedHashes, ct),
            r => r == CallerAttributeChangeResult.Applied,
            audit is null ? [] : [audit],
            ct).ConfigureAwait(false);
    }
}
