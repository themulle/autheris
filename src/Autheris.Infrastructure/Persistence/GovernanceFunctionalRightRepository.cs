namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Governance;
using Autheris.Domain.Interfaces;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Functional-right mappings in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>, registered
/// directly on <see cref="IFunctionalRightRepository"/>.
/// </summary>
public sealed class GovernanceFunctionalRightRepository(IGovernanceDbSession session) : IFunctionalRightRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));
    private RightsAndPoliciesStore? _store;

    private RightsAndPoliciesStore Store => _store ??= new RightsAndPoliciesStore(
        _session.Dialect is PostgreSqlGovernanceDialect ? RightsAndPoliciesDialect.PostgreSql : RightsAndPoliciesDialect.SqlServer,
        async (_, ct) =>
        {
            var connection = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
            return new RightsAndPoliciesScope(connection, connection.DisposeAsync);
        });

    public Task<IReadOnlyList<FunctionalRightMapping>> GetMappingsAsync(string realmId, CancellationToken ct = default) =>
        Store.GetMappingsAsync(realmId, ct);

    public Task<IReadOnlyList<FunctionalRightMapping>> GetApprovedMappingsForGroupsAndRolesAsync(string realmId, IReadOnlyCollection<string> groupsAndRoles, CancellationToken ct = default) =>
        Store.GetApprovedMappingsForGroupsAndRolesAsync(realmId, groupsAndRoles, ct);

    public Task<FunctionalRightMapping?> GetMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) =>
        Store.GetMappingAsync(realmId, groupOrRole, functionalRight, ct);

    public Task CreateMappingAsync(FunctionalRightMapping mapping, CancellationToken ct = default) =>
        Store.CreateMappingAsync(mapping, ct);

    public Task DeleteMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) =>
        Store.DeleteMappingAsync(realmId, groupOrRole, functionalRight, ct);
}
