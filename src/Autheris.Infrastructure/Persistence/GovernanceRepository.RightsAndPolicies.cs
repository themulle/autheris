namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Governance;
using Autheris.Domain.Interfaces;
using Autheris.Infrastructure.Persistence.Dialects;

public partial class GovernanceRepository : IFunctionalRightRepository
{
    private RightsAndPoliciesStore? _rightsAndPoliciesStore;

    private RightsAndPoliciesStore RightsAndPoliciesInstance => _rightsAndPoliciesStore ??= new RightsAndPoliciesStore(
        _dialect is PostgreSqlGovernanceDialect ? RightsAndPoliciesDialect.PostgreSql : RightsAndPoliciesDialect.SqlServer,
        async (_, ct) =>
        {
            var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
            return new RightsAndPoliciesScope(connection, connection.DisposeAsync);
        });

    public Task<IReadOnlyList<FunctionalRightMapping>> GetMappingsAsync(string realmId, CancellationToken ct = default) =>
        RightsAndPoliciesInstance.GetMappingsAsync(realmId, ct);

    public Task<IReadOnlyList<FunctionalRightMapping>> GetApprovedMappingsForGroupsAndRolesAsync(string realmId, IReadOnlyCollection<string> groupsAndRoles, CancellationToken ct = default) =>
        RightsAndPoliciesInstance.GetApprovedMappingsForGroupsAndRolesAsync(realmId, groupsAndRoles, ct);

    public Task<FunctionalRightMapping?> GetMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) =>
        RightsAndPoliciesInstance.GetMappingAsync(realmId, groupOrRole, functionalRight, ct);

    public Task CreateMappingAsync(FunctionalRightMapping mapping, CancellationToken ct = default) =>
        RightsAndPoliciesInstance.CreateMappingAsync(mapping, ct);

    public Task DeleteMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) =>
        RightsAndPoliciesInstance.DeleteMappingAsync(realmId, groupOrRole, functionalRight, ct);
}
