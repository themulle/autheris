namespace Autheris.Domain.Interfaces;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Governance;

public interface IFunctionalRightRepository
{
    Task<IReadOnlyList<FunctionalRightMapping>> GetMappingsAsync(string realmId, CancellationToken ct = default);
    Task<IReadOnlyList<FunctionalRightMapping>> GetApprovedMappingsForGroupsAndRolesAsync(string realmId, IReadOnlyCollection<string> groupsAndRoles, CancellationToken ct = default);
    Task<FunctionalRightMapping?> GetMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default);
    Task CreateMappingAsync(FunctionalRightMapping mapping, CancellationToken ct = default);
    Task DeleteMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default);
}
