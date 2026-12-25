namespace Autheris.Application.Governance.Interfaces;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public interface IDataContractEngine
{
    Task RegisterContractAsync(DataContract contract, CancellationToken cancellationToken = default);

    /// <summary>Registers the contract and records <paramref name="actor"/> as the writer. Engines that keep no writer ignore it.</summary>
    Task RegisterContractAsync(DataContract contract, string actor, CancellationToken cancellationToken = default) =>
        RegisterContractAsync(contract, cancellationToken);

    Task<DataContract?> GetContractAsync(TableIdentifier table, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DataContract>> ListContractsAsync(CancellationToken cancellationToken = default);
    Task<bool> UpdateAssertionResultAsync(string contractId, string assertionId, bool isPassing, string? failureReason = null, CancellationToken cancellationToken = default);
    Task<bool> IsTableHealthyAsync(TableIdentifier table, CancellationToken cancellationToken = default);
}
