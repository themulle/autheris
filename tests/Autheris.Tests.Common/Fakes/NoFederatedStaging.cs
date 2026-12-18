namespace Autheris.Tests.Common.Fakes;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Olap;

/// <summary>
/// An <see cref="IFederatedStagingService"/> for OLAP tests without federated plugin tables (#1934): every call is a test failure,
/// because only a request with a federated plugin table may reach the shared federated staging.
/// </summary>
public sealed class NoFederatedStaging : IFederatedStagingService
{
    public static readonly NoFederatedStaging Instance = new();

    public Task<IReadOnlyList<OlapTableSource>> StageAsync(
        IReadOnlyList<StagingTableRequest> tables,
        ClaimsPrincipal user,
        FederationBudget budget,
        CancellationToken ct = default) =>
        throw new InvalidOperationException("This OLAP request must not reach the shared federated staging.");
}
