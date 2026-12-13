namespace Autheris.Application.Products;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// All <c>onDemand</c> views, ordered by schema and name (keyset after <paramref name="after"/>). A read that serves only the idle-drop
/// worker: it drops each cached result on every node of the cluster.
/// </summary>
public interface IOnDemandProductStore
{
    Task<IReadOnlyList<DataProduct>> ListOnDemandProductsAsync(DataProduct? after, int limit, CancellationToken ct = default);
}
