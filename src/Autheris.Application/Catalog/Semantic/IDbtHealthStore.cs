namespace Autheris.Application.Catalog.Semantic;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// What every replica must know of the dbt runs: the health of a table and the tests of a model. It is stored with the catalog settings of the
/// table, so the decision point sees a quarantine with the metadata of the table and needs no further read. Only tables of the catalog are stored.
/// </summary>
public interface IDbtHealthStore
{
    /// <summary>The recorded states; a table without one has no recorded run.</summary>
    Task<IReadOnlyList<DbtHealthState>> ReadHealthAsync(CancellationToken ct = default);

    /// <summary>Records the states in one transaction; the states of other tables stay.</summary>
    Task WriteHealthAsync(IReadOnlyCollection<DbtHealthState> states, CancellationToken ct = default);

    /// <summary>Removes the state of <paramref name="table"/>, or of every table when it is null.</summary>
    Task ClearHealthAsync(TableIdentifier? table, CancellationToken ct = default);

    /// <summary>The models of the last manifest with their tests.</summary>
    Task<IReadOnlyList<DbtModelTests>> ReadModelsAsync(CancellationToken ct = default);

    /// <summary>Replaces the models of the last manifest.</summary>
    Task ReplaceModelsAsync(IReadOnlyCollection<DbtModelTests> models, CancellationToken ct = default);
}

/// <summary>One dbt model, its table and the unique ids of the tests that read it.</summary>
public sealed record DbtModelTests(string UniqueId, TableIdentifier Table, IReadOnlyList<string> Tests);
