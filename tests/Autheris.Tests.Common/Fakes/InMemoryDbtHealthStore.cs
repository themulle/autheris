using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Fakes;

/// <summary>The governance store of the dbt states as replicas share it. Tables are found without letter case, as in the catalog.</summary>
public sealed class InMemoryDbtHealthStore : IDbtHealthStore
{
    private readonly Dictionary<string, DbtHealthState> _states = new(StringComparer.OrdinalIgnoreCase);
    private IReadOnlyList<DbtModelTests> _models = [];

    public int Reads { get; private set; }

    public bool Unavailable { get; set; }

    public Task<IReadOnlyList<DbtHealthState>> ReadHealthAsync(CancellationToken ct = default)
    {
        Reads++;
        return Unavailable ? throw new InvalidOperationException("The store is not available.") : Task.FromResult<IReadOnlyList<DbtHealthState>>([.. _states.Values]);
    }

    public Task WriteHealthAsync(IReadOnlyCollection<DbtHealthState> states, CancellationToken ct = default)
    {
        foreach (var state in states)
        {
            _states[state.Table.ToString()] = state;
        }

        return Task.CompletedTask;
    }

    public Task ClearHealthAsync(TableIdentifier? table, CancellationToken ct = default)
    {
        if (table is { } one)
        {
            _states.Remove(one.ToString());
        }
        else
        {
            _states.Clear();
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<DbtModelTests>> ReadModelsAsync(CancellationToken ct = default) => Task.FromResult(_models);

    public Task ReplaceModelsAsync(IReadOnlyCollection<DbtModelTests> models, CancellationToken ct = default)
    {
        _models = [.. models];
        return Task.CompletedTask;
    }
}
