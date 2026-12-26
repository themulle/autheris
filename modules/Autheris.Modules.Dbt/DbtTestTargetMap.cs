namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed class DbtTestTargetMap(IDbtHealthStore store) : IDbtTestTargetMap
{
    private sealed record Mapping(
        Dictionary<string, TableIdentifier> ModelToTable,
        Dictionary<string, IReadOnlyList<string>> TestToModels
    );

    private volatile Mapping? _mapping;

    public void Replace(
        IReadOnlyDictionary<string, TableIdentifier> modelToTable,
        IReadOnlyDictionary<string, IReadOnlyList<string>> testToModels)
    {
        var modelDict = new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in modelToTable)
        {
            modelDict[k] = v;
        }

        var testDict = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in testToModels)
        {
            testDict[k] = v;
        }

        _mapping = new Mapping(modelDict, testDict);
    }

    public async Task SaveAsync(CancellationToken ct = default)
    {
        if (_mapping is not { } mapping)
        {
            return;
        }

        var testsOf = mapping.TestToModels.SelectMany(static t => t.Value.Select(model => (Model: model, Test: t.Key))).ToLookup(static t => t.Model, static t => t.Test, StringComparer.OrdinalIgnoreCase);

        // the map also holds the short name of each model; the unique id is the one with parts
        await store.ReplaceModelsAsync(
            [.. mapping.ModelToTable.Where(static m => m.Key.Contains('.', StringComparison.Ordinal)).Select(m => new DbtModelTests(m.Key, m.Value, [.. testsOf[m.Key].Order(StringComparer.Ordinal)]))], ct)
            .ConfigureAwait(false);
    }

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        var models = await store.ReadModelsAsync(ct).ConfigureAwait(false);
        if (models.Count > 0)
        {
            Replace(
                models.SelectMany(static m => new[] { KeyValuePair.Create(m.UniqueId, m.Table), KeyValuePair.Create(m.UniqueId.Split('.')[^1], m.Table) })
                    .DistinctBy(static m => m.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(StringComparer.OrdinalIgnoreCase),
                models.SelectMany(static m => m.Tests.Select(test => (Test: test, m.UniqueId))).GroupBy(static t => t.Test, static t => t.UniqueId, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(static g => g.Key, static g => (IReadOnlyList<string>)[.. g], StringComparer.OrdinalIgnoreCase));
        }
    }

    public bool TryResolveTest(string testUniqueId, out IReadOnlyList<TableIdentifier> tables)
    {
        tables = Array.Empty<TableIdentifier>();
        if (_mapping is not { } mapping)
        {
            return false;
        }

        if (mapping.TestToModels.TryGetValue(testUniqueId, out var modelIds))
        {
            var resolved = new List<TableIdentifier>();
            foreach (var mId in modelIds)
            {
                if (mapping.ModelToTable.TryGetValue(mId, out var tid))
                {
                    if (!resolved.Contains(tid))
                    {
                        resolved.Add(tid);
                    }
                }
            }

            if (resolved.Count > 0)
            {
                tables = resolved;
                return true;
            }
        }

        return false;
    }

    public bool TryResolveModel(string modelUniqueId, out TableIdentifier table)
    {
        table = default;
        if (_mapping is not { } mapping)
        {
            return false;
        }

        if (mapping.ModelToTable.TryGetValue(modelUniqueId, out table))
        {
            return true;
        }

        var parts = modelUniqueId.Split('.');
        if (parts.Length > 0 && mapping.ModelToTable.TryGetValue(parts[^1], out table))
        {
            return true;
        }

        return false;
    }

    public IReadOnlyDictionary<string, TableIdentifier> GetKnownModels()
    {
        if (_mapping is { } mapping)
        {
            return mapping.ModelToTable;
        }

        return new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase);
    }
}
