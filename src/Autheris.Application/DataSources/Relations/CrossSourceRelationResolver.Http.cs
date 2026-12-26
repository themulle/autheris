namespace Autheris.Application.DataSources.Relations;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

public sealed partial class CrossSourceRelationResolver
{
    private async Task<CrossSourceRelationResult> ResolveHttpRelationAsync(
        CrossSourceRelationRequest request,
        TableRelation relation,
        TableMetadata childMetadata,
        TableAccessDecision childDecision,
        CompositeKey?[] parentKeysByIndex,
        List<CompositeKey> distinctKeys,
        IReadOnlyList<string> columnsToProject,
        IReadOnlyList<string> readColumns,
        CancellationToken ct)
    {
        var descriptor = childMetadata.HttpEndpoint
            ?? throw new InvalidOperationException($"The HTTP table '{childMetadata.Identifier}' has no HttpEndpoint descriptor.");

        var executionService = _executionService
            ?? throw new GatewayNotImplementedException($"No execution service is configured for '{childMetadata.Identifier}'.");

        var childPolicy = EffectiveTablePolicy.Of(childDecision, childMetadata);
        childPolicy.EnsureRowsCanBeFiltered();

        var groupedByTargetKey = new Dictionary<CompositeKey, List<IReadOnlyDictionary<string, object?>>>();
        int batchesExecuted = 0;
        int totalMaterialized = 0;

        if (distinctKeys.Count > 0)
        {
            var effectiveParams = HttpEndpointParameterRules.ResolveEffectiveParameters(descriptor);
            var paramByName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in effectiveParams)
            {
                paramByName.TryAdd(p.Name, p.Name);
            }

            foreach (var placeholder in HttpEndpointParameterRules.ExtractPathPlaceholders(descriptor.PathTemplate))
            {
                paramByName.TryAdd(placeholder, placeholder);
            }

            var mappedJoinIndices = new List<(int JoinIndex, string JoinColumn, string ParamName)>();
            for (int i = 0; i < relation.JoinKeysChild.Count; i++)
            {
                var joinCol = relation.JoinKeysChild[i];
                if (paramByName.TryGetValue(joinCol, out var canonicalParam))
                {
                    mappedJoinIndices.Add((i, joinCol, canonicalParam));
                }
            }

            List<IReadOnlyDictionary<string, object?>> rawRows;
            if (mappedJoinIndices.Count == 0)
            {
                batchesExecuted = 1;
                var baseArgs = request.OperationArguments is { Count: > 0 }
                    ? new Dictionary<string, object?>(request.OperationArguments, StringComparer.OrdinalIgnoreCase)
                    : new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                var fetched = await executionService.ExecuteDeclarativeHttpReadAsync(
                    childMetadata,
                    request.User,
                    childDecision,
                    baseArgs,
                    readColumns,
                    requestHeaders: null,
                    ct).ConfigureAwait(false);
                rawRows = fetched.ToList();
            }
            else
            {
                var maxConcurrency = Math.Max(1, descriptor.MaxConcurrentRequests);
                using var throttle = new SemaphoreSlim(maxConcurrency, maxConcurrency);
                // one slot per requested key, so the rows keep the order in which the keys and the API delivered them
                var collected = new List<IReadOnlyDictionary<string, object?>>?[distinctKeys.Count];

                var tasks = distinctKeys.Select(async (key, keyIndex) =>
                {
                    await throttle.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        // an explicit child operation argument that conflicts with the parent join key fails closed to zero rows for this key
                        var perKeyArgs = BindKeyArguments(request.OperationArguments, mappedJoinIndices, key);
                        if (perKeyArgs is null)
                        {
                            return;
                        }

                        var rows = await executionService.ExecuteDeclarativeHttpReadAsync(
                            childMetadata,
                            request.User,
                            childDecision,
                            perKeyArgs,
                            readColumns,
                            requestHeaders: null,
                            ct).ConfigureAwait(false);

                        var keyRows = new List<IReadOnlyDictionary<string, object?>>();
                        foreach (var row in rows)
                        {
                            var verified = VerifyAndEnrichMappedHttpKeys(row, mappedJoinIndices, key);
                            if (verified != null)
                            {
                                keyRows.Add(verified);
                            }
                        }

                        collected[keyIndex] = keyRows;
                    }
                    finally
                    {
                        throttle.Release();
                    }
                });

                await Task.WhenAll(tasks).ConfigureAwait(false);
                batchesExecuted = distinctKeys.Count;
                rawRows = collected.Where(r => r is not null).SelectMany(r => r!).ToList();
            }

            foreach (var rawRow in rawRows)
            {
                if (!childPolicy.Admits(rawRow))
                {
                    continue;
                }

                if (!TryExtractKey(rawRow, relation.JoinKeysChild, out var targetKey))
                {
                    continue;
                }

                totalMaterialized++;
                if (totalMaterialized > _options.MaxNestedRows)
                {
                    throw new RowLimitExceededException(
                        $"Cross-source relation '{relation.RelationName}' exceeded the maximum nested row budget of {_options.MaxNestedRows}.");
                }

                var maskedRow = ProjectAndMaskRow(rawRow, columnsToProject, childMetadata, childDecision);
                if (!groupedByTargetKey.TryGetValue(targetKey, out var list))
                {
                    list = new List<IReadOnlyDictionary<string, object?>>();
                    groupedByTargetKey[targetKey] = list;
                }

                list.Add(maskedRow);
            }
        }

        var manyToOneResults = new IReadOnlyDictionary<string, object?>?[request.ParentRows.Count];
        var oneToManyResults = new IReadOnlyList<IReadOnlyDictionary<string, object?>>[request.ParentRows.Count];

        for (int i = 0; i < request.ParentRows.Count; i++)
        {
            var parentKey = parentKeysByIndex[i];
            if (parentKey.HasValue && groupedByTargetKey.TryGetValue(parentKey.Value, out var matchedRows) && matchedRows.Count > 0)
            {
                manyToOneResults[i] = matchedRows[0];
                oneToManyResults[i] = request.PerParentLimit is > 0 && matchedRows.Count > request.PerParentLimit.Value
                    ? matchedRows.GetRange(0, request.PerParentLimit.Value)
                    : matchedRows;
            }
            else
            {
                manyToOneResults[i] = null;
                oneToManyResults[i] = Array.Empty<IReadOnlyDictionary<string, object?>>();
            }
        }

        double queryCost = (batchesExecuted * _options.CostPerBatch) + (totalMaterialized * _options.CostPerRow);

        await RecordTargetAuditAsync(
            request.User,
            relation,
            childMetadata.Identifier,
            allowed: true,
            batchesExecuted,
            totalMaterialized,
            ct,
            childDecision.Grants).ConfigureAwait(false);

        return new CrossSourceRelationResult(
            Relation: relation,
            ManyToOneByParentIndex: manyToOneResults,
            OneToManyByParentIndex: oneToManyResults,
            BatchesExecuted: batchesExecuted,
            TargetRowsMaterialized: totalMaterialized,
            QueryCost: queryCost);
    }

    /// <summary>The operation arguments of one key-bound request: the explicit ones plus the parent key; null when an explicit argument conflicts with the key.</summary>
    private static Dictionary<string, object?>? BindKeyArguments(
        IReadOnlyDictionary<string, object?>? operationArguments,
        List<(int JoinIndex, string JoinColumn, string ParamName)> mappedJoinIndices,
        CompositeKey key)
    {
        var args = operationArguments is { Count: > 0 }
            ? new Dictionary<string, object?>(operationArguments, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (joinIndex, _, paramName) in mappedJoinIndices)
        {
            var keyVal = key.Values[joinIndex];
            if (args.TryGetValue(paramName, out var existingVal) && existingVal is not null && !HttpKeyValuesEqual(existingVal, keyVal))
            {
                return null;
            }

            args[paramName] = keyVal;
        }

        return args;
    }

    internal static IReadOnlyDictionary<string, object?>? VerifyAndEnrichMappedHttpKeys(
        IReadOnlyDictionary<string, object?> row,
        IReadOnlyList<(int JoinIndex, string JoinColumn, string ParamName)> mappedJoinIndices,
        CompositeKey key)
    {
        Dictionary<string, object?>? copy = null;
        foreach (var (joinIndex, joinColumn, _) in mappedJoinIndices)
        {
            var expected = key.Values[joinIndex];
            if (TryGetHttpValueIgnoreCase(row, joinColumn, out var actual))
            {
                if (!HttpKeyValuesEqual(actual, expected))
                {
                    return null;
                }

                // The row is grouped under the parent key that caused the request: a key that only matched as text (42 and "42", a GUID in
                // another letter case) takes the typed value of that key, so the grouping finds its parent.
                if (!Equals(actual, expected))
                {
                    copy ??= new Dictionary<string, object?>(row, StringComparer.OrdinalIgnoreCase);
                    copy[joinColumn] = expected;
                }
            }
            else
            {
                copy ??= new Dictionary<string, object?>(row, StringComparer.OrdinalIgnoreCase);
                copy[joinColumn] = expected;
            }
        }

        return copy ?? row;
    }

    private static bool TryGetHttpValueIgnoreCase(IReadOnlyDictionary<string, object?> row, string key, out object? value)
    {
        if (row.TryGetValue(key, out value))
        {
            return true;
        }

        foreach (var (k, v) in row)
        {
            if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        value = null;
        return false;
    }

    private static bool HttpKeyValuesEqual(object? left, object? right)
    {
        if (left is null or DBNull || right is null or DBNull)
        {
            return false;
        }

        if (Equals(left, right))
        {
            return true;
        }

        if (left is Guid || right is Guid)
        {
            return Guid.TryParse(Convert.ToString(left, CultureInfo.InvariantCulture), out var leftGuid)
                && Guid.TryParse(Convert.ToString(right, CultureInfo.InvariantCulture), out var rightGuid)
                && leftGuid == rightGuid;
        }

        return string.Equals(
            Convert.ToString(left, CultureInfo.InvariantCulture),
            Convert.ToString(right, CultureInfo.InvariantCulture),
            StringComparison.Ordinal);
    }
}
