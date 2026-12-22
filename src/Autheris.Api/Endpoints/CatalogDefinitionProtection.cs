namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

/// <summary>The protection a definition would remove together with one column: its classifications and the number of mask overrides.</summary>
internal sealed record RemovedColumnProtection(string Column, IReadOnlyList<string> Classifications, int MaskOverrides);

/// <summary>Finds the classified or masked columns a dataset definition would remove, so the endpoints can refuse or audit the removal.</summary>
internal static class CatalogDefinitionProtection
{
    /// <summary>
    /// The columns of <paramref name="existing"/> that a definition declaring <paramref name="declaredColumns"/> would remove while they carry an
    /// effective classification (global or local scope) or a mask override. A definition replaces the column set, and a renamed or re-added
    /// column starts unprotected, so the removal needs an explicit acknowledgement.
    /// </summary>
    internal static async Task<IReadOnlyList<RemovedColumnProtection>> FindRemovedAsync(
        TableMetadata? existing,
        IEnumerable<string> declaredColumns,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (existing is null)
        {
            return [];
        }

        var declared = new HashSet<string>(declaredColumns, StringComparer.OrdinalIgnoreCase);
        var removed = existing.Columns.Where(c => !declared.Contains(c.ColumnName)).ToList();
        if (removed.Count == 0)
        {
            return [];
        }

        var ids = removed.Select(static c => c.Id.ToString()).ToList();
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> classifications =
            new Dictionary<string, IReadOnlyList<ColumnClassification>>();
        IReadOnlyDictionary<string, IReadOnlyList<ColumnMaskOverride>> overrides =
            new Dictionary<string, IReadOnlyList<ColumnMaskOverride>>();
        if (httpContext.RequestServices?.GetService<IClassificationRepository>() is { } repository)
        {
            classifications = await repository.GetColumnClassificationsBatchAsync(ids, ClassificationScopes.Local, ct).ConfigureAwait(false);
            overrides = await repository.GetColumnMaskOverridesBatchAsync(ids, ClassificationScopes.Local, ct).ConfigureAwait(false);
        }

        var result = new List<RemovedColumnProtection>();
        foreach (var column in removed)
        {
            var codes = new List<string>();
            AddCodes(codes, classifications.TryGetValue(column.Id.ToString(), out var rows) ? rows.Select(static r => r.Code) : []);
            AddCodes(codes, existing.ColumnClassifications.TryGetValue(column.ColumnName, out var stored) ? stored.Select(static r => r.Code) : []);
            var maskOverrides = overrides.TryGetValue(column.Id.ToString(), out var overrideRows) ? overrideRows.Count : 0;
            if (maskOverrides == 0 && existing.ColumnMaskingRules.ContainsKey(column.ColumnName))
            {
                maskOverrides = 1;
            }

            if (codes.Count > 0 || maskOverrides > 0)
            {
                result.Add(new RemovedColumnProtection(column.ColumnName, codes, maskOverrides));
            }
        }

        return result;
    }

    private static void AddCodes(List<string> codes, IEnumerable<string> found)
    {
        foreach (var code in found)
        {
            if (!string.Equals(code, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase) &&
                !codes.Contains(code, StringComparer.OrdinalIgnoreCase))
            {
                codes.Add(code);
            }
        }
    }

    internal static string RefusalMessage(IReadOnlyList<RemovedColumnProtection> removed) =>
        "The definition would remove columns that carry a classification or a mask override: " +
        string.Join(", ", removed.Select(static r => r.Column)) +
        ". Keep the columns, or set acknowledgeProtectionRemoval to true to remove them together with their protection.";
}
