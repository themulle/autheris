namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Resolves the physical base table of a semantic model (#112 M-3: the base table is selected only by the model-to-table mapping).
/// Shared by the metric query path and the import validator. A semantic virtual table (the catalog view a manifest import creates) is
/// never a base table. Only exact identifiers are tried: a model never binds to a table its <c>relation_name</c> does not name (there
/// is no leaf-name search), and the model name is a candidate only for a model without <c>relation_name</c>.
/// </summary>
public sealed class SemanticBaseTableResolver
{
    private readonly ITableMetadataRepository _repository;
    private readonly IReadOnlyDictionary<string, string>? _databaseMappings;

    /// <param name="repository">The catalog.</param>
    /// <param name="databaseMappings">
    /// Optional dbt database name to data source name (<c>Gateway:Dbt:DatabaseMappings</c>); a mapped database adds the mapped identifier
    /// right after the identifier the relation names.
    /// </param>
    public SemanticBaseTableResolver(ITableMetadataRepository repository, IReadOnlyDictionary<string, string>? databaseMappings = null)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        _databaseMappings = databaseMappings;
    }

    /// <summary>The identifiers tried, in order, for <paramref name="model"/>.</summary>
    public static IReadOnlyList<TableIdentifier> Candidates(DbtSemanticModel model, IReadOnlyDictionary<string, string>? databaseMappings = null)
    {
        ArgumentNullException.ThrowIfNull(model);
        var candidates = new List<TableIdentifier>();
        if (!string.IsNullOrWhiteSpace(model.NodeRelation))
        {
            var cleaned = model.NodeRelation.Replace("\"", string.Empty, StringComparison.Ordinal).Replace("`", string.Empty, StringComparison.Ordinal).Trim();
            var parts = cleaned.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (TableIdentifier.TryParse(cleaned, out var parsed))
            {
                candidates.Add(parsed);
            }

            if (parts.Length == 3 && databaseMappings is not null &&
                databaseMappings.TryGetValue(parts[0], out var mapped) && !string.IsNullOrWhiteSpace(mapped) &&
                TryCreate(mapped.Trim(), parts[1], parts[2]) is { } mappedId && !candidates.Contains(mappedId))
            {
                candidates.Add(mappedId);
            }
            else if (parts.Length == 2)
            {
                candidates.Add(new TableIdentifier("default", parts[0], parts[1]));
            }
            else if (parts.Length == 1)
            {
                candidates.Add(new TableIdentifier("default", "public", parts[0]));
                candidates.Add(new TableIdentifier("default", "dbo", parts[0]));
            }

            return candidates;
        }

        if (TableIdentifier.TryParse(model.Name, out var modelId))
        {
            candidates.Add(modelId);
        }

        if (TryCreate("default", "public", model.Name) is { } byName)
        {
            // A model name that cannot be a table name is never a candidate (the manifest validator rejects it at import).
            candidates.Add(byName);
        }

        return candidates;
    }

    /// <summary>The active base table of the model, or <c>null</c> when none resolves.</summary>
    /// <param name="isVisible">Optional scope filter: a table it rejects is treated as absent (the caller cannot see it).</param>
    public async Task<TableMetadata?> TryResolveAsync(DbtSemanticModel model, Func<TableMetadata, bool>? isVisible = null, CancellationToken ct = default)
    {
        foreach (var candidate in Candidates(model, _databaseMappings))
        {
            var meta = await _repository.GetTableMetadataAsync(candidate, ct).ConfigureAwait(false)
                ?? Autheris.Application.DataSources.VirtualSystemTables.Get(candidate);
            if (meta != null && meta.Table.IsActive && !SemanticVirtualTables.IsVirtualTable(meta) && (isVisible is null || isVisible(meta)))
            {
                return meta;
            }
        }

        return null;
    }

    private static TableIdentifier? TryCreate(string domain, string schema, string table)
    {
        try
        {
            return new TableIdentifier(domain, schema, table);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}
