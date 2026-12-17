namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>
/// Outcome of the declared-only contract validation. <see cref="Definition"/> is the definition to activate: the validated one, or a copy
/// whose <see cref="ProcedureDefinition.TableSource"/> names the mapped catalog source its tables were found under.
/// </summary>
internal sealed record ProcedureContractValidationOutcome(
    bool IsValid,
    string? FailureCode,
    string? FailureDetail,
    bool IsHardDisable,
    ProcedureValidationResult? ValidationResult,
    ProcedureDefinition? Definition = null);

/// <summary>
/// Shared declared-only contract validator used by both <see cref="ProcedureRegistrationService"/>
/// and <see cref="Autheris.Application.Products.Sync.ProductSyncService"/> so Git-synced procedures
/// obey the exact same catalog and row-scope rules as directory-loaded procedures.
/// </summary>
internal static class ProcedureContractValidator
{
    public const string ContractIncompleteCode = "DECLARED_CONTRACT_INCOMPLETE";
    public const string TableNotRegisteredCode = "TABLE_NOT_REGISTERED";
    public const string RowScopeRequiredCode = "ROW_SCOPE_REQUIRED";

    /// <summary>
    /// Validates a declaration. A read procedure needs <c>referenced_tables</c>, <c>result_table</c> and <c>outputs</c>; a write procedure
    /// returns no rows and needs <c>referenced_tables</c> only (a declared <c>result_table</c> is still checked). The declared tables resolve
    /// under the procedure's data source first, then under each of <paramref name="tableSourceAliases"/> (catalog source names that map to
    /// that same data source); the first name under which every declared table is registered wins.
    /// </summary>
    public static async Task<ProcedureContractValidationOutcome> ValidateAsync(
        ProcedureDefinition definition,
        ITableMetadataRepository? tableRepository,
        VirtualFilterSnapshot? filterSnapshot,
        CancellationToken ct,
        IReadOnlyList<string>? tableSourceAliases = null)
    {
        ArgumentNullException.ThrowIfNull(definition);

        var referenced = definition.ReferencedTables;
        var missing = MissingContractKeys(definition);
        if (missing is not null)
        {
            return new ProcedureContractValidationOutcome(false, ContractIncompleteCode, missing, false, null);
        }

        var resolved = definition;
        if (tableRepository != null)
        {
            var keys = string.IsNullOrWhiteSpace(definition.ResultTable)
                ? referenced.Distinct(StringComparer.OrdinalIgnoreCase).ToList()
                : referenced.Append(definition.ResultTable!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            // the data source itself first: its first unregistered key is the reported detail.
            var unresolved = await FirstUnresolvedAsync(definition.CatalogDomain, keys, tableRepository, ct).ConfigureAwait(false);
            string? tableSource = null;
            if (unresolved is not null)
            {
                foreach (var alias in tableSourceAliases ?? [])
                {
                    if (await FirstUnresolvedAsync(alias, keys, tableRepository, ct).ConfigureAwait(false) is null)
                    {
                        tableSource = alias;
                        break;
                    }
                }

                if (tableSource is null)
                {
                    return new ProcedureContractValidationOutcome(false, TableNotRegisteredCode, unresolved, false, null);
                }
            }

            resolved = string.Equals(definition.TableSource, tableSource, StringComparison.OrdinalIgnoreCase)
                ? definition
                : definition with { TableSource = tableSource };
        }

        if (resolved.RlsMode == ProcedureRlsMode.SessionContext
            && resolved.RowScopeKey.Count == 0
            && filterSnapshot != null
            && ProcedureDefinitionLoader.HasActiveRowFilters(filterSnapshot, resolved))
        {
            return new ProcedureContractValidationOutcome(false, RowScopeRequiredCode, null, true, null);
        }

        var sources = resolved.DeclaredOutputSources.Count > 0
            ? resolved.DeclaredOutputSources
            : null;

        var result = new ProcedureValidationResult(
            IsValid: true,
            Errors: [],
            ResultColumns: resolved.DeclaredOutputs,
            ReferencedTables: referenced,
            ParameterSqlTypes: resolved.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase),
            ResultColumnSources: sources);

        return new ProcedureContractValidationOutcome(true, null, null, false, result, resolved);
    }

    /// <summary>
    /// The catalog source names that map to <paramref name="dataSource"/>: every <c>Gateway:Dbt:DatabaseMappings</c> and
    /// <c>Gateway:WebSql:DataSourceMappings</c> key whose target is that data source (case-insensitive), in ordinal order. A mapping to any
    /// other data source never counts, so a table of another source is never resolved.
    /// </summary>
    public static IReadOnlyList<string> TableSourceAliases(GatewayOptions? options, string? dataSource)
    {
        if (options is null || string.IsNullOrWhiteSpace(dataSource))
        {
            return [];
        }

        var target = dataSource.Trim();
        var aliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddAliases(options.Dbt?.DatabaseMappings, target, aliases);
        AddAliases(options.WebSql?.DataSourceMappings, target, aliases);
        return aliases.Count == 0 ? [] : [.. aliases.Order(StringComparer.Ordinal)];
    }

    private static void AddAliases(IReadOnlyDictionary<string, string>? mappings, string target, HashSet<string> aliases)
    {
        if (mappings is null)
        {
            return;
        }

        foreach (var (name, mapped) in mappings)
        {
            if (!string.IsNullOrWhiteSpace(name) &&
                !string.IsNullOrWhiteSpace(mapped) &&
                string.Equals(mapped.Trim(), target, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(name.Trim(), target, StringComparison.OrdinalIgnoreCase))
            {
                aliases.Add(name.Trim());
            }
        }
    }

    /// <summary>The missing contract keys as a comma-separated list, or null when the contract is complete for its mode.</summary>
    private static string? MissingContractKeys(ProcedureDefinition definition)
    {
        List<string>? missing = null;
        if (definition.ReferencedTables.Count == 0)
        {
            (missing ??= []).Add("referenced_tables");
        }

        // a write procedure returns no result set, so it declares no result table and no outputs.
        if (definition.Mode == ProcedureMode.Read)
        {
            if (string.IsNullOrWhiteSpace(definition.ResultTable))
            {
                (missing ??= []).Add("result_table");
            }

            if (definition.DeclaredOutputs.Count == 0)
            {
                (missing ??= []).Add("outputs");
            }
        }

        return missing is null ? null : "missing " + string.Join(", ", missing);
    }

    /// <summary>The first key not registered (with columns) under <paramref name="domain"/>, or null when all are.</summary>
    private static async Task<string?> FirstUnresolvedAsync(
        string domain,
        IReadOnlyList<string> keys,
        ITableMetadataRepository tableRepository,
        CancellationToken ct)
    {
        foreach (var key in keys)
        {
            if (!TryResolve(domain, key, out var tableId))
            {
                return key;
            }

            var meta = await tableRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
            if (meta == null || meta.Columns.Count == 0)
            {
                return key;
            }
        }

        return null;
    }

    /// <summary>The same rule as <see cref="ProcedureDefinition.TryResolveTable"/>: the key under the domain, else the key as written.</summary>
    private static bool TryResolve(string domain, string key, out TableIdentifier tableId)
    {
        try
        {
            return TableIdentifier.TryParse(domain + "." + key, out tableId) || TableIdentifier.TryParse(key, out tableId);
        }
        catch (ArgumentException)
        {
            tableId = default;
            return false;
        }
    }
}
