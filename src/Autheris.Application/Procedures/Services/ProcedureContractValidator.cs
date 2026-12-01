namespace Autheris.Application.Procedures.Services;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Model;

internal sealed record ProcedureContractValidationOutcome(
    bool IsValid,
    string? FailureCode,
    string? FailureDetail,
    bool IsHardDisable,
    ProcedureValidationResult? ValidationResult);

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

    public static async Task<ProcedureContractValidationOutcome> ValidateAsync(
        ProcedureDefinition definition,
        ITableMetadataRepository? tableRepository,
        VirtualFilterSnapshot? filterSnapshot,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(definition);

        var referenced = definition.ReferencedTables;
        if (string.IsNullOrWhiteSpace(definition.ResultTable)
            || definition.DeclaredOutputs.Count == 0
            || referenced.Count == 0)
        {
            return new ProcedureContractValidationOutcome(false, ContractIncompleteCode, null, false, null);
        }

        if (tableRepository != null)
        {
            foreach (var tableKey in referenced.Concat([definition.ResultTable!]).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!definition.TryResolveTable(tableKey, out var tableId))
                {
                    return new ProcedureContractValidationOutcome(false, TableNotRegisteredCode, tableKey, false, null);
                }

                var meta = await tableRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
                if (meta == null || meta.Columns.Count == 0)
                {
                    return new ProcedureContractValidationOutcome(false, TableNotRegisteredCode, tableKey, false, null);
                }
            }
        }

        if (definition.RlsMode == ProcedureRlsMode.SessionContext
            && definition.RowScopeKey.Count == 0
            && filterSnapshot != null
            && ProcedureDefinitionLoader.HasActiveRowFilters(filterSnapshot, definition))
        {
            return new ProcedureContractValidationOutcome(false, RowScopeRequiredCode, null, true, null);
        }

        var sources = definition.DeclaredOutputSources.Count > 0
            ? definition.DeclaredOutputSources
            : null;

        var result = new ProcedureValidationResult(
            IsValid: true,
            Errors: [],
            ResultColumns: definition.DeclaredOutputs,
            ReferencedTables: referenced,
            ParameterSqlTypes: definition.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase),
            ResultColumnSources: sources);

        return new ProcedureContractValidationOutcome(true, null, null, false, result);
    }
}
