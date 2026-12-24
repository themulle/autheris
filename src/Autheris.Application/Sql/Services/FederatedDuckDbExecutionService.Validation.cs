namespace Autheris.Application.Sql.Services;

using Autheris.Application.Sql.Federation;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.Sql.Federation.Parameters;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ListParameters;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;

public sealed partial class FederatedDuckDbExecutionService
{
    private static System.Collections.Immutable.ImmutableArray<bool> MaskedColumnFlags(Autheris.Application.Olap.OlapQueryResult result, CrossSourcePlan plan) =>
        System.Collections.Immutable.ImmutableArray.CreateRange(result.Columns.Select(c => IsMaskedByName(c, plan)));

    private static bool IsMaskedByName(string columnName, CrossSourcePlan plan)
    {
        bool foundMatch = false;
        foreach (var req in plan.StagingRequests)
        {
            if (req.Subtree != null)
            {
                if (req.Subtree.ProjectedColumns.Any(c => string.Equals(c, columnName, StringComparison.OrdinalIgnoreCase)))
                {
                    foundMatch = true;
                    if (req.Subtree.MaskedColumns.Contains(columnName))
                    {
                        return true;
                    }
                }
            }
            else
            {
                var matchingCol = req.Metadata.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, columnName, StringComparison.OrdinalIgnoreCase));
                if (matchingCol != null)
                {
                    foundMatch = true;
                    if (req.Decision.GetEffectiveColumnAccess(matchingCol.ColumnName, req.Metadata) == ColumnAccessLevel.Mask)
                    {
                        return true;
                    }
                }
            }
        }

        return !foundMatch;
    }

    public Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        CancellationToken ct = default) =>
        ValidateAsync(rawSql, user, dataSourceName: null, parameters: null, transport: SqlTransports.WebSql, readOnlyRequired: false, ct);

    public Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        IReadOnlyDictionary<string, object?>? parameters,
        string? transport = SqlTransports.WebSql,
        bool readOnlyRequired = false,
        CancellationToken ct = default) =>
        ValidateAsync(rawSql, user, dataSourceName, parameters, transport, readOnlyRequired, TrinoSqlEngine.MaskedAggregateMode.Refuse, ct);

    public async Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        IReadOnlyDictionary<string, object?>? parameters,
        string? transport,
        bool readOnlyRequired,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(rawSql);
        ArgumentNullException.ThrowIfNull(user);

        var crossSourceOptions = _options.Value.WebSql?.CrossSource ?? new CrossSourceOptions();
        if (!crossSourceOptions.Enabled)
        {
            throw new WebSqlPolicyException("Cross-catalog queries across multiple data sources are not supported in WebSQL.");
        }

        // Enforce the same ingress transport gate as execution (Section 3.5); product definer runs are execution-only.
        if (string.IsNullOrWhiteSpace(transport) ||
            string.Equals(transport, SqlTransports.ProductLoad, StringComparison.Ordinal))
        {
            throw new WebSqlPolicyException("Cross-catalog queries across multiple data sources are not supported in WebSQL.");
        }

        bool transportListed = FederatedTransportPolicy.IsTransportListed(crossSourceOptions, transport);
        bool productExemptionPossible = !transportListed && FederatedTransportPolicy.IsExemptTransport(transport);
        if (!transportListed && !productExemptionPossible)
        {
            throw new WebSqlPolicyException("Cross-catalog queries across multiple data sources are not supported in WebSQL.");
        }

        GovernedSqlExecutionService.EnsureClientParameterNames(parameters);
        var sqlForAnalysis = GovernedSqlExecutionService.NormalizeClientParameters(rawSql, parameters, out _);
        var metadata = await _sqlEngine.AnalyzeAsync(sqlForAnalysis.AsMemory(), AnalysisTokenOptions, ct).ConfigureAwait(false);

        if (!transportListed &&
            !(productExemptionPossible && FederatedTransportPolicy.IsProductOnlyCandidate(metadata, dataSourceName, _options.Value.WebSql?.DefaultDataSourceName)))
        {
            throw new WebSqlPolicyException("Cross-catalog queries across multiple data sources are not supported in WebSQL.");
        }

        if (readOnlyRequired && metadata.StatementType != SqlStatementType.Select)
        {
            throw new WebSqlPolicyException("This SQL endpoint cannot be executed via HTTP GET.", GovernedSqlErrorCodes.MethodNotAllowed);
        }

        if (metadata.StatementType is SqlStatementType.Insert or SqlStatementType.Update or SqlStatementType.Delete)
        {
            throw new WebSqlPolicyException("DML statements across multiple data sources or HTTP APIs are not permitted in WebSQL.");
        }

        if (metadata.FunctionCalls is { Count: > 0 })
        {
            var allowedFunctions = EffectiveDuckDbFunctions();
            foreach (var functionName in metadata.FunctionCalls)
            {
                if (!SqlFunctionPolicy.IsFunctionAllowed(functionName, allowedFunctions, additionalDeniedFunctions: null))
                {
                    throw FederatedFunctionRefusal.For(metadata, functionName);
                }
            }
        }

        var routing = await _router.RouteAsync(metadata, requestedDataSource: dataSourceName, isDml: false, deferUnsupportedSourceTypes: true, ct).ConfigureAwait(false);
        if (routing.SourceClass != QuerySourceClass.CrossSource && routing.SourceClass != QuerySourceClass.Unsupported)
        {
            throw new WebSqlPolicyException("Query is not a cross-source query.");
        }

        if (!transportListed && !FederatedTransportPolicy.IsProductOnly(metadata, routing.Tables))
        {
            throw new WebSqlPolicyException("Cross-catalog queries across multiple data sources are not supported in WebSQL.");
        }

        int maxTables = crossSourceOptions.MaxTableCount > 0 ? crossSourceOptions.MaxTableCount : 5;
        if (routing.Tables.Count > maxTables)
        {
            throw new WebSqlPolicyException($"Query references {routing.Tables.Count} tables, which exceeds the cross-source maximum of {maxTables}.");
        }

        var (decisions, _) = await AuthorizeAllTablesAsync(metadata, routing.Tables, user, ct, enforceStepUp: false, maskedAggregates: maskedAggregates).ConfigureAwait(false);

        if (routing.SourceClass == QuerySourceClass.Unsupported)
        {
            throw new WebSqlPolicyException(routing.RejectionReason ?? "Unsupported data source type.");
        }

        // Every routed source must allow the ingress transport; nothing is planned or staged otherwise.
        await _transportGate.EnsureCatalogSourcesAsync(routing.Tables.Select(t => t.EffectiveDataSource), ct).ConfigureAwait(false);

        var parameterLimits = ListParameterLimits.From(_options.Value.WebSql ?? new WebSqlOptions());
        var parameterContract = FederatedParameterContract.Create(parameters, parameterLimits);
        var statement = await ParseStatementAsync(sqlForAnalysis, ct).ConfigureAwait(false);

        _planner.Plan(sqlForAnalysis, metadata, routing.Tables, decisions, crossSourceOptions, user, virtualFilterPlans: null, statement: statement, parameters: parameterContract);
    }
}
