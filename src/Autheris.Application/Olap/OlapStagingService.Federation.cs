namespace Autheris.Application.Olap;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Federation.KeySet;
using Autheris.Application.Sql.Federation.Pushdown;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// #1934: OLAP staging of declared HTTP plugin tables whose plugin is listed in <c>WebSql:CrossSource:AllowedPlugins</c>. Such a request
/// is staged as a whole through the shared <see cref="IFederatedStagingService"/> (the WebSQL federation path), so a plugin table gets
/// the same argument pushdown (<c>=</c>, <c>IN</c> for array arguments), key binding of governed <c>Clear</c> join keys, key-set bounds,
/// plugin bulkhead and deadline, row policies, masks and source-read audit as a WebSQL join. OLAP's own gate, guardrails, budgets
/// (the smaller of the CrossSource and DuckDbOlap values), audit records and query execution stay unchanged.
/// </summary>
public sealed partial class OlapStagingService
{
    /// <summary>The connector label of a federated plugin table in classification and audit; it is never resolved through the registry.</summary>
    internal const string PluginConnectorId = "http-plugin";

    private const string LimitExceededCode = "LIMIT_EXCEEDED";

    /// <summary>A declared plugin table of a plugin listed in <c>CrossSource:AllowedPlugins</c> (the WebSQL federation rule).</summary>
    private bool IsFederatedPlugin(TableMetadata meta) =>
        Autheris.Application.Plugins.PluginTableDefinition.IsFederated(meta, gatewayOptions.Value.WebSql?.CrossSource);

    /// <summary>The upstream request bound of the key-bound joins of a request, priced like WebSQL (zero without row hints).</summary>
    private static long KeyBindingRequests(SqlQueryMetadata analyzed, List<ResolvedTable> tables, CrossSourceOptions crossOptions) =>
        Autheris.Application.Sql.Cost.HttpKeyBindingCost.RequestBound(analyzed, tables.ConvertAll(static t => t.Meta), crossOptions.DynamicKeySet);

    /// <summary>
    /// Stages every table of a request that contains a federated plugin table through the shared federated staging, then counts, audits
    /// and adds each staged table like a connector read. Returns the refusal, or null.
    /// </summary>
    private async Task<OlapStagingOutcome?> StageThroughFederationAsync(
        StagingContext ctx,
        string sql,
        SqlQueryMetadata? analyzed,
        CrossSourceOptions crossOptions,
        bool isDev,
        CancellationToken token)
    {
        // A plugin table makes the request cross-source, so the gateway analyzer has read it in phase B; without it nothing is staged.
        if (analyzed is null)
        {
            throw new OlapSqlRejectedException(OlapSqlRejectionReason.GatewayDialectRequired);
        }

        var requests = BuildStagingRequests(ctx.Tables, ParseStatement(sql, token), analyzed, crossOptions);

        IReadOnlyList<OlapTableSource> staged;
        try
        {
            staged = await federatedStaging.StageAsync(requests, ctx.User, Budget(ctx, crossOptions), token).ConfigureAwait(false);
        }
        catch (GatewaySecurityException ex) when (string.Equals(ex.ErrorCode, LimitExceededCode, StringComparison.Ordinal))
        {
            // the key-set bounds failed before any plugin call; the text names counts and bounds, never key values.
            // the staging code is LIMIT_EXCEEDED; the client code is the registered SQL resource-limit code.
            logger.LogWarning("OLAP key binding exceeds the key-set bounds ({Code}).", LimitExceededCode);
            return new OlapStagingOutcome(
                400, "The join needs more keys or upstream calls than the configured key-set bounds allow; restrict the driving table.",
                isDev ? ex.Message : null, ErrorCode: TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded);
        }
        catch (GatewaySecurityException ex) when (ex.ErrorCode is "ROW_LIMIT_EXCEEDED" or "TOTAL_ROW_LIMIT_EXCEEDED" or "TOTAL_BYTES_LIMIT_EXCEEDED")
        {
            logger.LogWarning("OLAP federated staging exceeded a staging budget ({Code}).", ex.ErrorCode);
            return new OlapStagingOutcome(400, "The requested tables exceed the maximum allowed staging size.", ErrorCode: "OLAP_STAGING_TOO_LARGE");
        }
        catch (HttpRequiredArgumentMissingException ex)
        {
            logger.LogWarning("OLAP request misses a required operation argument ({Code}).", HttpEndpointErrorCodes.RequiredArgumentMissing);
            return new OlapStagingOutcome(400, "A required operation argument is missing.", isDev ? ex.Message : null, ErrorCode: HttpEndpointErrorCodes.RequiredArgumentMissing);
        }
        catch (HttpUpstreamException ex)
        {
            // only the numeric status leaves the gateway; the plugin's own message was logged by the executor.
            logger.LogWarning("OLAP plugin or HTTP upstream failed with status {Status} ({Code}).", ex.UpstreamStatus, HttpUpstreamException.Code);
            // a refused call (bulkhead, open circuit) answers 503, a deadline overrun 504, every other failure 502.
            int status = ex.UpstreamStatus is 503 or 504 ? ex.UpstreamStatus : 502;
            return new OlapStagingOutcome(status, HttpUpstreamException.FixedMessage(ex.UpstreamStatus), ErrorCode: HttpUpstreamException.Code);
        }

        var byIdentifier = ctx.Tables.ToDictionary(t => t.Meta.Identifier.ToString(), StringComparer.OrdinalIgnoreCase);
        var argumentsByIdentifier = requests.ToDictionary(r => r.Metadata.Identifier.ToString(), r => r.HttpOperationArguments, StringComparer.OrdinalIgnoreCase);
        foreach (var source in staged)
        {
            var key = source.Table.ToString();
            var table = byIdentifier[key];
            var (rows, stagedMeta) = WithArgumentColumns(source.GovernedRows, source.Metadata, argumentsByIdentifier[key]);
            if (await AcceptStagedAsync(ctx, table, rows, stagedMeta).ConfigureAwait(false) is { } refusal)
            {
                return refusal;
            }
        }

        return null;
    }

    /// <summary>
    /// One staging request per table: its visible columns, the operation arguments of its <c>=</c> / <c>IN</c> predicates and, for an
    /// operation table joined on an argument, the key binding of the driving table. Only HTTP argument bindings are planned; SQL tables are
    /// read whole, as on every other OLAP request. A plugin or HTTP table referenced more than once is refused (its arguments are ambiguous).
    /// </summary>
    private static List<StagingTableRequest> BuildStagingRequests(
        List<ResolvedTable> tables, SqlStatement statement, SqlQueryMetadata analyzed, CrossSourceOptions crossOptions)
    {
        var referenced = new List<ResolvedSourceTable>(analyzed.ReferencedTables.Count);
        foreach (var target in analyzed.ReferencedTables)
        {
            var owner = OwnerOf(tables, target) ?? throw new OlapSqlRejectedException(OlapSqlRejectionReason.ConstructNotAllowed);
            referenced.Add(new ResolvedSourceTable(target, owner.Meta.Identifier, owner.Meta, DataSourceAllowlistGuard.LogicalDataSource(owner.Meta)));
        }

        var decisions = tables.ToDictionary(t => t.Meta.Identifier, t => t.Decision);
        var bindings = DynamicKeySetPlanner.Plan(statement, referenced, decisions, crossOptions).Where(p => p.BindsHttpArgument).ToList();

        var stagingNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < tables.Count; i++)
        {
            stagingNames[tables[i].Meta.Identifier.ToString()] = "s" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        var requests = new List<StagingTableRequest>(tables.Count);
        foreach (var table in tables)
        {
            var meta = table.Meta;
            var refs = referenced.Where(r => IsSame(r.ResolvedIdentifier, meta)).ToList();
            if (refs.Count > 1 && HttpEndpointParameterRules.IsOperationTable(meta.Table))
            {
                throw new OlapSqlRejectedException(OlapSqlRejectionReason.ConstructNotAllowed);
            }

            var arguments = refs.Count == 1
                ? HttpOperationArgumentPushdownExtractor.Extract(statement, refs[0], table.Decision, referenced, clientParameters: null).OperationArguments
                : null;

            var binding = bindings.FirstOrDefault(p => IsSame(p.DrivenTable.ResolvedIdentifier, meta));
            var keySet = binding is null
                ? null
                : new KeySetPlanInfo(
                    stagingNames[binding.DrivingTable.ResolvedIdentifier.ToString()],
                    binding.DrivingTable.ResolvedIdentifier,
                    binding.DrivingKeyColumn,
                    binding.DrivenKeyColumn,
                    BindsHttpArgument: true);

            requests.Add(new StagingTableRequest(
                refs.Count > 0 ? refs[0].Target : new TableAccessTarget(meta.Identifier.Domain, meta.Identifier.Schema, meta.Identifier.TableName, null, meta.Identifier.ToString()),
                meta,
                table.Decision,
                stagingNames[meta.Identifier.ToString()],
                meta.Columns.Where(c => table.Decision.GetColumnAccess(c.ColumnName) != ColumnAccessLevel.Deny).Select(c => c.ColumnName).ToList(),
                KeySetPlan: keySet,
                HttpOperationArguments: arguments));
        }

        return requests;
    }

    private static bool IsSame(Autheris.Domain.Common.TableIdentifier identifier, TableMetadata meta) =>
        string.Equals(identifier.ToString(), meta.Identifier.ToString(), StringComparison.OrdinalIgnoreCase);

    /// <summary>The OLAP budgets for the shared staging: the smaller of the DuckDbOlap and CrossSource values.</summary>
    private static FederationBudget Budget(StagingContext ctx, CrossSourceOptions crossOptions) =>
        new(
            MaxTableCount: Math.Max(1, ctx.Tables.Count),
            MaxStagedRowsPerTable: (int)Smaller(ctx.Options.MaxStagedRowsPerTable, crossOptions.MaxStagedRowsPerTable),
            MaxTotalStagedRows: (int)Smaller(ctx.Options.MaxTotalStagedRows, crossOptions.MaxTotalStagedRows),
            MaxStagedBytesPerTable: ctx.MaxBytesPerTable,
            MaxTotalStagedBytes: ctx.MaxTotalBytes,
            TimeoutSeconds: ctx.Options.QueryTimeoutSeconds,
            MaxParallelSourceReads: crossOptions.MaxParallelSourceReads > 0 ? crossOptions.MaxParallelSourceReads : 4,
            AuditCorrelationId: ctx.TraceId);

    /// <summary>The client statement as gateway AST (the SQL already passed the gateway analyzer in phase B).</summary>
    private SqlStatement ParseStatement(string sql, CancellationToken token)
    {
        try
        {
            var (tree, _) = sqlEngine.Parse(sql.AsMemory(), AnalysisTokenOptions, token);
            return new SqlAstBuilder(new AstBuilderOptions { AllowedFunctions = TrinoSqlEngine.SqlFunctionAllowlists.DuckDb }).BuildStatement(tree);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new OlapSqlRejectedException(OlapSqlRejectionReason.GatewayDialectRequired);
        }
    }

    /// <summary>
    /// A scalar operation argument that is not a column of the staged table becomes a staged column holding the argument value, so the
    /// predicate that supplied it (<c>WHERE f.days = 3</c>) still holds in DuckDB. The value is the caller's own literal; a list argument
    /// (<c>IN</c>) has no per-row value and is not added.
    /// </summary>
    private static (IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableMetadata Meta) WithArgumentColumns(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        TableMetadata stagedMeta,
        IReadOnlyDictionary<string, object?>? arguments)
    {
        if (arguments is not { Count: > 0 })
        {
            return (rows, stagedMeta);
        }

        var added = new List<(string Name, object Value)>();
        foreach (var (name, value) in arguments)
        {
            if (value is null || (value is IEnumerable && value is not string) || stagedMeta.GetColumn(name) is not null)
            {
                continue;
            }

            added.Add((name, value));
        }

        if (added.Count == 0)
        {
            return (rows, stagedMeta);
        }

        var meta = stagedMeta with
        {
            Columns = [.. stagedMeta.Columns, .. added.Select(a => new TableColumn { ColumnName = a.Name, DataType = DuckDbTypeOf(a.Value) })]
        };
        var extended = new List<IReadOnlyDictionary<string, object?>>(rows.Count);
        foreach (var row in rows)
        {
            var copy = new Dictionary<string, object?>(row, StringComparer.OrdinalIgnoreCase);
            foreach (var (name, value) in added)
            {
                copy[name] = value;
            }

            extended.Add(copy);
        }

        return (extended, meta);
    }

    private static string DuckDbTypeOf(object value) => value switch
    {
        bool => "boolean",
        long or int or short or byte => "bigint",
        double or float or decimal => "double",
        _ => "varchar"
    };
}
