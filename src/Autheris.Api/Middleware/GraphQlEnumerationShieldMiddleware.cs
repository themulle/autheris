using System.Collections.Immutable;
using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Language;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using RequestContext = HotChocolate.Execution.RequestContext;
using RequestDelegate = HotChocolate.Execution.RequestDelegate;

namespace Autheris.Api.Middleware;

/// <summary>
/// R-GQL-6 / R-ERR-1: Outside Development an unknown field, a denied table and a denied column must not be
/// distinguishable. HotChocolate 16 reports unknown fields as document validation errors, which never reach an
/// <see cref="IErrorFilter"/>, and without data; denied tables and columns are resolver errors with partial data.
/// This request middleware wraps validation and execution and replaces every such result with one identical,
/// generic error result (same body, same HTTP status 400).
/// </summary>
public sealed class GraphQlEnumerationShieldMiddleware
{
    internal const string Code = "INVALID_QUERY";
    internal const string Message = "The query is invalid or references fields that are not available.";

    /// <summary>Error codes raised by the catalog resolvers for denied tables and unknown or denied columns.</summary>
    private static readonly HashSet<string> CatalogAccessCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ACCESS_DENIED",
        "INVALID_QUERY"
    };

    internal const string ComplexCode = "QUERY_TOO_COMPLEX";

    /// <summary>Stable code of the execution depth rule.</summary>
    internal const string DepthCode = "QUERY_TOO_DEEP";

    private enum CatalogCostEvaluation
    {
        NotApplicable,
        Allowed,
        Denied
    }

    /// <summary>
    /// HotChocolate's max-execution-depth rule reports a code-less error with the <c>detectedExecutionDepth</c> extension; it is
    /// told apart by that key, not by message text.
    /// </summary>
    private static bool IsDepthError(IError error) =>
        error.Code is null && error.Extensions is { } extensions && extensions.ContainsKey("detectedExecutionDepth");

    private static bool IsCostError(IError error) =>
        string.Equals(error.Code, ComplexCode, StringComparison.OrdinalIgnoreCase);

    private static bool IsStructuralLimitError(IError error) =>
        IsDepthError(error) || IsCostError(error);

    /// <summary>
    /// #330 (09): the one resolver error that is not shielded outside Development, because it carries no schema information:
    /// code <c>INVALID_QUERY_OPTION</c> (or legacy <c>INVALID_QUERY</c>) with exactly the fixed page-range message (ordinal compare) of <see cref="GatewayPageRangeException"/>.
    /// </summary>
    internal static bool IsPageRangeError(IError error) =>
        (string.Equals(error.Code, "INVALID_QUERY_OPTION", StringComparison.Ordinal) || string.Equals(error.Code, Code, StringComparison.Ordinal))
        && string.Equals(error.Message, GatewayPageRangeException.FixedMessage, StringComparison.Ordinal);

    /// <summary>The most selections the shield looks at for one request; the document is refused (shielded answer) beyond it.</summary>
    internal const int MaxWalkedSelections = 200_000;

    /// <summary>
    /// The work bound of the shield's own walks over a request document: a step counter and the cancellation of the request, which also
    /// ends with the execution timeout. A walk that runs out of either throws, and the caller answers the shielded result.
    /// </summary>
    internal sealed class WalkBudget(CancellationToken cancellationToken, int maxSteps = MaxWalkedSelections)
    {
        private int _steps;

        public void Step()
        {
            if (++_steps > maxSteps)
            {
                throw new WalkBudgetExceededException();
            }

            if ((_steps & 0xFF) == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }
    }

    internal sealed class WalkBudgetExceededException : Exception
    {
        public WalkBudgetExceededException() : base("The document is larger than the shield evaluates.")
        {
        }
    }

    /// <summary>
    /// The operation a request selects: the one named by <paramref name="operationName"/>, or the only one of the document. Null when the
    /// name matches none, or when several operations are present without a name (the request cannot be executed then).
    /// </summary>
    internal static OperationDefinitionNode? SelectOperation(DocumentNode document, string? operationName)
    {
        OperationDefinitionNode? selected = null;
        foreach (var op in document.Definitions.OfType<OperationDefinitionNode>())
        {
            if (!string.IsNullOrEmpty(operationName))
            {
                if (string.Equals(op.Name?.Value, operationName, StringComparison.Ordinal))
                {
                    return op;
                }

                continue;
            }

            if (selected is not null)
            {
                return null;
            }

            selected = op;
        }

        return selected;
    }

    private readonly RequestDelegate _next;

    public GraphQlEnumerationShieldMiddleware(RequestDelegate next)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
    }

    public async ValueTask InvokeAsync(RequestContext context)
    {
        await _next(context).ConfigureAwait(false);

        if (context.Result is not OperationResult result || result.Errors is not { Count: > 0 } errors)
        {
            return;
        }

        // Unknown environment counts as production (fail-closed).
        var environment = context.RequestServices.GetService<IHostEnvironment>();
        bool isDevelopment = environment?.IsDevelopment() == true;
        bool validationFailed = result.ContextData.ContainsKey(ExecutionContextData.ValidationErrors);

        // Issue #558: when a GraphQL document is otherwise valid (all validation errors are cost errors) and the caller may
        // read every catalog table and column it names, a cost over the limit answers QUERY_TOO_COMPLEX with the fixed
        // message and no numbers in every environment. An over-limit document that names an unknown field or a table/column
        // the caller may not read answers the single shielded error so that cost limits cannot be used as an existence oracle.
        if (validationFailed && errors.Any(IsStructuralLimitError))
        {
            using var work = BeginWork(context);
            var catalogEval = await EvaluateCatalogCostAccessAsync(context, errors, isDevelopment, work.Token).ConfigureAwait(false);
            if (catalogEval == CatalogCostEvaluation.Allowed)
            {
                var data = result.ContextData;
                await result.DisposeAsync().ConfigureAwait(false);
                context.Result = new OperationResult(ImmutableList.Create(
                    ErrorBuilder.New().SetMessage(ErrorSanitizingFilter.ComplexMessage).SetCode(ComplexCode).Build()))
                {
                    ContextData = data
                };
                return;
            }

            if (catalogEval == CatalogCostEvaluation.NotApplicable && isDevelopment)
            {
                var limits = new List<IError>();
                if (errors.Any(IsDepthError))
                {
                    limits.Add(ErrorBuilder.New().SetMessage(ErrorSanitizingFilter.DepthMessage).SetCode(DepthCode).Build());
                }

                if (errors.Any(e => !IsDepthError(e) && IsStructuralLimitError(e)))
                {
                    limits.Add(ErrorBuilder.New().SetMessage(ErrorSanitizingFilter.ComplexMessage).SetCode(ComplexCode).Build());
                }

                var data = result.ContextData;
                await result.DisposeAsync().ConfigureAwait(false);
                context.Result = new OperationResult(limits.ToImmutableList()) { ContextData = data };
                return;
            }
        }

        // #330: a result whose every error is the page-range error answers that one fixed error (no path, locations or extensions) in
        // every environment; the table was authorized before it was raised. A mixed result (any other error) is shielded as before.
        if (!validationFailed && errors.All(IsPageRangeError))
        {
            await result.DisposeAsync().ConfigureAwait(false);
            context.Result = new OperationResult(ImmutableList.Create(
                ErrorBuilder.New().SetMessage(GatewayPageRangeException.FixedMessage).SetCode("INVALID_QUERY_OPTION").Build()))
            {
                ContextData = ImmutableDictionary<string, object?>.Empty.Add(ExecutionContextData.ValidationErrors, true)
            };
            return;
        }

        // #1188: a validation or variable coercion failure that names only catalog tables the caller may read with every column
        // answers a precise error code in every environment; anything else keeps the shielded answer below.
        if (await GraphQlValidationErrorDisclosure.TryBuildPreciseResultAsync(context, result, errors, validationFailed).ConfigureAwait(false) is { } precise)
        {
            context.Result = precise;
            return;
        }

        // #1220: a variable coercion failure carries no location and no names; it is answered as is only when the document names
        // nothing but catalog tables the caller may read with every column, otherwise it gets the shielded answer.
        bool coercionMustShield = !validationFailed
            && GraphQlValidationErrorDisclosure.IsVariableCoercionResult(errors)
            && !await GraphQlValidationErrorDisclosure.IsCoercionAnswerSafeAsync(context).ConfigureAwait(false);

        bool mustShield = validationFailed
            || coercionMustShield
            || (!isDevelopment && (errors.Any(e => e.Code is not null && CatalogAccessCodes.Contains(e.Code))
                || IsProcedureNotFoundResultWithinBudget(context, errors)));

        if (!mustShield)
        {
            return;
        }

        var code = ErrorSanitizingFilter.ValidationCode;
        var message = ErrorSanitizingFilter.ValidationMessage;
        if (validationFailed && context.RequestServices.GetService<ErrorSanitizingFilter>() is { } filter)
        {
            var classified = filter.OnError(errors[0]);
            if (classified.Code is ErrorSanitizingFilter.ValidationCode or "GRAPHQL_PARSE_FAILED" or "GRAPHQL_VARIABLE_INVALID" && classified.Message is { } text)
            {
                code = classified.Code;
                message = text;
            }
        }

        await result.DisposeAsync().ConfigureAwait(false);
        context.Result = new OperationResult(ImmutableList.Create(
            ErrorBuilder.New().SetMessage(message).SetCode(code).Build()))
        {
            ContextData = ImmutableDictionary<string, object?>.Empty.Add(ExecutionContextData.ValidationErrors, true)
        };
    }

    /// <summary>The work token of the shield's evaluation: the request's cancellation plus the execution timeout of the gateway.</summary>
    private static CancellationTokenSource BeginWork(RequestContext context)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        var seconds = context.RequestServices.GetService<Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>>()?.Value
            .HighAvailability?.QueryTimeoutSeconds ?? 0;
        cts.CancelAfter(TimeSpan.FromSeconds(seconds > 0 ? seconds : 30));
        return cts;
    }

    private static async ValueTask<CatalogCostEvaluation> EvaluateCatalogCostAccessAsync(
        RequestContext context, IReadOnlyList<IError> errors, bool isDevelopment, CancellationToken ct)
    {
        try
        {
            return await EvaluateCatalogCostAccessCoreAsync(context, errors, isDevelopment, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WalkBudgetExceededException || (ex is OperationCanceledException && !context.RequestAborted.IsCancellationRequested))
        {
            // Out of work budget or time: the document is not evaluated and gets the shielded answer.
            return CatalogCostEvaluation.Denied;
        }
    }

    private static async ValueTask<CatalogCostEvaluation> EvaluateCatalogCostAccessCoreAsync(
        RequestContext context, IReadOnlyList<IError> errors, bool isDevelopment, CancellationToken ct)
    {
        if (ExtractDocument(context) is not { } document || context.Schema?.QueryType is not { } queryType)
            return CatalogCostEvaluation.NotApplicable;

        var budget = new WalkBudget(ct);
        var fragments = document.Definitions.OfType<FragmentDefinitionNode>().ToDictionary(f => f.Name.Value, StringComparer.Ordinal);
        var opName = context.Request.OperationName;

        // Only the selected operation is evaluated: it is the only one that runs. Several operations without a name cannot run at all.
        var selectedOperation = SelectOperation(document, opName);
        if (selectedOperation is null)
        {
            return document.Definitions.OfType<OperationDefinitionNode>().Count() > 1 && string.IsNullOrEmpty(opName)
                ? CatalogCostEvaluation.Denied
                : CatalogCostEvaluation.NotApplicable;
        }

        var operations = new List<OperationDefinitionNode> { selectedOperation };

        bool hasCatalogRootField = false, hasLegacyTableField = false;
        var catalogTables = new Dictionary<TableIdentifier, CatalogTableType>();
        var requestedColumns = new Dictionary<TableIdentifier, HashSet<string>>();
        var clearRequiredColumns = new Dictionary<TableIdentifier, HashSet<string>>();
        var legacyTables = new HashSet<TableIdentifier>();
        var procedureNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var op in operations.Where(o => o.Operation == OperationType.Query))
        {
            foreach (var rootField in SelectFields(op.SelectionSet, fragments, budget))
            {
                var fieldName = rootField.Name.Value;
                if (fieldName.StartsWith("__", StringComparison.Ordinal)) continue;
                if (!queryType.Fields.TryGetField(fieldName, out var rootFieldDef))
                {
                    if (hasCatalogRootField || queryType.Fields.Any(f => f.Features.Get<CatalogRootFieldFeature>() is not null))
                        return CatalogCostEvaluation.Denied;
                    continue;
                }

                if (rootFieldDef.Features.Get<CatalogRootFieldFeature>() is { } feature)
                {
                    hasCatalogRootField = true;
                    if (!errors.All(IsCostError) || !TryCollectRootCatalogField(
                            rootField, feature.Table, feature.SchemaModel, fragments, catalogTables, requestedColumns, clearRequiredColumns, budget))
                        return CatalogCostEvaluation.Denied;
                    continue;
                }

                if (rootFieldDef.Features.Get<ProcedureRootFieldFeature>() is { } procFeature)
                {
                    if (!errors.All(IsCostError))
                        return CatalogCostEvaluation.Denied;
                    procedureNames.Add(procFeature.ProcedureName);
                    continue;
                }

                if (string.Equals(fieldName, "table", StringComparison.Ordinal))
                {
                    hasLegacyTableField = true;
                    if (!errors.All(IsCostError) || !TryExtractLegacyTableIdentifier(rootField, out var legacyTableId))
                        return isDevelopment ? CatalogCostEvaluation.NotApplicable : CatalogCostEvaluation.Denied;
                    legacyTables.Add(legacyTableId);
                }
            }
        }

        if (procedureNames.Count > 0)
        {
            if (!errors.All(IsCostError) || !await AreProceduresVisibleAsync(context, procedureNames).ConfigureAwait(false))
                return CatalogCostEvaluation.Denied;
        }

        if (!hasCatalogRootField && !hasLegacyTableField) return CatalogCostEvaluation.NotApplicable;
        if (!errors.All(IsCostError)) return CatalogCostEvaluation.Denied;
        if (context.RequestServices.GetService<ITableAccessResolver>() is not { } accessResolver)
            return isDevelopment ? CatalogCostEvaluation.Allowed : CatalogCostEvaluation.Denied;

        var (principal, headers) = ExtractCaller(context);
        foreach (var (tableId, _) in catalogTables)
        {
            var reqCols = requestedColumns.TryGetValue(tableId, out var rSet) ? rSet.ToList() : [];
            var clearCols = clearRequiredColumns.TryGetValue(tableId, out var cSet) ? cSet : null;
            ResolvedTableAccess resolved;
            try { resolved = await accessResolver.ResolveTableAccessAsync(principal, tableId, reqCols, headers, context.RequestAborted).ConfigureAwait(false); }
            catch { return CatalogCostEvaluation.Denied; }

            if (!resolved.Decision.IsAllowed) return CatalogCostEvaluation.Denied;
            if (reqCols.Any(col => resolved.Metadata.GetColumn(col) is not { } cc || resolved.Decision.GetEffectiveColumnAccess(cc.ColumnName, resolved.Metadata) == ColumnAccessLevel.Deny))
                return CatalogCostEvaluation.Denied;
            if (clearCols is { Count: > 0 } && clearCols.Any(col => resolved.Metadata.GetColumn(col) is not { } cc || resolved.Decision.GetEffectiveColumnAccess(cc.ColumnName, resolved.Metadata) != ColumnAccessLevel.Clear))
                return CatalogCostEvaluation.Denied;
            if (reqCols.Count == 0 && !resolved.Metadata.Columns.Any(c => resolved.Decision.GetEffectiveColumnAccess(c.ColumnName, resolved.Metadata) != ColumnAccessLevel.Deny))
                return CatalogCostEvaluation.Denied;
        }

        foreach (var legacyTableId in legacyTables)
        {
            try
            {
                var resolved = await accessResolver.ResolveTableAccessAsync(principal, legacyTableId, null, headers, context.RequestAborted).ConfigureAwait(false);
                if (!resolved.Decision.IsAllowed)
                    return isDevelopment && !hasCatalogRootField ? CatalogCostEvaluation.NotApplicable : CatalogCostEvaluation.Denied;
            }
            catch { return isDevelopment && !hasCatalogRootField ? CatalogCostEvaluation.NotApplicable : CatalogCostEvaluation.Denied; }
        }

        return CatalogCostEvaluation.Allowed;
    }

    internal static DocumentNode? ExtractDocument(RequestContext context)
    {
        if (context.OperationDocumentInfo?.Document is { } doc) return doc;
        if (context.Request.Document is IOperationDocumentNodeProvider np) return np.Document;
        try { var t = context.Request.Document?.ToString(); return string.IsNullOrWhiteSpace(t) ? null : Utf8GraphQLParser.Parse(t); }
        catch { return null; }
    }

    internal static (ClaimsPrincipal? Principal, IReadOnlyDictionary<string, string[]>? Headers) ExtractCaller(RequestContext context)
    {
        var hc = (context.ContextData.TryGetValue("HttpContext", out var hcObj) && hcObj is HttpContext h) ? h : context.RequestServices.GetService<IHttpContextAccessor>()?.HttpContext;
        var principal = (context.ContextData.TryGetValue(nameof(ClaimsPrincipal), out var cpObj) && cpObj is ClaimsPrincipal cp) ? cp : hc?.User;
        var headers = hc?.Request?.Headers is { Count: > 0 } rh ? rh.ToDictionary(x => x.Key, x => x.Value.Where(v => v != null).Select(v => v!).ToArray(), StringComparer.OrdinalIgnoreCase) : null;
        return (principal, headers);
    }

    private static bool TryExtractLegacyTableIdentifier(FieldNode field, out TableIdentifier tableId)
    {
        tableId = default;
        var domain = ReadStringArgument(field, "domain");
        var name = ReadStringArgument(field, "name");
        return !string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(name)
            && TableIdentifier.TryCreate(domain, ReadStringArgument(field, "schema") ?? "dbo", name, out tableId);
    }

    private static string? ReadStringArgument(FieldNode field, string argName) =>
        field.Arguments.FirstOrDefault(a => string.Equals(a.Name.Value, argName, StringComparison.Ordinal))?.Value is StringValueNode svn ? svn.Value : null;

    internal static bool TryCollectRootCatalogField(
        FieldNode rootField, CatalogTableType table, CatalogSchemaModel schemaModel,
        Dictionary<string, FragmentDefinitionNode> fragments, Dictionary<TableIdentifier, CatalogTableType> catalogTables,
        Dictionary<TableIdentifier, HashSet<string>> requestedColumns, Dictionary<TableIdentifier, HashSet<string>> clearRequiredColumns,
        WalkBudget? budget = null)
    {
        budget ??= new WalkBudget(default);
        var fieldName = rootField.Name.Value;
        if (string.Equals(fieldName, $"{table.QueryFieldName}Connection", StringComparison.Ordinal))
        {
            EnsureTableSets(table, catalogTables, requestedColumns, clearRequiredColumns, out var reqCols, out var clearCols);
            if (!TryCollectWhereAndOrderColumns(rootField, table, reqCols, clearCols) || rootField.SelectionSet is null) return false;
            foreach (var pk in table.Metadata.PrimaryKeyColumns)
                reqCols.Add(table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, pk, StringComparison.OrdinalIgnoreCase))?.ColumnName ?? pk);

            foreach (var cf in SelectFields(rootField.SelectionSet, fragments, budget).Where(f => string.Equals(f.Name.Value, "edges", StringComparison.Ordinal) && f.SelectionSet is not null))
                foreach (var ef in SelectFields(cf.SelectionSet!, fragments, budget).Where(f => string.Equals(f.Name.Value, "node", StringComparison.Ordinal) && f.SelectionSet is not null))
                    if (!TryCollectSelectionSet(ef.SelectionSet!, table, schemaModel, fragments, catalogTables, requestedColumns, clearRequiredColumns, 1, budget))
                        return false;
            return true;
        }

        if (string.Equals(fieldName, $"{table.QueryFieldName}_aggregate", StringComparison.Ordinal))
        {
            EnsureTableSets(table, catalogTables, requestedColumns, clearRequiredColumns, out var reqCols, out var clearCols);
            if (!TryCollectWhereAndOrderColumns(rootField, table, reqCols, clearCols)) return false;
            var groupByArg = rootField.Arguments.FirstOrDefault(a => string.Equals(a.Name.Value, "groupBy", StringComparison.Ordinal));
            if (groupByArg is not null && !TryCollectGroupByArgument(groupByArg.Value, table, reqCols, clearCols)) return false;
            var aggregatesArg = rootField.Arguments.FirstOrDefault(a => string.Equals(a.Name.Value, "aggregates", StringComparison.Ordinal));
            if (aggregatesArg is not null && !TryCollectColumnInputList(aggregatesArg.Value, table, reqCols, clearCols)) return false;
            var timeBucketsArg = rootField.Arguments.FirstOrDefault(a => string.Equals(a.Name.Value, "timeBuckets", StringComparison.Ordinal));
            if (timeBucketsArg is not null && !TryCollectColumnInputList(timeBucketsArg.Value, table, reqCols, clearCols)) return false;
            if (rootField.SelectionSet is not null)
            {
                foreach (var af in SelectFields(rootField.SelectionSet, fragments, budget).Where(f => f.Name.Value is "groupBy" or "sum" or "avg" or "min" or "max" && f.SelectionSet is not null))
                    foreach (var cf in SelectFields(af.SelectionSet!, fragments, budget).Where(f => !f.Name.Value.StartsWith("__", StringComparison.Ordinal)))
                    {
                        var col = table.Columns.FirstOrDefault(c => string.Equals(c.FieldName, cf.Name.Value, StringComparison.Ordinal));
                        if (col is null) return false;
                        reqCols.Add(col.ColumnName);
                        clearCols.Add(col.ColumnName);
                    }
            }
            return true;
        }

        if (string.Equals(fieldName, FlatAggregateRowFields.RootFieldName(table), StringComparison.Ordinal))
            return TryCollectFlatGroupsField(rootField, table, fragments, catalogTables, requestedColumns, clearRequiredColumns, budget);

        return TryCollectTableField(rootField, table, schemaModel, fragments, catalogTables, requestedColumns, clearRequiredColumns, 0, budget);
    }

    /// <summary>The flat <c>_groups</c> field: group columns and column aggregates count as read and clear columns; row count, merged marker and typename add none.</summary>
    private static bool TryCollectFlatGroupsField(
        FieldNode rootField, CatalogTableType table, Dictionary<string, FragmentDefinitionNode> fragments,
        Dictionary<TableIdentifier, CatalogTableType> catalogTables,
        Dictionary<TableIdentifier, HashSet<string>> requestedColumns, Dictionary<TableIdentifier, HashSet<string>> clearRequiredColumns, WalkBudget budget)
    {
        EnsureTableSets(table, catalogTables, requestedColumns, clearRequiredColumns, out var reqCols, out var clearCols);
        if (!TryCollectWhereAndOrderColumns(rootField, table, reqCols, clearCols) || rootField.SelectionSet is null) return false;
        foreach (var rowField in SelectFields(rootField.SelectionSet, fragments, budget))
        {
            if (string.Equals(rowField.Name.Value, "__typename", StringComparison.Ordinal)) continue;
            if (FlatAggregateRowFields.Find(table, rowField.Name.Value) is not { } classified) return false;
            if (classified.Role is not (FlatAggregateRowFieldRole.Column or FlatAggregateRowFieldRole.Aggregate)) continue;
            reqCols.Add(classified.Column!.ColumnName);
            clearCols.Add(classified.Column.ColumnName);
        }

        return true;
    }

    private static bool TryCollectTableField(
        FieldNode field, CatalogTableType table, CatalogSchemaModel schemaModel,
        Dictionary<string, FragmentDefinitionNode> fragments, Dictionary<TableIdentifier, CatalogTableType> catalogTables,
        Dictionary<TableIdentifier, HashSet<string>> requestedColumns, Dictionary<TableIdentifier, HashSet<string>> clearRequiredColumns, int depth, WalkBudget budget)
    {
        if (depth > 10 || field.SelectionSet is null) return false;
        EnsureTableSets(table, catalogTables, requestedColumns, clearRequiredColumns, out var reqCols, out var clearCols);
        return TryCollectWhereAndOrderColumns(field, table, reqCols, clearCols)
            && TryCollectSelectionSet(field.SelectionSet, table, schemaModel, fragments, catalogTables, requestedColumns, clearRequiredColumns, depth, budget);
    }

    private static bool TryCollectSelectionSet(
        SelectionSetNode selectionSet, CatalogTableType table, CatalogSchemaModel schemaModel,
        Dictionary<string, FragmentDefinitionNode> fragments, Dictionary<TableIdentifier, CatalogTableType> catalogTables,
        Dictionary<TableIdentifier, HashSet<string>> requestedColumns, Dictionary<TableIdentifier, HashSet<string>> clearRequiredColumns, int depth, WalkBudget budget)
    {
        EnsureTableSets(table, catalogTables, requestedColumns, clearRequiredColumns, out var reqCols, out var clearCols);
        foreach (var selField in SelectFields(selectionSet, fragments, budget))
        {
            var name = selField.Name.Value;
            if (name.StartsWith("__", StringComparison.Ordinal)) continue;
            if (table.Columns.FirstOrDefault(c => string.Equals(c.FieldName, name, StringComparison.Ordinal)) is { } col) { reqCols.Add(col.ColumnName); continue; }
            var rel = table.Relations.FirstOrDefault(r => string.Equals(r.FieldName, name, StringComparison.Ordinal));
            if (rel is not null && schemaModel.TablesByIdentifier.TryGetValue(rel.TargetTableIdentifier, out var targetTable))
            {
                foreach (var parentCol in rel.ParentColumns) { reqCols.Add(parentCol); clearCols.Add(parentCol); }
                EnsureTableSets(targetTable, catalogTables, requestedColumns, clearRequiredColumns, out var childReqCols, out var childClearCols);
                foreach (var childCol in rel.ChildColumns) { childReqCols.Add(childCol); childClearCols.Add(childCol); }
                if (!TryCollectTableField(selField, targetTable, schemaModel, fragments, catalogTables, requestedColumns, clearRequiredColumns, depth + 1, budget)) return false;
                continue;
            }
            return false;
        }
        return true;
    }

    private static List<FieldNode> SelectFields(SelectionSetNode selectionSet, Dictionary<string, FragmentDefinitionNode> fragments, WalkBudget budget)
    {
        var list = new List<FieldNode>();
        CollectFieldNodes(selectionSet, fragments, new HashSet<string>(StringComparer.Ordinal), list, budget);
        return list;
    }

    private static void EnsureTableSets(
        CatalogTableType table, Dictionary<TableIdentifier, CatalogTableType> catalogTables,
        Dictionary<TableIdentifier, HashSet<string>> requestedColumns, Dictionary<TableIdentifier, HashSet<string>> clearRequiredColumns,
        out HashSet<string> reqCols, out HashSet<string> clearCols)
    {
        catalogTables[table.Identifier] = table;
        if (!requestedColumns.TryGetValue(table.Identifier, out reqCols!))
            requestedColumns[table.Identifier] = reqCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!clearRequiredColumns.TryGetValue(table.Identifier, out clearCols!))
            clearRequiredColumns[table.Identifier] = clearCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    private static bool TryCollectWhereAndOrderColumns(FieldNode field, CatalogTableType table, HashSet<string> reqCols, HashSet<string> clearCols)
    {
        var whereArg = field.Arguments.FirstOrDefault(a => string.Equals(a.Name.Value, "where", StringComparison.Ordinal));
        if (whereArg is not null && !TryCollectWhereFilter(whereArg.Value, table, reqCols, clearCols)) return false;
        var orderArg = field.Arguments.FirstOrDefault(a => string.Equals(a.Name.Value, "orderBy", StringComparison.Ordinal));
        return orderArg is null || TryCollectOrderBy(orderArg.Value, table, reqCols, clearCols);
    }

    internal static bool TryCollectWhereFilter(IValueNode valueNode, CatalogTableType table, HashSet<string> reqCols, HashSet<string> clearCols)
    {
        if (valueNode is NullValueNode or VariableNode) return true;
        if (valueNode is not ObjectValueNode obj) return false;
        foreach (var field in obj.Fields)
        {
            var name = field.Name.Value;
            if (string.Equals(name, "and", StringComparison.OrdinalIgnoreCase) || string.Equals(name, "or", StringComparison.OrdinalIgnoreCase))
            {
                var ok = field.Value switch
                {
                    ListValueNode list => list.Items.All(i => TryCollectWhereFilter(i, table, reqCols, clearCols)),
                    ObjectValueNode single => TryCollectWhereFilter(single, table, reqCols, clearCols),
                    NullValueNode or VariableNode => true,
                    _ => false,
                };
                if (!ok) return false;
                continue;
            }
            if (string.Equals(name, "not", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryCollectWhereFilter(field.Value, table, reqCols, clearCols)) return false;
                continue;
            }
            var col = table.Columns.FirstOrDefault(c => string.Equals(c.FieldName, name, StringComparison.Ordinal));
            if (col is null) return false;
            reqCols.Add(col.ColumnName);
            clearCols.Add(col.ColumnName);
        }
        return true;
    }

    private static bool TryCollectOrderBy(IValueNode valueNode, CatalogTableType table, HashSet<string> reqCols, HashSet<string> clearCols)
    {
        if (valueNode is NullValueNode or VariableNode) return true;
        if (valueNode is ListValueNode list) return list.Items.All(i => TryCollectOrderBy(i, table, reqCols, clearCols));
        if (valueNode is not ObjectValueNode obj) return false;
        foreach (var field in obj.Fields)
        {
            var col = table.Columns.FirstOrDefault(c => string.Equals(c.FieldName, field.Name.Value, StringComparison.Ordinal));
            if (col is null) return false;
            reqCols.Add(col.ColumnName);
            clearCols.Add(col.ColumnName);
        }
        return true;
    }

    private static bool TryCollectGroupByArgument(IValueNode valueNode, CatalogTableType table, HashSet<string> reqCols, HashSet<string> clearCols)
    {
        if (valueNode is NullValueNode or VariableNode) return true;
        if (valueNode is ListValueNode list) return list.Items.All(i => TryCollectGroupByArgument(i, table, reqCols, clearCols));
        return TryAddNamedColumn(valueNode, table, reqCols, clearCols);
    }

    private static bool TryCollectColumnInputList(IValueNode valueNode, CatalogTableType table, HashSet<string> reqCols, HashSet<string> clearCols)
    {
        if (valueNode is NullValueNode or VariableNode) return true;
        if (valueNode is ListValueNode list) return list.Items.All(i => TryCollectColumnInputList(i, table, reqCols, clearCols));
        if (valueNode is not ObjectValueNode obj) return false;
        var colField = obj.Fields.FirstOrDefault(f => string.Equals(f.Name.Value, "column", StringComparison.Ordinal));
        if (colField is null || colField.Value is NullValueNode or VariableNode) return true;
        return TryAddNamedColumn(colField.Value, table, reqCols, clearCols);
    }

    private static bool TryAddNamedColumn(IValueNode valueNode, CatalogTableType table, HashSet<string> reqCols, HashSet<string> clearCols)
    {
        var token = valueNode switch { EnumValueNode evn => evn.Value, StringValueNode svn => svn.Value, _ => null };
        if (token is null) return false;
        var col = table.Columns.FirstOrDefault(c =>
            string.Equals(c.FieldName, token, StringComparison.OrdinalIgnoreCase) || string.Equals(c.ColumnName, token, StringComparison.OrdinalIgnoreCase));
        if (col is null) return false;
        reqCols.Add(col.ColumnName);
        clearCols.Add(col.ColumnName);
        return true;
    }

    private static bool IsProcedureNotFoundResultWithinBudget(RequestContext context, IReadOnlyList<IError> errors)
    {
        if (!errors.Any(e => string.Equals(e.Code, "NOT_FOUND", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        using var work = BeginWork(context);
        try
        {
            return IsProcedureNotFoundResult(context, errors, new WalkBudget(work.Token));
        }
        catch (Exception ex) when (ex is WalkBudgetExceededException || ex is OperationCanceledException)
        {
            // Not evaluated within the bound: shielded.
            return true;
        }
    }

    private static bool IsProcedureNotFoundResult(RequestContext context, IReadOnlyList<IError> errors, WalkBudget budget)
    {
        if (!errors.Any(e => string.Equals(e.Code, "NOT_FOUND", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        HashSet<string>? procedureRootKeys = null;
        if (ExtractDocument(context) is { } document && context.Schema?.QueryType is { } queryType)
        {
            var fragments = document.Definitions.OfType<FragmentDefinitionNode>().ToDictionary(f => f.Name.Value, StringComparer.Ordinal);
            var opName = context.Request.OperationName;
            var operations = SelectOperation(document, opName) is { Operation: OperationType.Query } selected
                ? new[] { selected }
                : [];
            foreach (var op in operations)
            {
                foreach (var rootField in SelectFields(op.SelectionSet, fragments, budget))
                {
                    var fieldName = rootField.Name.Value;
                    bool isProc = (queryType.Fields.TryGetField(fieldName, out var fieldDef)
                            && fieldDef.Features.Get<ProcedureRootFieldFeature>() is not null)
                        || fieldName.StartsWith("procedure_", StringComparison.Ordinal);
                    if (isProc)
                    {
                        procedureRootKeys ??= new HashSet<string>(StringComparer.Ordinal);
                        procedureRootKeys.Add(rootField.Alias?.Value ?? fieldName);
                    }
                }
            }
        }

        foreach (var error in errors)
        {
            if (!string.Equals(error.Code, "NOT_FOUND", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var rootKey = RootSegmentName(error.Path);
            if (rootKey is null)
            {
                continue;
            }

            if ((procedureRootKeys is not null && procedureRootKeys.Contains(rootKey))
                || rootKey.StartsWith("procedure_", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string? RootSegmentName(HotChocolate.Path? path)
    {
        string? root = null;
        for (var current = path; current is not null && !current.IsRoot; current = current.Parent)
        {
            if (current is HotChocolate.NamePathSegment named)
            {
                root = named.Name;
            }
        }

        return root;
    }

    internal static async ValueTask<bool> AreProceduresVisibleAsync(RequestContext context, IReadOnlyCollection<string> procedureNames)
    {
        var (principal, _) = ExtractCaller(context);
        if (principal is not { } caller)
        {
            return false;
        }

        if (context.RequestServices.GetService<IProcedureRegistry>() is { } registry
            && context.RequestServices.GetService<IProcedureExecutionService>() is { } execService)
        {
            foreach (var name in procedureNames)
            {
                if (!registry.TryGet(name, out var registered) || registered is null)
                {
                    // A miss costs what an invisible procedure costs: the visibility stage runs against a never-visible placeholder.
                    try
                    {
                        await execService.EvaluateUnknownAsync(caller, context.RequestAborted).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Nothing reaches the caller; the answer is "not visible" either way.
                    }

                    return false;
                }

                try
                {
                    if (!await execService.IsVisibleAsync(registered, caller, context.RequestAborted).ConfigureAwait(false))
                    {
                        return false;
                    }
                }
                catch
                {
                    return false;
                }
            }

            return true;
        }

        if (context.RequestServices.GetService<IProcedureCatalog>() is { } catalog)
        {
            foreach (var name in procedureNames)
            {
                try
                {
                    if (await catalog.FindVisibleAsync(name, caller, context.RequestAborted).ConfigureAwait(false) is null)
                    {
                        return false;
                    }
                }
                catch
                {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    /// <summary>
    /// Collects the fields of a selection set. A named fragment is expanded once (the fields it adds are the same wherever it is spread, and
    /// this also stops cycles), so the work is linear in the size of the document, not in the number of ways to reach a fragment.
    /// </summary>
    private static void CollectFieldNodes(
        SelectionSetNode selectionSet, Dictionary<string, FragmentDefinitionNode> fragments, HashSet<string> visitedFragments, List<FieldNode> fields, WalkBudget budget)
    {
        foreach (var selection in selectionSet.Selections)
        {
            budget.Step();
            switch (selection)
            {
                case FieldNode field: fields.Add(field); break;
                case InlineFragmentNode inline: CollectFieldNodes(inline.SelectionSet, fragments, visitedFragments, fields, budget); break;
                case FragmentSpreadNode spread when fragments.TryGetValue(spread.Name.Value, out var frag) && visitedFragments.Add(spread.Name.Value):
                    CollectFieldNodes(frag.SelectionSet, fragments, visitedFragments, fields, budget);
                    break;
            }
        }
    }
}
