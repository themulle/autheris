namespace Autheris.GraphQL.Interceptors;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Application.Analytics;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using HotChocolate.Language;
using HotChocolate.Types;
using HotChocolate.Validation;

public readonly record struct FragmentCostKey(string Fragment, string? TypeName, int Depth);

public sealed partial class QueryCostAnalyzerRule : IDocumentValidatorRule
{
    private readonly int _maxAllowedCost;
    private readonly int _defaultListMultiplier;
    private readonly int _maxResponseRows;
    private readonly Action? _onQueryTooComplex;
    private readonly int _maxRootFields;
    private readonly int _payloadRowMultiplier;
    private readonly int _maxExecutionDepth;
    private readonly QueryCostOptions? _costOptions;
    private readonly Func<string, string, RelationCardinality?>? _relationLookup;
    private readonly Func<string, TableMetadata?>? _tableMetadataLookup;
    private readonly ICatalogRelationRegistry? _relationRegistry;
    private readonly Func<string, IReadOnlySet<string>?>? _visibleColumnsLookup;
    private readonly List<GraphQlIndexHint>? _indexHints;
    private readonly double _aggregateFieldCostWeight;
    private readonly int _maxGroupByColumns;
    private readonly int _maxAggregates;
    private readonly int _maxAggregateFieldsPerOperation;

    // M-13: Default page size used by resolvers with a `first` argument (e.g. Query.GetTableAsync) when omitted.
    internal const int DefaultPayloadPageSize = 50;

    public QueryCostAnalyzerRule(
        int maxAllowedCost = 250,
        int defaultListMultiplier = 10,
        int maxResponseRows = 1000,
        Action? onQueryTooComplex = null,
        int maxRootFields = 10,
        int payloadRowMultiplier = 1,
        int maxExecutionDepth = 25,
        QueryCostOptions? costOptions = null,
        Func<string, string, RelationCardinality?>? relationLookup = null,
        double aggregateFieldCostWeight = AggregationOptions.DefaultAggregateFieldCostWeight,
        int maxGroupByColumns = AggregationOptions.DefaultMaxGroupByColumns,
        int maxAggregates = AggregationOptions.DefaultMaxAggregates,
        int maxAggregateFieldsPerOperation = GraphQLAggregationOptions.DefaultMaxFieldsPerOperation,
        Func<string, TableMetadata?>? tableMetadataLookup = null,
        ICatalogRelationRegistry? relationRegistry = null,
        Func<string, IReadOnlySet<string>?>? visibleColumnsLookup = null,
        List<GraphQlIndexHint>? indexHintsOut = null)
    {
        _costOptions = costOptions;
        _relationLookup = relationLookup;
        _tableMetadataLookup = tableMetadataLookup;
        _relationRegistry = relationRegistry;
        _visibleColumnsLookup = visibleColumnsLookup;
        _indexHints = indexHintsOut;
        _maxExecutionDepth = maxExecutionDepth > 0 ? maxExecutionDepth : 25;
        // #112 A-7: the three weights of the typed aggregate cost model (the same ones the engine's cost calculator uses).
        _aggregateFieldCostWeight = aggregateFieldCostWeight > 0 ? aggregateFieldCostWeight : AggregationOptions.DefaultAggregateFieldCostWeight;
        _maxGroupByColumns = maxGroupByColumns > 0 ? maxGroupByColumns : AggregationOptions.DefaultMaxGroupByColumns;
        _maxAggregates = maxAggregates > 0 ? maxAggregates : AggregationOptions.DefaultMaxAggregates;
        _maxAggregateFieldsPerOperation = maxAggregateFieldsPerOperation > 0 ? maxAggregateFieldsPerOperation : GraphQLAggregationOptions.DefaultMaxFieldsPerOperation;
        _maxAllowedCost = maxAllowedCost;
        _defaultListMultiplier = QueryCostOptions.RequireValidListMultiplier(costOptions?.DefaultListMultiplier ?? defaultListMultiplier); // I417-SC-A02: never a silent fallback
        _maxResponseRows = maxResponseRows;
        _onQueryTooComplex = onQueryTooComplex;
        _maxRootFields = maxRootFields > 0 ? maxRootFields : int.MaxValue;
        _payloadRowMultiplier = Math.Max(1, payloadRowMultiplier);
    }

    public bool IsCacheable => true;
    public ushort Priority => 10;

    public static int ResolveMaxExecutionDepth(GraphQLOptions? options)
    {
        return options?.MaxAllowedExecutionDepth > 0 ? options.MaxAllowedExecutionDepth : 25;
    }

    public static int ResolveMaxExecutionDepth(GatewayOptions? options)
        => ResolveMaxExecutionDepth(options?.GraphQL);

    public static int CalculateCost(
        DocumentNode document,
        ISchemaDefinition schema,
        int defaultListMultiplier = 10,
        int maxResponseRows = 1000,
        IReadOnlyDictionary<string, object?>? variableValues = null,
        QueryCostOptions? costOptions = null,
        Func<string, string, RelationCardinality?>? relationLookup = null,
        AggregationOptions? aggregation = null,
        int maxExecutionDepth = 25,
        Func<string, TableMetadata?>? tableMetadataLookup = null,
        ICatalogRelationRegistry? relationRegistry = null,
        Func<string, IReadOnlySet<string>?>? visibleColumnsLookup = null,
        List<GraphQlIndexHint>? indexHintsOut = null)
    {
        var rule = new QueryCostAnalyzerRule(
            int.MaxValue,
            defaultListMultiplier,
            maxResponseRows,
            maxExecutionDepth: maxExecutionDepth,
            costOptions: costOptions,
            relationLookup: relationLookup,
            aggregateFieldCostWeight: aggregation?.AggregateFieldCostWeight ?? AggregationOptions.DefaultAggregateFieldCostWeight,
            maxGroupByColumns: aggregation?.MaxGroupByColumns ?? AggregationOptions.DefaultMaxGroupByColumns,
            maxAggregates: aggregation?.MaxAggregates ?? AggregationOptions.DefaultMaxAggregates,
            tableMetadataLookup: tableMetadataLookup,
            relationRegistry: relationRegistry,
            visibleColumnsLookup: visibleColumnsLookup,
            indexHintsOut: indexHintsOut);
        return rule.ComputeCost(document, schema, variableValues);
    }

    public static int CalculateCost(
        DocumentNode document,
        ISchemaDefinition schema,
        IReadOnlyDictionary<string, object?>? variableValues)
    {
        return CalculateCost(document, schema, 10, 1000, variableValues);
    }

    public static (int TotalCost, IReadOnlyDictionary<string, int> RootFieldCosts) CalculateCostDetails(
        DocumentNode document,
        ISchemaDefinition schema,
        int defaultListMultiplier = 10,
        int maxResponseRows = 1000,
        IReadOnlyDictionary<string, object?>? variableValues = null,
        QueryCostOptions? costOptions = null,
        Func<string, string, RelationCardinality?>? relationLookup = null,
        int maxExecutionDepth = 25,
        Func<string, TableMetadata?>? tableMetadataLookup = null)
    {
        var rule = new QueryCostAnalyzerRule(
            int.MaxValue,
            defaultListMultiplier,
            maxResponseRows,
            maxExecutionDepth: maxExecutionDepth,
            costOptions: costOptions,
            relationLookup: relationLookup,
            tableMetadataLookup: tableMetadataLookup);
        return rule.ComputeCostDetails(document, schema, variableValues);
    }

    public static (int TotalCost, IReadOnlyDictionary<string, int> RootFieldCosts) CalculateCostDetails(
        DocumentNode document,
        ISchemaDefinition schema,
        IReadOnlyDictionary<string, object?>? variableValues)
    {
        return CalculateCostDetails(document, schema, 10, 1000, variableValues);
    }

    public void Validate(DocumentValidatorContext context, DocumentNode document)
    {
        // M-13: Hard cap on root fields/aliases per operation (alias amplification defense).
        int maxRootFieldCount = CountMaxRootFields(document, _maxRootFields);
        if (maxRootFieldCount > _maxRootFields)
        {
            _onQueryTooComplex?.Invoke();
            context.ReportError(
                ErrorBuilder.New()
                    .SetMessage($"The query exceeds the maximum of {_maxRootFields} root fields or aliases per operation.")
                    .SetCode("QUERY_TOO_COMPLEX")
                    .SetExtension("maxRootFields", _maxRootFields)
                    .Build());
            return;
        }

        // #112 every aliased aggregate or metric field counts; decided before any resolver runs, text without schema details.
        if (CountAggregateRootFields(document, context.Schema, _maxAggregateFieldsPerOperation) > _maxAggregateFieldsPerOperation)
        {
            _onQueryTooComplex?.Invoke();
            context.ReportError(
                ErrorBuilder.New()
                    .SetMessage("The query contains too many aggregation fields.")
                    .SetCode("QUERY_TOO_COMPLEX")
                    .SetExtension("maxAggregateFields", _maxAggregateFieldsPerOperation)
                    .Build());
            return;
        }

        int totalCost = ComputeCost(document, context.Schema);
        if (totalCost > _maxAllowedCost)
        {
            _onQueryTooComplex?.Invoke();
            context.ReportError(
                ErrorBuilder.New()
                    .SetMessage($"The query exceeds the complexity budget of {_maxAllowedCost} (calculated cost: {totalCost}). Nested list fields require 'first' (e.g. first: 10) or lower pagination limits to reduce query cost within budget. If using variables for pagination limits, declare a default value (e.g. $first: Int = 20).")
                    .SetCode("QUERY_TOO_COMPLEX")
                    .SetExtension("calculatedCost", totalCost)
                    .SetExtension("maxAllowedCost", _maxAllowedCost)
                    .SetExtension("hint", "Add 'first: <n>' to nested list selections to bound query cost within budget.")
                    .Build());
        }
    }

    /// <summary>
    /// M-13: Returns the largest count of root fields (including aliases, resolved across inline fragments and
    /// fragment spreads) over all operations in the document. Stops once <paramref name="stopAfter"/> is exceeded.
    /// </summary>
    public static int CountMaxRootFields(DocumentNode document, int stopAfter = int.MaxValue)
    {
        var fragments = new Dictionary<string, FragmentDefinitionNode>(StringComparer.Ordinal);
        foreach (var fragment in document.Definitions.OfType<FragmentDefinitionNode>())
        {
            fragments.TryAdd(fragment.Name.Value, fragment);
        }

        int max = 0;
        foreach (var operation in document.Definitions.OfType<OperationDefinitionNode>())
        {
            int count = 0;
            CountRootFields(operation.SelectionSet, fragments, new HashSet<string>(StringComparer.Ordinal), ref count, stopAfter);
            max = Math.Max(max, count);
            if (max > stopAfter)
            {
                break;
            }
        }

        return max;
    }

    private static void CountRootFields(
        SelectionSetNode selectionSet,
        IReadOnlyDictionary<string, FragmentDefinitionNode> fragments,
        HashSet<string> activeFragments,
        ref int count,
        int stopAfter)
    {
        foreach (var selection in selectionSet.Selections)
        {
            if (count > stopAfter)
            {
                return;
            }

            switch (selection)
            {
                case FieldNode field:
                    if (!field.Name.Value.StartsWith("__", StringComparison.Ordinal))
                    {
                        count++;
                    }
                    break;
                case InlineFragmentNode inline:
                    CountRootFields(inline.SelectionSet, fragments, activeFragments, ref count, stopAfter);
                    break;
                case FragmentSpreadNode spread:
                    if (fragments.TryGetValue(spread.Name.Value, out var fragDef) && activeFragments.Add(fragDef.Name.Value))
                    {
                        CountRootFields(fragDef.SelectionSet, fragments, activeFragments, ref count, stopAfter);
                        activeFragments.Remove(fragDef.Name.Value);
                    }
                    break;
            }
        }
    }

    private static bool IsRowLimitArgument(string name) =>
        string.Equals(name, "first", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, "last", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, "limit", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, "take", StringComparison.OrdinalIgnoreCase);

    private static bool IsConnectionField(FieldNode field, IOutputFieldDefinition? fieldDef)
    {
        if (fieldDef?.Type is not null)
        {
            var named = UnwrapType(fieldDef.Type);
            if (named is INameProvider np && np.Name.EndsWith("Connection", StringComparison.Ordinal))
            {
                return true;
            }
        }

        if (field.Name.Value.EndsWith("Connection", StringComparison.Ordinal) &&
            (field.Arguments.Any(a => a.Name.Value is "first" or "after") || fieldDef is null))
        {
            return true;
        }

        return false;
    }

    private static int SafeAdd(int a, int b) => (int)Math.Min((long)int.MaxValue, (long)a + b);

    public (int TotalCost, IReadOnlyDictionary<string, int> RootFieldCosts) ComputeCostDetails(
        DocumentNode document,
        ISchemaDefinition schema,
        IReadOnlyDictionary<string, object?>? variableValues = null)
    {
        var fragments = document.Definitions
            .OfType<FragmentDefinitionNode>()
            .ToDictionary(f => f.Name.Value, f => f, StringComparer.Ordinal);

        var activeFragments = new HashSet<string>(StringComparer.Ordinal);
        var fragmentCostCache = new Dictionary<FragmentCostKey, int>();
        var maskingCostCache = new Dictionary<FragmentCostKey, int>();
        int spreadCounter = 0;
        const int maxSpreadExpansions = 250;
        int totalCost = 0;
        var rootFieldCosts = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var def in document.Definitions)
        {
            if (def is OperationDefinitionNode operation)
            {
                var rootType = operation.Operation switch
                {
                    OperationType.Mutation => schema.MutationType,
                    OperationType.Subscription => schema.SubscriptionType,
                    _ => schema.QueryType
                };

                // Issue #279: no root type (e.g. subscriptions disabled) -> skip costing; the standard
                // unknown-root validation error rejects the document.
                if (rootType is null)
                {
                    continue;
                }

                foreach (var selection in operation.SelectionSet.Selections)
                {
                    string key;
                    if (selection is FieldNode field)
                    {
                        key = field.Alias?.Value ?? field.Name.Value;
                    }
                    else if (selection is InlineFragmentNode inline)
                    {
                        key = inline.TypeCondition != null ? $"...on {inline.TypeCondition.Name.Value}" : "...inline";
                    }
                    else if (selection is FragmentSpreadNode spread)
                    {
                        key = $"...{spread.Name.Value}";
                    }
                    else
                    {
                        key = selection.ToString() ?? "unknown";
                    }

                    var singleSelection = new SelectionSetNode(null, [selection]);
                    int selectionCost = CalculateSelectionSetCost(
                        singleSelection,
                        rootType,
                        fragments,
                        activeFragments,
                        fragmentCostCache,
                        maskingCostCache,
                        schema,
                        ref spreadCounter,
                        maxSpreadExpansions,
                        operation.VariableDefinitions,
                        variableValues,
                        currentDepth: 1);

                    rootFieldCosts[key] = rootFieldCosts.TryGetValue(key, out var existing)
                        ? SafeAdd(existing, selectionCost)
                        : selectionCost;

                    totalCost = SafeAdd(totalCost, selectionCost);
                }
            }
        }

        return (Math.Max(1, totalCost), rootFieldCosts);
    }

    public int ComputeCost(
        DocumentNode document,
        ISchemaDefinition schema,
        IReadOnlyDictionary<string, object?>? variableValues = null)
    {
        return ComputeCostDetails(document, schema, variableValues).TotalCost;
    }

    private int CalculateSelectionSetCost(
        SelectionSetNode? selectionSet,
        IObjectTypeDefinition? currentType,
        IReadOnlyDictionary<string, FragmentDefinitionNode> fragments,
        HashSet<string> activeFragments,
        Dictionary<FragmentCostKey, int> fragmentCostCache,
        Dictionary<FragmentCostKey, int> maskingCostCache,
        ISchemaDefinition schema,
        ref int spreadCounter,
        int maxSpreadExpansions,
        IReadOnlyList<VariableDefinitionNode>? variableDefinitions = null,
        IReadOnlyDictionary<string, object?>? variableValues = null,
        int currentDepth = 1)
    {
        if (selectionSet == null || selectionSet.Selections.Count == 0)
        {
            return 0;
        }

        if (currentDepth > _maxExecutionDepth)
        {
            return SafeAdd(_maxAllowedCost, 1000);
        }

        int cost = 0;
        int scalarCount = 0;
        foreach (var selection in selectionSet.Selections)
        {
            if (selection is FieldNode field)
            {
                if (field.Name.Value.StartsWith("__", StringComparison.Ordinal))
                {
                    cost = SafeAdd(cost, 1);
                    continue;
                }

                IOutputFieldDefinition? fieldDef = null;
                currentType?.Fields.TryGetField(field.Name.Value, out fieldDef);

                // #112 A-7: a typed aggregate field costs by its groupBy and aggregates, not by its row limit; the selection below it
                // (groups, key, aggregates) is not multiplied again because the field cost already models the whole result.
                if (fieldDef != null && IsTypedAggregateField(field.Name.Value, fieldDef))
                {
                    cost = SafeAdd(cost, AggregateFieldCost(field, variableDefinitions, variableValues, currentDepth, currentType, schema, fragments, fieldDef));
                    continue;
                }

                bool isList = false;
                IObjectTypeDefinition? nextType = null;

                if (fieldDef != null)
                {
                    isList = IsListType(fieldDef.Type);
                    var named = UnwrapType(fieldDef.Type);
                    if (named is IObjectTypeDefinition ot)
                    {
                        nextType = ot;
                    }
                    else if (named is INameProvider np && schema.Types.TryGetType<IObjectTypeDefinition>(np.Name, out var foundOt))
                    {
                        nextType = foundOt;
                    }
                }
                else
                {
                    isList = field.Arguments.Any(a => IsRowLimitArgument(a.Name.Value));
                }

                bool isConnection = IsConnectionField(field, fieldDef);
                bool isSyntheticConnectionContainer = currentType is not null &&
                    ((currentType.Name.EndsWith("Connection", StringComparison.Ordinal) &&
                      (field.Name.Value == "edges" || field.Name.Value == "nodes" || field.Name.Value == "pageInfo")) ||
                     (currentType.Name.EndsWith("Edge", StringComparison.Ordinal) && field.Name.Value == "node"));

                if (isSyntheticConnectionContainer)
                {
                    isList = false;
                }

                bool isPagedList = (isList || isConnection) && !isSyntheticConnectionContainer;

                // M-13: Pagination is detected regardless of return type (including object payloads like TableRecordPayload).
                bool acceptsPagination = !isSyntheticConnectionContainer && (isConnection || (fieldDef != null
                    ? fieldDef.Arguments.Any(a => IsRowLimitArgument(a.Name))
                    : field.Arguments.Any(a => IsRowLimitArgument(a.Name.Value))));

                if (acceptsPagination)
                {
                    int requestedLimit = -1;
                    bool limitIsVariable = false;
                    bool zeroLimit = false;

                    // #318/#330: catalog table fields range-check first in the tree builder before any data access, so a value outside
                    // [0, maxResponseRows] is a rejected request (priced as the minimal page), never a worst-case page. Other fields clamp or
                    // ignore the value, so they keep the conservative pricing.
                    bool treeField = fieldDef != null && IsTreePagedField(fieldDef);

                    // The builder's real bounds: a root field is limited to maxResponseRows and defaults to min(100, maxResponseRows); a relation list
                    // is limited to TreeSqlCompiler.MaxLimit and defaults to 100. A value is discounted only when the builder rejects it for that field.
                    bool rootField = ReferenceEquals(currentType, schema.QueryType)
                        || (currentType is not null && schema.QueryType is not null && string.Equals(currentType.Name, schema.QueryType.Name, StringComparison.Ordinal));
                    int treeBound = rootField ? _maxResponseRows : TreeSqlCompiler.MaxLimit;
                    int treeDefault = rootField ? Math.Min(DefaultTreePageSize, _maxResponseRows) : DefaultTreePageSize;
                    bool rejectedAtExecution = false;
                    bool limitArgumentPresent = false;
                    foreach (var arg in field.Arguments)
                    {
                        if (IsRowLimitArgument(arg.Name.Value))
                        {
                            limitArgumentPresent = true;
                            if (arg.Value is NullValueNode && treeField)
                            {
                                requestedLimit = treeDefault;
                                break;
                            }

                            if (treeField && arg.Value is not (IntValueNode or VariableNode or NullValueNode))
                            {
                                // A non-Int literal (string, boolean, enum, list, object) is a type error HotChocolate rejects during
                                // validation; it never executes, so it is priced minimal and the type error is what the caller sees.
                                rejectedAtExecution = true;
                                break;
                            }

                            if (arg.Value is IntValueNode intVal)
                            {
                                if (long.TryParse(intVal.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var literal))
                                {
                                    if (treeField && (literal < 0 || literal > treeBound))
                                    {
                                        rejectedAtExecution = true;
                                    }
                                    else if (literal <= int.MaxValue)
                                    {
                                        requestedLimit = (int)literal;
                                        zeroLimit = literal == 0;
                                    }
                                }
                                else if (treeField)
                                {
                                    rejectedAtExecution = true;
                                }

                                break;
                            }

                            if (arg.Value is VariableNode varNode)
                            {
                                limitIsVariable = true;
                                var varName = varNode.Name.Value;

                                // a supplied value (even an explicit null) always wins over the declared default; the default
                                // applies only to a variable that is absent from the variable values (GraphQL spec 6.1.2).
                                if (variableValues != null && variableValues.TryGetValue(varName, out var runtimeValue))
                                {
                                    switch (ClassifyRuntimeLimit(runtimeValue, out var runtimeNumber))
                                    {
                                        case RuntimeLimit.Number when runtimeNumber == 0:
                                            // a runtime value of 0 is a bounded query, never the worst case and never free.
                                            zeroLimit = true;
                                            break;
                                        case RuntimeLimit.Number when treeField && (runtimeNumber < 0 || runtimeNumber > treeBound):
                                            rejectedAtExecution = true;
                                            break;
                                        case RuntimeLimit.Number when runtimeNumber > 0 && runtimeNumber <= int.MaxValue:
                                            requestedLimit = (int)runtimeNumber;
                                            break;
                                        case RuntimeLimit.Number when treeField:
                                            rejectedAtExecution = true;
                                            break;
                                        case RuntimeLimit.Null when treeField:
                                            // An explicit null executes the field's default page, never the declared variable default.
                                            requestedLimit = treeDefault;
                                            break;
                                        default:
                                            // Unparsable (or null on another field): the worst case (fail closed).
                                            break;
                                    }

                                    break;
                                }

                                if (variableDefinitions != null)
                                {
                                    var varDef = variableDefinitions.FirstOrDefault(v => string.Equals(v.Variable.Name.Value, varName, StringComparison.Ordinal));
                                    if (varDef?.DefaultValue is IntValueNode defInt && long.TryParse(defInt.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var defParsed))
                                    {
                                        if (defParsed == 0)
                                        {
                                            zeroLimit = true;
                                            break;
                                        }

                                        if (defParsed > 0 && defParsed <= int.MaxValue)
                                        {
                                            requestedLimit = (int)defParsed;
                                            break;
                                        }
                                    }
                                }

                                if (treeField)
                                {
                                    // Absent and without a default: the field's own default page applies (the validation pass has no
                                    // variable values; the runtime pass prices every supplied value).
                                    requestedLimit = treeDefault;
                                }
                            }
                        }
                    }

                    if ((treeField || isConnection) && !limitArgumentPresent)
                    {
                        // An omitted page size is the field's default page (argument default), which is exactly what executes.
                        requestedLimit = isConnection ? Math.Min(100, _maxResponseRows) : treeDefault;
                    }

                    if (rejectedAtExecution)
                    {
                        zeroLimit = true;
                    }

                    int effectiveRows;
                    if (zeroLimit)
                    {
                        // 07 (#302): first: 0 is priced as the minimum bounded query (one row), never as zero cost or unbounded.
                        effectiveRows = 1;
                    }
                    else if (requestedLimit > 0)
                    {
                        effectiveRows = Math.Min(requestedLimit, treeField && !rootField ? TreeSqlCompiler.MaxLimit : _maxResponseRows);
                    }
                    else if (string.Equals(field.Name.Value, "catalog", StringComparison.OrdinalIgnoreCase))
                    {
                        effectiveRows = 10;
                    }
                    else if (isConnection)
                    {
                        effectiveRows = Math.Min(100, _maxResponseRows);
                    }
                    else if (!isList && !limitIsVariable)
                    {
                        effectiveRows = Math.Min(DefaultPayloadPageSize, _maxResponseRows);
                    }
                    else
                    {
                        // Variables or missing limits on lists: assume worst-case page size.
                        effectiveRows = _maxResponseRows;
                    }

                    int multiplier = (isPagedList && effectiveRows > 1) ? _defaultListMultiplier : _payloadRowMultiplier;

                    bool isRootField = currentDepth <= 1 || (currentType != null && currentType == schema.QueryType);

                    // Issue #421 ( of #417) / CRIT-02: Apply surcharge multiplier if root list plan has no usable index
                    if (isRootField && isPagedList && effectiveRows > 1 && _costOptions is not null && _costOptions.UnindexedRootListSurchargeMultiplier > 1.0)
                    {
                        var connectionBase = field.Name.Value.EndsWith("Connection", StringComparison.Ordinal)
                            ? field.Name.Value[..^10]
                            : field.Name.Value;
                        var tableMeta = ResolveTableMetadata(field.Name.Value, connectionBase);

                        if (tableMeta != null)
                        {
                            var visibleSet = ResolveVisibleColumns(connectionBase, tableMeta);
                            var visibleColumns = visibleSet?.ToList();
                            var orderBy = IndexUsabilityEvaluator.ExtractOrderBy(field.Arguments.FirstOrDefault(a => a.Name.Value == "orderBy"), variableValues);
                            var filterColumns = IndexUsabilityEvaluator.ExtractFilterColumns(field.Arguments.FirstOrDefault(a => a.Name.Value == "where"), variableValues, variableDefinitions);
                            if (!IndexUsabilityEvaluator.HasUsableIndex(tableMeta, visibleColumns, orderBy, filterColumns))
                            {
                                multiplier = (int)Math.Min((long)int.MaxValue, (long)Math.Ceiling(multiplier * _costOptions.UnindexedRootListSurchargeMultiplier));
                                if (currentDepth == 1 && _indexHints is not null)
                                {
                                    var rootKey = field.Alias?.Value ?? field.Name.Value;
                                    var helpfulCols = IndexUsabilityEvaluator.BuildHelpfulIndexColumns(tableMeta, visibleSet, filterColumns, orderBy);
                                    _indexHints.Add(new GraphQlIndexHint(rootKey, GraphQlIndexHint.NoUsableIndexReason, helpfulCols));
                                }
                            }
                        }
                    }

                    cost = SafeAdd(cost, (int)Math.Min((long)int.MaxValue, (long)multiplier * effectiveRows));

                    // A selected totalCount runs an extra count statement (a scan when the filter cannot use an index), priced once per
                    // connection field regardless of the page size.
                    if (isConnection && field.SelectionSet != null && SelectsTotalCount(field.SelectionSet, fragments, maxSpreadExpansions))
                    {
                        cost = SafeAdd(cost, (int)Math.Min((long)int.MaxValue, (long)multiplier * TotalCountSurchargeRows));
                    }

                    if (field.SelectionSet != null)
                    {
                        // SEC M-9 / CRIT-02: Multiply nested list selection costs by effectiveRows using saturating arithmetic
                        var maskingCost = CalculateMaskingCost(field.SelectionSet, fragments, activeFragments, maskingCostCache, currentDepth + 1);
                        var childCost = CalculateSelectionSetCost(field.SelectionSet, nextType, fragments, activeFragments, fragmentCostCache, maskingCostCache, schema, ref spreadCounter, maxSpreadExpansions, variableDefinitions, variableValues, currentDepth + 1);
                        var totalChild = SafeAdd(maskingCost, childCost);
                        if (isPagedList)
                        {
                            var nestedCost = (int)Math.Min((long)int.MaxValue, (long)totalChild * Math.Max(1, effectiveRows));
                            cost = SafeAdd(cost, nestedCost);
                        }
                        else
                        {
                            cost = SafeAdd(cost, totalChild);
                        }
                    }
                }
                else
                {
                    // Non-paginated entity, scalar, or unpaginated relation list
                    if (field.SelectionSet != null)
                    {
                        var childCost = CalculateSelectionSetCost(
                            field.SelectionSet,
                            nextType,
                            fragments,
                            activeFragments,
                            fragmentCostCache,
                            maskingCostCache,
                            schema,
                            ref spreadCounter,
                            maxSpreadExpansions,
                            variableDefinitions,
                            variableValues,
                            currentDepth + 1);

                        if (isList)
                        {
                            int assumedRows = Math.Min(Math.Max(1, _defaultListMultiplier), _maxResponseRows);
                            cost = SafeAdd(cost, assumedRows);
                            var nestedCost = (int)Math.Min((long)int.MaxValue, (long)childCost * assumedRows);
                            cost = SafeAdd(cost, nestedCost);
                        }
                        else
                        {
                            // Single object selection (1:1 / N:1 vs uncataloged/ambiguous)
                            bool isRootField = currentDepth <= 1 ||
                                               (currentType != null && (currentType == schema.QueryType ||
                                                                        currentType == schema.MutationType ||
                                                                        currentType == schema.SubscriptionType));
                            bool isVerifiedSingle = isRootField || isSyntheticConnectionContainer || IsVerifiedSingleObjectRelation(currentType, field.Name.Value, fieldDef);
                            int rowMultiplier = isVerifiedSingle
                                ? (_costOptions?.CostPerSingleRowLookup ?? 1)
                                : _defaultListMultiplier;

                            cost = SafeAdd(cost, rowMultiplier);
                            var nestedCost = (int)Math.Min((long)int.MaxValue, (long)childCost * rowMultiplier);
                            cost = SafeAdd(cost, nestedCost);
                        }
                    }
                    else
                    {
                        // Scalar field
                        if (isList)
                        {
                            int assumedRows = Math.Min(Math.Max(1, _defaultListMultiplier), _maxResponseRows);
                            cost = SafeAdd(cost, assumedRows);
                        }
                        else
                        {
                            // Non-list scalar fields are batched per selection set and scaled by ScalarColumnWeight
                            scalarCount++;
                        }
                    }
                }
            }
            else if (selection is InlineFragmentNode inlineFrag)
            {
                IObjectTypeDefinition? inlineType = currentType;
                if (inlineFrag.TypeCondition != null && schema.Types.TryGetType<IObjectTypeDefinition>(inlineFrag.TypeCondition.Name.Value, out var foundType))
                {
                    inlineType = foundType;
                }

                cost = SafeAdd(cost, CalculateSelectionSetCost(inlineFrag.SelectionSet, inlineType, fragments, activeFragments, fragmentCostCache, maskingCostCache, schema, ref spreadCounter, maxSpreadExpansions, variableDefinitions, variableValues, currentDepth));
            }
            else if (selection is FragmentSpreadNode fragmentSpread)
            {
                spreadCounter++;
                if (spreadCounter > maxSpreadExpansions)
                {
                    return SafeAdd(_maxAllowedCost, 1000);
                }

                IObjectTypeDefinition? fragType = currentType;
                if (fragments.TryGetValue(fragmentSpread.Name.Value, out var fragDef) && fragDef.TypeCondition != null && schema.Types.TryGetType<IObjectTypeDefinition>(fragDef.TypeCondition.Name.Value, out var foundType))
                {
                    fragType = foundType;
                }

                var cacheKey = new FragmentCostKey(fragmentSpread.Name.Value, fragType?.Name, currentDepth);

                if (fragmentCostCache.TryGetValue(cacheKey, out var cachedFragCost))
                {
                    cost = SafeAdd(cost, cachedFragCost);
                }
                else if (fragments.TryGetValue(fragmentSpread.Name.Value, out fragDef) && activeFragments.Add(fragDef.Name.Value))
                {
                    int fragCost = CalculateSelectionSetCost(fragDef.SelectionSet, fragType, fragments, activeFragments, fragmentCostCache, maskingCostCache, schema, ref spreadCounter, maxSpreadExpansions, variableDefinitions, variableValues, currentDepth);
                    activeFragments.Remove(fragDef.Name.Value);
                    fragmentCostCache[cacheKey] = fragCost;
                    cost = SafeAdd(cost, fragCost);
                }
            }
        }

        if (scalarCount > 0)
        {
            double weight = _costOptions?.ScalarColumnWeight ?? 1.0;
            int scalarCost = weight < 1.0
                ? (int)Math.Max(1, Math.Ceiling(scalarCount * weight))
                : scalarCount;
            cost = SafeAdd(cost, scalarCost);
        }

        return cost;
    }

    /// <summary>Row-equivalents added per connection field that selects <c>totalCount</c>, scaled by the field's list multiplier.</summary>
    internal const int TotalCountSurchargeRows = 10;

    /// <summary>
    /// True when the connection selection could make the resolver count: it walks aliases, inline fragments and fragment spreads and ignores
    /// @skip/@include, so a conditional total is still priced. When the walk exceeds its bound the field counts as selecting it.
    /// </summary>
    private static bool SelectsTotalCount(
        SelectionSetNode selectionSet,
        IReadOnlyDictionary<string, FragmentDefinitionNode> fragments,
        int maxSpreadExpansions)
    {
        var visited = new HashSet<string>(StringComparer.Ordinal);
        var budget = maxSpreadExpansions;
        return Walk(selectionSet);

        bool Walk(SelectionSetNode set)
        {
            foreach (var selection in set.Selections)
            {
                switch (selection)
                {
                    case FieldNode f when f.Name.Value == "totalCount":
                        return true;
                    case InlineFragmentNode inline:
                        if (Walk(inline.SelectionSet))
                        {
                            return true;
                        }
                        break;
                    case FragmentSpreadNode spread:
                        if (--budget < 0)
                        {
                            return true;
                        }
                        if (!fragments.TryGetValue(spread.Name.Value, out var def))
                        {
                            break;
                        }
                        if (visited.Add(spread.Name.Value) && Walk(def.SelectionSet))
                        {
                            return true;
                        }
                        break;
                }
            }

            return false;
        }
    }

    // The default page of a catalog table field (argument default of "first").
    internal const int DefaultTreePageSize = 100;

    private enum RuntimeLimit
    {
        /// <summary>Null or an explicit null node.</summary>
        Null,

        /// <summary>A value that is not an integer.</summary>
        Unparsable,
        Number
    }

    /// <summary>Catalog table fields (root and relation lists) are the fields with the where, orderBy, first and offset arguments.</summary>
    private static bool IsTreePagedField(IOutputFieldDefinition fieldDef)
    {
        bool where = false, orderBy = false, first = false, offset = false;
        foreach (var argument in fieldDef.Arguments)
        {
            where |= string.Equals(argument.Name, "where", StringComparison.Ordinal);
            orderBy |= string.Equals(argument.Name, "orderBy", StringComparison.Ordinal);
            first |= string.Equals(argument.Name, "first", StringComparison.Ordinal);
            offset |= string.Equals(argument.Name, "offset", StringComparison.Ordinal);
        }

        return where && orderBy && first && offset;
    }

    private static RuntimeLimit ClassifyRuntimeLimit(object? val, out long number)
    {
        number = 0;
        switch (val)
        {
            case null:
            case NullValueNode:
                return RuntimeLimit.Null;
            case int i:
                number = i;
                return RuntimeLimit.Number;
            case long l:
                number = l;
                return RuntimeLimit.Number;
            case short sh:
                number = sh;
                return RuntimeLimit.Number;
            case byte b:
                number = b;
                return RuntimeLimit.Number;
            case IntValueNode ivn:
                if (long.TryParse(ivn.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number))
                {
                    return RuntimeLimit.Number;
                }

                number = ivn.Value.StartsWith('-', StringComparison.Ordinal) ? long.MinValue : long.MaxValue;
                return RuntimeLimit.Number;
            case System.Text.Json.JsonElement je:
                if (je.ValueKind == System.Text.Json.JsonValueKind.Number && je.TryGetInt64(out number))
                {
                    return RuntimeLimit.Number;
                }

                if (je.ValueKind == System.Text.Json.JsonValueKind.String
                    && long.TryParse(je.GetString(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number))
                {
                    return RuntimeLimit.Number;
                }

                return RuntimeLimit.Unparsable;
            default:
                return long.TryParse(val.ToString(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number)
                    ? RuntimeLimit.Number
                    : RuntimeLimit.Unparsable;
        }
    }

    private int CalculateMaskingCost(
        SelectionSetNode selectionSet,
        IReadOnlyDictionary<string, FragmentDefinitionNode> fragments,
        HashSet<string> activeFragments,
        Dictionary<FragmentCostKey, int> maskingCostCache,
        int currentDepth = 1)
    {
        if (selectionSet == null || selectionSet.Selections.Count == 0)
        {
            return 0;
        }

        if (currentDepth > _maxExecutionDepth)
        {
            return SafeAdd(_maxAllowedCost, 1000);
        }

        int maskingCost = 0;
        foreach (var childSel in selectionSet.Selections)
        {
            if (childSel is FieldNode childField)
            {
                if (IsMaskedCandidate(childField.Name.Value))
                {
                    maskingCost = SafeAdd(maskingCost, 3);
                }
            }
            else if (childSel is InlineFragmentNode inlineFrag)
            {
                maskingCost = SafeAdd(maskingCost, CalculateMaskingCost(inlineFrag.SelectionSet, fragments, activeFragments, maskingCostCache, currentDepth));
            }
            else if (childSel is FragmentSpreadNode spread)
            {
                string? typeName = null;
                if (fragments.TryGetValue(spread.Name.Value, out var fragDef) && fragDef.TypeCondition != null)
                {
                    typeName = fragDef.TypeCondition.Name.Value;
                }

                var cacheKey = new FragmentCostKey(spread.Name.Value, typeName, currentDepth);

                if (maskingCostCache.TryGetValue(cacheKey, out var cachedMaskCost))
                {
                    maskingCost = SafeAdd(maskingCost, cachedMaskCost);
                }
                else if (fragments.TryGetValue(spread.Name.Value, out fragDef) && activeFragments.Add(fragDef.Name.Value))
                {
                    int fragMaskCost = CalculateMaskingCost(fragDef.SelectionSet, fragments, activeFragments, maskingCostCache, currentDepth);
                    activeFragments.Remove(fragDef.Name.Value);
                    maskingCostCache[cacheKey] = fragMaskCost;
                    maskingCost = SafeAdd(maskingCost, fragMaskCost);
                }
            }
        }
        return maskingCost;
    }
}
