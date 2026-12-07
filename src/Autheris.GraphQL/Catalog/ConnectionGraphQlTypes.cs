namespace Autheris.GraphQL.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using HotChocolate;
using HotChocolate.Execution.Processing;
using HotChocolate.Language;
using HotChocolate.Resolvers;
using HotChocolate.Types;
using HotChocolate.Types.Descriptors;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>
/// Model for GraphQL Relay PageInfo.
/// </summary>
public sealed record GraphQlPageInfo(
    bool HasNextPage,
    bool HasPreviousPage,
    string? StartCursor,
    string? EndCursor);

/// <summary>
/// Model for a GraphQL Relay Edge wrapping a node JsonElement and its cryptographic cursor.
/// </summary>
public sealed record GraphQlEdge(
    string Cursor,
    JsonElement Node);

/// <summary>
/// Model for a GraphQL Relay Connection.
/// </summary>
public sealed record GraphQlConnection(
    IReadOnlyList<GraphQlEdge> Edges,
    GraphQlPageInfo PageInfo,
    int? TotalCount = null);

/// <summary>
/// Relay-compliant keyset cursor connections for governed catalog tables.
/// Generates and validates cryptographic HMAC keyset cursors binding tenant, table,
/// key columns, directions, and query shape to prevent full sorts on the underlying database.
/// </summary>
internal static class ConnectionGraphQlTypes
{
    public const string PageInfoTypeName = "PageInfo";

    public static void RegisterShared(List<ITypeSystemMember> types)
    {
        types.Add(new ObjectType(d =>
        {
            d.Name(PageInfoTypeName);
            d.Description("Information about pagination in a connection.");
            d.Field("hasNextPage")
                .Type<NonNullType<BooleanType>>()
                .Description("When paginating forwards, are there more items?")
                .Resolve(ctx => ctx.Parent<GraphQlPageInfo>().HasNextPage);
            d.Field("hasPreviousPage")
                .Type<NonNullType<BooleanType>>()
                .Description("When paginating backwards, are there more items?")
                .Resolve(ctx => ctx.Parent<GraphQlPageInfo>().HasPreviousPage);
            d.Field("startCursor")
                .Type<StringType>()
                .Description("When paginating backwards, the cursor to continue.")
                .Resolve(ctx => ctx.Parent<GraphQlPageInfo>().StartCursor);
            d.Field("endCursor")
                .Type<StringType>()
                .Description("When paginating forwards, the cursor to continue.")
                .Resolve(ctx => ctx.Parent<GraphQlPageInfo>().EndCursor);
        }));
    }

    public static void RegisterTable(List<ITypeSystemMember> types, CatalogTableType table)
    {
        var edgeTypeName = $"{table.TypeName}Edge";
        var connectionTypeName = $"{table.TypeName}Connection";

        types.Add(new ObjectType(d =>
        {
            d.Name(edgeTypeName);
            d.Description($"An edge in a connection for {table.TypeName}.");
            d.Field("cursor")
                .Type<NonNullType<StringType>>()
                .Description("A cursor for use in pagination.")
                .Resolve(ctx => ctx.Parent<GraphQlEdge>().Cursor);
            d.Field("node")
                .Type(new NonNullTypeNode(new NamedTypeNode(table.TypeName)))
                .Description("The item at the end of the edge.")
                .Resolve(ctx => ctx.Parent<GraphQlEdge>().Node);
        }));

        types.Add(new ObjectType(d =>
        {
            d.Name(connectionTypeName);
            d.Description($"A connection to a list of {table.TypeName} items.");
            d.Field("edges")
                .Type(new NonNullTypeNode(new ListTypeNode(new NonNullTypeNode(new NamedTypeNode(edgeTypeName)))))
                .Description("A list of edges.")
                .Resolve(ctx => ctx.Parent<GraphQlConnection>().Edges);
            d.Field("pageInfo")
                .Type(new NonNullTypeNode(new NamedTypeNode(PageInfoTypeName)))
                .Description("Information to aid in pagination.")
                .Resolve(ctx => ctx.Parent<GraphQlConnection>().PageInfo);
            d.Field("totalCount")
                .Type<IntType>()
                .Description("Total number of rows matching the filter for the caller; computed only when selected.")
                .Resolve(ctx => ctx.Parent<GraphQlConnection>().TotalCount);
        }));
    }

    public static IObjectFieldDescriptor AddQueryField(IObjectTypeDescriptor query, CatalogTableType table, CatalogSchemaModel schemaModel)
    {
        var connectionFieldName = $"{table.QueryFieldName}Connection";
        var connectionTypeName = $"{table.TypeName}Connection";

        return query.Field(connectionFieldName)
            .Description($"Relay-compliant keyset cursor connection for {table.TypeName}. Uses cryptographic HMAC keyset cursors to prevent full sorts on the source.")
            .Type(new NonNullTypeNode(new NamedTypeNode(connectionTypeName)))
            .Argument("first", a => a.Type(new NamedTypeNode("Int")).DefaultValue(100))
            .Argument("after", a => a.Type(new NamedTypeNode("String")))
            .Argument("where", a => a.Type(new NamedTypeNode(table.FilterTypeName)))
            .Argument("orderBy", a => a.Type(new ListTypeNode(new NonNullTypeNode(new NamedTypeNode(table.OrderByTypeName)))))
            .Resolve(async ctx => await ResolveConnectionAsync(ctx, table, schemaModel).ConfigureAwait(false));
    }

    private static async Task<GraphQlConnection> ResolveConnectionAsync(
        IResolverContext ctx,
        CatalogTableType table,
        CatalogSchemaModel schemaModel)
    {
        var treeService = ctx.Service<IGovernedTreeQueryService>();
        var cursorEncoder = ctx.Service<IKeysetCursorEncoder>();
        var accessor = ctx.Service<IHttpContextAccessor>();
        var httpContext = Autheris.GraphQL.Security.GraphQlCallerPrincipal.HasSessionPrincipalOverride(ctx) ? null : accessor?.HttpContext;
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(ctx, accessor);

        if (principal?.Identity?.IsAuthenticated != true ||
            principal.GetUserSid() is not { } userSid ||
            string.IsNullOrWhiteSpace(userSid.Value) ||
            string.Equals(userSid.Value, "S-1-5-21-ANONYMOUS", StringComparison.OrdinalIgnoreCase))
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage("Authentication with a valid subject identifier is required.")
                .SetCode("UNAUTHORIZED")
                .Build());
        }

        IReadOnlyDictionary<string, string[]>? headers = null;
        if (httpContext?.Request?.Headers is { Count: > 0 } reqHeaders)
        {
            headers = reqHeaders.ToDictionary(h => h.Key, h => h.Value.Where(v => v != null).Select(v => v!).ToArray(), StringComparer.OrdinalIgnoreCase);
        }

        int maxResponseRows = 1000;
        try
        {
            var options = ctx.Service<IOptions<GatewayOptions>>();
            if (options?.Value?.GraphQL?.MaxResponseRows is { } max && max > 0)
            {
                maxResponseRows = max;
            }
        }
        catch
        {
            // Fallback
        }

        if (Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.TryGetCurrent(out var scopeLease))
        {
            maxResponseRows = scopeLease.ClampRows(maxResponseRows);
        }

        string opId;
        lock (ctx.ContextData)
        {
            if (!ctx.ContextData.TryGetValue("AutherisOperationId", out var opIdObj) || opIdObj is not string existingOpId)
            {
                opId = Guid.NewGuid().ToString("N");
                ctx.ContextData["AutherisOperationId"] = opId;
            }
            else
            {
                opId = existingOpId;
            }
        }

        // 1. Resolve Primary Key Columns via BulkStreamKey
        var streamKey = BulkStreamKey.TryResolve(table.Metadata);
        bool keysetUnavailable = streamKey is null || streamKey.Columns.Count == 0;
        var pkCols = streamKey?.Columns ?? (IReadOnlyList<string>)Array.Empty<string>();
        var defaultDirections = streamKey?.Directions;

        GraphQLException? deferredError = null;
        if (keysetUnavailable)
        {
            deferredError = new GraphQLException(ErrorBuilder.New()
                .SetMessage("Table requires a primary key or unique index for keyset pagination.")
                .SetCode("KEYSET_PAGINATION_UNAVAILABLE")
                .Build());
        }

        // 2. Parse arguments
        int first = Math.Min(100, maxResponseRows);
        bool pageRangeViolated = false;
        if (ctx.Selection.Arguments.TryGetValue("first", out var firstArg) && firstArg?.ValueLiteral != null)
        {
            var pageNum = ReadPageNumber(firstArg.ValueLiteral, ctx);
            if (pageNum.Invalid)
            {
                pageRangeViolated = true;
            }
            else if (pageNum.Value is { } val)
            {
                if (val < 0 || val > maxResponseRows)
                {
                    pageRangeViolated = true;
                }
                else
                {
                    first = (int)val;
                }
            }
        }
        else if (ctx.ArgumentValue<int?>("first") is { } directFirst)
        {
            if (directFirst < 0 || directFirst > maxResponseRows)
            {
                pageRangeViolated = true;
            }
            else
            {
                first = directFirst;
            }
        }

        if (pageRangeViolated)
        {
            deferredError ??= new GraphQLException(ErrorBuilder.New()
                .SetMessage(GatewayPageRangeException.FixedMessage)
                .SetCode("INVALID_QUERY")
                .Build());
        }

        // Validate orderBy against keyset columns sequence / prefix (HIGH-02)
        var callerOrders = GraphQlTreeBuilder.ParseOrderByArgument(ctx.Selection, table, ctx);
        var effectiveDirections = new List<KeyColumnDirection>(pkCols.Count);
        if (callerOrders != null && callerOrders.Count > 0)
        {
            if (callerOrders.Count > pkCols.Count)
            {
                deferredError ??= new GraphQLException(ErrorBuilder.New()
                    .SetMessage("The query is invalid.")
                    .SetCode("INVALID_QUERY")
                    .Build());
            }
            else
            {
                for (int i = 0; i < callerOrders.Count; i++)
                {
                    if (i >= pkCols.Count || !string.Equals(callerOrders[i].Column, pkCols[i], StringComparison.OrdinalIgnoreCase))
                    {
                        deferredError ??= new GraphQLException(ErrorBuilder.New()
                            .SetMessage("The query is invalid.")
                            .SetCode("INVALID_QUERY")
                            .Build());
                        break;
                    }
                }
            }
        }

        for (int i = 0; i < pkCols.Count; i++)
        {
            if (callerOrders != null && i < callerOrders.Count)
            {
                effectiveDirections.Add(callerOrders[i].Descending ? KeyColumnDirection.Descending : KeyColumnDirection.Ascending);
            }
            else
            {
                var dir = defaultDirections != null && defaultDirections.Count > i
                    ? defaultDirections[i]
                    : KeyColumnDirection.Ascending;
                effectiveDirections.Add(dir);
            }
        }

        // Default Ordering based on key columns and effective directions
        var defaultOrdering = new List<TreeOrder>(pkCols.Count);
        for (int i = 0; i < pkCols.Count; i++)
        {
            bool isDesc = effectiveDirections[i] == KeyColumnDirection.Descending;
            defaultOrdering.Add(new TreeOrder(pkCols[i], isDesc));
        }

        string? after = ctx.ArgumentValue<string?>("after");

        // 3. Resolve Tenant (request tenant / validated claim; client-writable ContextData is never used) and Caller SID
        TenantId tenantId = ResolveVerifiedTenant(principal, httpContext);
        string callerSid = userSid.Value;

        // 4. Collect requested selected column names for RequestHash
        var selectedColumns = CollectSelectedNodeColumns(ctx);
        var whereFilter = GraphQlTreeBuilder.ParseWhereArgument(ctx.Selection, table, ctx);

        // Build KeysetCursorContext with effectiveDirections
        var cursorContext = KeysetCursorContextFactory.ForGraphQl(
            tenantId: tenantId.Value,
            metadata: table.Metadata,
            keyColumns: pkCols,
            callerSid: callerSid,
            filter: whereFilter,
            select: selectedColumns,
            keyDirections: effectiveDirections);

        // 5. Decode cursor and build seek predicate if 'after' is supplied
        TreeFilter? seekPredicate = null;
        if (!string.IsNullOrWhiteSpace(after))
        {
            try
            {
                var pkValues = cursorEncoder.DecodeCursor(after, table.Metadata, cursorContext);
                seekPredicate = BuildSeekPredicate(table.Metadata, pkCols, effectiveDirections, pkValues);
            }
            catch (InvalidCursorException)
            {
                deferredError ??= new GraphQLException(ErrorBuilder.New()
                    .SetMessage("The supplied cursor is invalid.")
                    .SetCode("INVALID_QUERY")
                    .Build());
            }
        }

        int effectiveLimit = (deferredError != null || keysetUnavailable) ? 0 : first;

        // 6. Build Connection Tree Node
        var queryNode = GraphQlTreeBuilder.BuildConnectionTree(
            ctx,
            table,
            schemaModel,
            effectiveLimit,
            maxResponseRows,
            seekPredicate,
            pkCols,
            defaultOrdering);

        // Pre-execution masked columns check and registration
        var maskedColumns = treeService.GetMaskedColumns(principal, queryNode, opId);
        if (maskedColumns != null)
        {
            foreach (var pk in pkCols)
            {
                if (maskedColumns.Any(m => m.Path.Count == 0 && string.Equals(m.Column, pk, StringComparison.OrdinalIgnoreCase)))
                {
                    deferredError ??= new GraphQLException(ErrorBuilder.New()
                        .SetMessage("Keyset pagination is unavailable when primary key columns are masked.")
                        .SetCode("KEYSET_PAGINATION_UNAVAILABLE")
                        .Build());
                    break;
                }
            }

            RegisterMaskedColumns(ctx, maskedColumns);
        }

        // Execute tree query
        JsonDocument doc;
        try
        {
            var observer = ctx.ContextData.TryGetValue(Autheris.GraphQL.Interceptors.SlowListsMiddleware.ContextKey, out var obsObj) && obsObj is Autheris.GraphQL.Interceptors.SlowListsAccumulator acc
                ? acc.ForRoot(ctx.ResponseName)
                : null;
            doc = await (observer != null
                ? treeService.ExecuteAsync(principal, queryNode, headers, opId, observer, ctx.RequestAborted)
                : treeService.ExecuteAsync(principal, queryNode, headers, opId, ctx.RequestAborted))
                .ConfigureAwait(false);
        }
        catch (HitLStepUpRequiredException ex)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage(HitLStepUpRequiredException.FixedMessage)
                .SetCode(HitLStepUpRequiredException.Code)
                .SetExtension("ticketId", ex.TicketId)
                .Build());
        }
        catch (Exception ex) when (ex is GatewayForbiddenException or TableNotFoundException)
        {
            // A retired, stale or deleted object answers like a denied one: no existence oracle.
            throw new GraphQLException(ErrorBuilder.New().SetMessage("Access denied.").SetCode("ACCESS_DENIED").Build());
        }
        catch (Autheris.Application.DataSources.Relations.CrossSourceRelationException ex)
        {
            // The exception text names relations, join keys and tables of both sides; the client gets the fixed text of the code.
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage(Autheris.Application.DataSources.Relations.CrossSourceRelationErrorCodes.FixedMessage(ex.ErrorCode))
                .SetCode(ex.ErrorCode)
                .Build());
        }
        catch (GatewaySecurityException ex)
        {
            // Row counts, limits and names stay in the log; the error filter replaces this text with the fixed text of the code.
            throw new GraphQLException(ErrorBuilder.New().SetMessage(GovernanceRefusedMessage).SetCode(ex.ErrorCode ?? "ACCESS_DENIED").Build());
        }
        catch (KeysetStreamingUnavailableException)
        {
            throw new GraphQLException(ErrorBuilder.New().SetMessage(KeysetUnavailableMessage).SetCode("KEYSET_PAGINATION_UNAVAILABLE").Build());
        }
        catch (GatewayThrottledException ex)
        {
            if (httpContext != null && !httpContext.Response.HasStarted)
            {
                httpContext.Response.Headers.RetryAfter = ex.RetryAfterSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage(ex.Message)
                .SetCode("TOO_MANY_REQUESTS")
                .SetExtension("retryAfterSeconds", ex.RetryAfterSeconds)
                .Build());
        }
        catch (GatewayPageRangeException)
        {
            throw new GraphQLException(ErrorBuilder.New().SetMessage(GatewayPageRangeException.FixedMessage).SetCode("INVALID_QUERY").Build());
        }
        catch (HttpRequiredArgumentMissingException)
        {
            throw new GraphQLException(ErrorBuilder.New().SetMessage("A required operation argument is missing.").SetCode(HttpEndpointErrorCodes.RequiredArgumentMissing).Build());
        }
        catch (GatewayInvalidQueryException ex)
        {
            throw new GraphQLException(ErrorBuilder.New().SetMessage(ex.Message).SetCode("INVALID_QUERY").Build());
        }
        catch (TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RequiredFilterColumnMissing))
                .SetCode(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RequiredFilterColumnMissing)
                .Build());
        }
        catch (Exception ex)
        {
            if (Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.FindProductLoad(ex) is not null)
            {
                // The error filter maps a product load failure to its stable code and fixed text.
                throw;
            }

            var classified = Autheris.Application.Common.DataAccessErrorClassifier.Classify(ex);
            if (classified == Autheris.Application.Common.DataAccessErrorKind.Timeout)
            {
                throw new GraphQLException(ErrorBuilder.New().SetMessage("The database query timed out.").SetCode("TIMEOUT").Build());
            }
            if (classified == Autheris.Application.Common.DataAccessErrorKind.Unavailable)
            {
                throw new GraphQLException(ErrorBuilder.New().SetMessage("The database is currently unavailable.").SetCode("UNAVAILABLE").Build());
            }
            throw;
        }

        if (deferredError != null)
        {
            throw deferredError;
        }

        int? totalCount = null;
        if (first > 0 && !keysetUnavailable && IsTotalCountSelected(ctx))
        {
            totalCount = await TryCountAsync(ctx, treeService, principal, queryNode, whereFilter, headers, opId).ConfigureAwait(false);
        }

        using (doc)
        {
            var root = doc.RootElement.Clone();
            var list = new List<JsonElement>();
            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in root.EnumerateArray())
                {
                    list.Add(item);
                }
            }

            bool hasNextPage = false;
            if (list.Count > first)
            {
                hasNextPage = true;
                list.RemoveAt(list.Count - 1);
            }

            // Format Edges with cursors
            var edges = new List<GraphQlEdge>(list.Count);
            foreach (var row in list)
            {
                var rowPk = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var col in pkCols)
                {
                    var canonCol = table.Metadata.GetColumn(col)?.ColumnName ?? col;
                    if (row.TryGetProperty(canonCol, out var prop) || row.TryGetProperty(col, out prop))
                    {
                        rowPk[canonCol] = ReadElementValue(prop);
                    }
                }

                var cursor = cursorEncoder.EncodeCursor(rowPk, cursorContext);
                edges.Add(new GraphQlEdge(cursor, row));
            }

            var pageInfo = new GraphQlPageInfo(
                HasNextPage: hasNextPage,
                HasPreviousPage: !string.IsNullOrWhiteSpace(after),
                StartCursor: edges.Count > 0 ? edges[0].Cursor : null,
                EndCursor: edges.Count > 0 ? edges[^1].Cursor : null);

            ctx.ContextData["AutherisRowsReturned"] = edges.Count;
            await Autheris.GraphQL.Interceptors.DatasetFactsCollector.RecordTreeRootAsync(ctx, treeService, principal, queryNode, opId, hasNextPage).ConfigureAwait(false);
            return new GraphQlConnection(edges, pageInfo, totalCount);
        }
    }

    private static bool IsTotalCountSelected(IResolverContext ctx)
    {
        foreach (var selection in ctx.Operation.GetSelectionSet(ctx.Selection).Selections)
        {
            if (selection.Field.Name == "totalCount" && selection.IsIncluded(ctx.IncludeConditionFlags))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Counts the rows matching the caller's <c>where</c> under the same access decision as the page. The count filter is the
    /// parsed <c>where</c> only (never the seek predicate), so every page reports the same total. A failed count yields null, never a
    /// wrong number; only a cancelled request is propagated.
    /// </summary>
    private static async Task<int?> TryCountAsync(
        IResolverContext ctx,
        IGovernedTreeQueryService treeService,
        ClaimsPrincipal principal,
        TreeQueryNode queryNode,
        TreeFilter? whereFilter,
        IReadOnlyDictionary<string, string[]>? headers,
        string opId)
    {
        var countNode = queryNode with { Relations = [], Where = whereFilter, OrderBy = [], Offset = 0, Limit = 0, ExecutionLimit = null };
        try
        {
            var count = await treeService.CountAsync(principal, countNode, headers, opId, ctx.RequestAborted).ConfigureAwait(false);
            return (int)Math.Clamp(count, 0L, int.MaxValue);
        }
        catch (Exception ex) when (!ctx.RequestAborted.IsCancellationRequested)
        {
            var logger = ctx.Services.GetService<Microsoft.Extensions.Logging.ILoggerFactory>()
                ?.CreateLogger("Autheris.GraphQL.Catalog.ConnectionGraphQlTypes");
            if (logger != null)
            {
                Microsoft.Extensions.Logging.LoggerExtensions.LogDebug(logger, "The total count of '{Table}' could not be determined ({ExceptionType}).", queryNode.Table.ToQualifiedName(), ex.GetType().Name);
            }

            return null;
        }
    }

    private const string MaskedColumnKeysContextKey = "AutherisMaskedColumnKeys";
    private const string GovernanceRefusedMessage = "The request was refused by data governance policy.";
    private const string KeysetUnavailableMessage = "Keyset pagination is unavailable for this table or caller.";

    private static void RegisterMaskedColumns(IResolverContext ctx, IReadOnlyList<TreeMaskedColumn>? masked)
    {
        if (masked is null || masked.Count == 0)
        {
            return;
        }

        System.Collections.Concurrent.ConcurrentDictionary<string, byte> keys;
        lock (ctx.ContextData)
        {
            if (!ctx.ContextData.TryGetValue(MaskedColumnKeysContextKey, out var existing) ||
                existing is not System.Collections.Concurrent.ConcurrentDictionary<string, byte> found)
            {
                found = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
                ctx.ContextData[MaskedColumnKeysContextKey] = found;
            }
            keys = found;
        }

        foreach (var m in masked)
        {
            keys[string.Join('/', m.Path.Prepend(ctx.ResponseName)) + "\u001f" + m.Column] = 0;
            keys[string.Join('/', new[] { ctx.ResponseName, "edges", "node" }.Concat(m.Path)) + "\u001f" + m.Column] = 0;
        }
    }

    private readonly record struct PageNumber(long? Value, bool Invalid);

    private static PageNumber ReadPageNumber(IValueNode node, IResolverContext context)
    {
        switch (node)
        {
            case NullValueNode:
                return default;
            case IntValueNode iv:
                return long.TryParse(iv.Value, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out var parsed)
                    ? new PageNumber(parsed, false)
                    : new PageNumber(iv.Value.StartsWith('-', StringComparison.Ordinal) ? long.MinValue : long.MaxValue, false);
            case VariableNode vn:
                var variables = context.Variables;
                if (variables.TryGetValue<IValueNode>(vn.Name.Value, out var literal) && literal != null)
                {
                    return literal is VariableNode ? default : ReadPageNumber(literal, context);
                }
                return default;
            default:
                return new PageNumber(null, true);
        }
    }

    private static IReadOnlyList<string> CollectSelectedNodeColumns(IResolverContext ctx)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var connectionSelectionSet = ctx.Operation.GetSelectionSet(ctx.Selection);
        foreach (var sel in connectionSelectionSet.Selections)
        {
            if (!sel.IsIncluded(ctx.IncludeConditionFlags)) continue;
            if (string.Equals(sel.Field.Name, "edges", StringComparison.Ordinal))
            {
                var edgesSet = ctx.Operation.GetSelectionSet(sel);
                foreach (var edgeSel in edgesSet.Selections)
                {
                    if (!edgeSel.IsIncluded(ctx.IncludeConditionFlags)) continue;
                    if (string.Equals(edgeSel.Field.Name, "node", StringComparison.Ordinal))
                    {
                        var nodeSet = ctx.Operation.GetSelectionSet(edgeSel);
                        foreach (var nodeField in nodeSet.Selections)
                        {
                            if (!nodeField.IsIncluded(ctx.IncludeConditionFlags)) continue;
                            var name = nodeField.Field.Name;
                            if (!name.StartsWith("__", StringComparison.Ordinal))
                            {
                                result.Add(name);
                            }
                        }
                    }
                }
            }
        }

        return result.ToList();
    }

    private static TreeFilter BuildSeekPredicate(
        TableMetadata metadata,
        IReadOnlyList<string> pkCols,
        IReadOnlyList<KeyColumnDirection>? directions,
        IReadOnlyDictionary<string, object?> pkValues)
    {
        if (pkCols.Count == 1)
        {
            var col = metadata.GetColumn(pkCols[0])?.ColumnName ?? pkCols[0];
            bool isDesc = directions != null && directions.Count > 0 && directions[0] == KeyColumnDirection.Descending;
            return new TreeComparison(col, isDesc ? TreeFilterOperator.Lt : TreeFilterOperator.Gt, pkValues[col]);
        }

        var orBranches = new List<TreeFilter>(pkCols.Count);
        for (int i = 0; i < pkCols.Count; i++)
        {
            var andTerms = new List<TreeFilter>(i + 1);
            for (int j = 0; j < i; j++)
            {
                var prevCol = metadata.GetColumn(pkCols[j])?.ColumnName ?? pkCols[j];
                andTerms.Add(new TreeComparison(prevCol, TreeFilterOperator.Eq, pkValues[prevCol]));
            }

            var currCol = metadata.GetColumn(pkCols[i])?.ColumnName ?? pkCols[i];
            bool isDesc = directions != null && directions.Count > i && directions[i] == KeyColumnDirection.Descending;
            andTerms.Add(new TreeComparison(currCol, isDesc ? TreeFilterOperator.Lt : TreeFilterOperator.Gt, pkValues[currCol]));

            orBranches.Add(andTerms.Count == 1 ? andTerms[0] : new TreeAndFilter(andTerms));
        }

        return orBranches.Count == 1 ? orBranches[0] : new TreeOrFilter(orBranches);
    }

    private static TenantId ResolveVerifiedTenant(ClaimsPrincipal principal, HttpContext? httpContext)
    {
        var claimResult = TenantClaimReader.Read(principal);
        if (claimResult.Kind == ClaimTenantKind.Invalid)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage("Access denied: The caller has an invalid tenant claim.")
                .SetCode("FORBIDDEN")
                .Build());
        }

        TenantId? claimTenant = claimResult.Kind == ClaimTenantKind.Valid ? claimResult.Tenant : (TenantId?)null;
        TenantId? requestTenant = null;

        if (httpContext?.Items.TryGetValue(SecurityPrincipalContext.ItemKey, out var secCtxObj) == true &&
            secCtxObj is SecurityPrincipalContext secCtx)
        {
            if (secCtx.ResolvedTenant is { } resolvedTenant && !string.IsNullOrWhiteSpace(resolvedTenant.Value))
            {
                requestTenant = resolvedTenant;
            }
            else if (!string.IsNullOrWhiteSpace(secCtx.TenantId.Value))
            {
                requestTenant = secCtx.TenantId;
            }
        }
        else if (httpContext?.Items.TryGetValue(SecurityPrincipalContext.TenantIdItemKey, out var tidObj) == true &&
                 tidObj is TenantId itemTenant &&
                 !string.IsNullOrWhiteSpace(itemTenant.Value))
        {
            requestTenant = itemTenant;
        }

        if (claimTenant is { } ct && requestTenant is { } rt && ct != rt)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetMessage("Access denied: Tenant claim does not match request tenant.")
                .SetCode("FORBIDDEN")
                .Build());
        }

        if ((requestTenant ?? claimTenant) is { } resolved)
        {
            return resolved;
        }

        throw new GraphQLException(ErrorBuilder.New()
            .SetMessage("Access denied: The caller has no resolvable tenant.")
            .SetCode("TENANT_UNRESOLVED")
            .Build());
    }

    private static object? ReadElementValue(JsonElement elem) => elem.ValueKind switch
    {
        JsonValueKind.Number => elem.TryGetInt64(out var l) ? l : elem.TryGetDecimal(out var d) ? d : elem.GetDouble(),
        JsonValueKind.String => elem.GetString(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null => null,
        _ => elem.GetRawText()
    };
}
