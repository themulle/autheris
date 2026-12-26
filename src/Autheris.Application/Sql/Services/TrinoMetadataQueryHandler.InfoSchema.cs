namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Antlr4.Runtime.Tree;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>Plans a metadata statement from the engine's syntax tree and reads the rows of <c>information_schema</c>.</summary>
public static partial class TrinoMetadataQueryHandler
{
    private static readonly string[] DescribeColumns = ["Column", "Type", "Extra", "Comment"];

    private static readonly TrinoMetadataRelation SessionProperties = new(
        string.Empty, "session", TrinoMetadataSource.Fixed, [.. new[] { "Name", "Value", "Default", "Type", "Description" }.Select(static n => new TrinoMetadataColumn(n, "varchar"))]);

    private abstract record MetadataPlan;

    /// <summary>A query over one relation, or over no relation when <paramref name="Relation"/> is null.</summary>
    private sealed record SelectPlan(TrinoMetadataSelect Query, TrinoMetadataRelation? Relation, string? Catalog) : MetadataPlan;

    /// <summary>The columns of one table: <c>SHOW COLUMNS</c>, <c>DESCRIBE</c> and <c>SHOW CREATE TABLE</c>.</summary>
    private sealed record TablePlan(string? Catalog, string Schema, string Table, TrinoLikePattern? Like, bool AsStatement) : MetadataPlan
    {
        public string FullName => Catalog is null ? $"{Schema}.{Table}" : $"{Catalog}.{Schema}.{Table}";
    }

    private sealed record UsePlan(string Catalog, string Schema) : MetadataPlan;

    /// <summary>What the readers of one statement share.</summary>
    private sealed record ReadContext(
        ClaimsPrincipal User,
        ITableMetadataRepository MetadataRepository,
        GatewayOptions? GatewayOptions,
        TrinoMetadataVisibility Visibility,
        Func<CatalogTableQuery, Task<IReadOnlyList<TableMetadata>>> ReadCatalog,
        CancellationToken Ct)
    {
        public required IConsentRepository? ConsentRepository { get; init; }

        public required IConsentResolutionService? ConsentResolver { get; init; }
    }

    /// <summary>The plan of a metadata statement, or null when the statement is none. A malformed statement is none either.</summary>
    private static MetadataPlan? Plan(string rawSql, TrinoSession session, IReadOnlyDictionary<string, object?>? parameters)
    {
        if (!MayBeMetadata(rawSql, session))
        {
            return null;
        }

        if (rawSql.Length > TrinoJdbcMetadataShapes.MaxClauseLength)
        {
            return TrinoJdbcMetadataShapes.ReferencesMetadataRelation(rawSql) ? throw TrinoJdbcMetadataShapes.TooLong() : null;
        }

        var sql = GovernedSqlExecutionService.NormalizeClientParameters(rawSql, parameters, out _);
        if (TrinoStatementResolver.TryParse(sql) is not { } tree)
        {
            return null;
        }

        switch (tree.statement())
        {
            case SqlBaseParser.ShowCatalogsContext catalogs:
                return Listing(TrinoJdbcMetadataShapes.Catalogs, 0, "Catalog", Like(catalogs.pattern, catalogs.escape), null);
            case SqlBaseParser.ShowSchemasContext schemas:
                var inCatalog = schemas.identifier() is { } name ? Unquote(name) : session.Catalog;
                return Listing(TrinoJdbcMetadataShapes.Schemata, 1, "Schema", Like(schemas.pattern, schemas.escape), inCatalog);
            case SqlBaseParser.ShowTablesContext tables:
                var from = tables.qualifiedName() is { } q ? Parts(q) : [];
                RequireParts(from, 2);
                return Listing(
                    TrinoJdbcMetadataShapes.Tables, 2, "Table", Like(tables.pattern, tables.escape), from.Count == 2 ? from[0] : session.Catalog,
                    (1, from.Count > 0 ? from[^1] : session.Schema));
            case SqlBaseParser.ShowColumnsContext columns:
                return Table(Parts(columns.qualifiedName()), session, Like(columns.pattern, columns.escape), asStatement: false);
            case SqlBaseParser.ShowCreateTableContext create:
                return Table(Parts(create.qualifiedName()), session, null, asStatement: true);
            case SqlBaseParser.ShowSessionContext:
                return new SelectPlan(TrinoMetadataSelect.All(SessionProperties), SessionProperties, null);
            case SqlBaseParser.UseContext use:
                return new UsePlan(use.catalog is null ? session.Catalog ?? string.Empty : Unquote(use.catalog), Unquote(use.schema));
            case SqlBaseParser.StatementDefaultContext:
                return PlanSelect(sql, tree, session, parameters ?? new Dictionary<string, object?>());
            default:
                return null;
        }
    }

    /// <summary>False only for a query that reads a table and names no metadata schema: it is left to the pipeline without parsing it here.</summary>
    private static bool MayBeMetadata(string sql, TrinoSession session)
    {
        var start = sql.AsSpan().TrimStart();
        var isQuery = start.StartsWith("SELECT", StringComparison.OrdinalIgnoreCase) || start.StartsWith("WITH", StringComparison.OrdinalIgnoreCase);
        return !isQuery ||
            !sql.Contains("FROM", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(session.Catalog, TrinoJdbcMetadataShapes.SystemCatalog, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(session.Schema, TrinoJdbcMetadataShapes.InformationSchema, StringComparison.OrdinalIgnoreCase) ||
            TrinoJdbcMetadataShapes.ReferencesMetadataRelation(sql);
    }

    private static SelectPlan? PlanSelect(
        string sql, SqlBaseParser.SingleStatementContext tree, TrinoSession session, IReadOnlyDictionary<string, object?> parameters)
    {
        SelectStatement statement;
        try
        {
            var rewritten = TrinoStatementResolver.SessionFunctionsAsCalls(sql, tree);
            var options = new AstBuilderOptions { EnforceFunctionPolicy = false };
            statement = (SelectStatement)new SqlAstBuilder(options).BuildStatement(ReferenceEquals(rewritten, sql) ? tree : TrinoStatementResolver.Parse(rewritten));
        }
        catch (Exception ex) when (ex is not OperationCanceledException { InnerException: TimeoutException })
        {
            // outside the engine's syntax tree: the caller refuses it when it names a metadata relation, else the pipeline answers
            return null;
        }

        if (statement.Body is not QuerySpecification body)
        {
            return null;
        }

        if (body.From is null)
        {
            try
            {
                RequireNestingLimit(tree);
                return new SelectPlan(TrinoMetadataSelect.Compile(statement, null, parameters, session), null, null);
            }
            catch (NotSupportedException)
            {
                // the pipeline explains why a statement without a table is refused
                return null;
            }
        }

        if (body.From is not NamedTableSource source ||
            TrinoJdbcMetadataShapes.Resolve([.. source.Name.Parts.Select(static p => p.Value)], session) is not { } target)
        {
            return null;
        }

        RequireNestingLimit(tree);
        return new SelectPlan(TrinoMetadataSelect.Compile(statement, target.Relation, parameters, session), target.Relation, target.Catalog);
    }

    /// <summary>Levels of parentheses and NOT in a filter. The evaluation uses one stack frame per level.</summary>
    private const int MaxNestingDepth = 32;

    /// <summary>Limits the open levels of parentheses and NOT. They are counted in the parse tree, because the syntax tree drops redundant parentheses.</summary>
    private static void RequireNestingLimit(IParseTree tree)
    {
        var pending = new Stack<(IParseTree Node, int Level)>([(tree, 0)]);
        while (pending.TryPop(out var item))
        {
            var level = item.Node is SqlBaseParser.ParenthesizedExpressionContext or SqlBaseParser.LogicalNotContext ? item.Level + 1 : item.Level;
            if (level > MaxNestingDepth)
            {
                throw TrinoJdbcMetadataShapes.NotSupported();
            }

            for (var i = 0; i < item.Node.ChildCount; i++)
            {
                pending.Push((item.Node.GetChild(i), level));
            }
        }
    }

    private static SelectPlan Listing(
        TrinoMetadataRelation relation, int column, string output, TrinoLikePattern? like, string? catalog, params (int, string?)[] filters) =>
        new(TrinoMetadataSelect.Listing(relation, column, output, like, filters), relation, catalog);

    private static TablePlan Table(List<string> parts, TrinoSession session, TrinoLikePattern? like, bool asStatement)
    {
        RequireParts(parts, 3);
        var schema = parts.Count >= 2 ? parts[^2] : session.Schema;
        return new TablePlan(
            parts.Count == 3 ? parts[0] : session.Catalog,
            schema ?? throw new TrinoStatementException("MISSING_SCHEMA_NAME", "Schema must be specified when session schema is not set."),
            parts[^1],
            like,
            asStatement);
    }

    private static void RequireParts(List<string> parts, int max)
    {
        if (parts.Count > max)
        {
            throw new TrinoStatementException("SYNTAX_ERROR", "The name has too many parts.");
        }
    }

    private static List<string> Parts(SqlBaseParser.QualifiedNameContext name) => [.. name.identifier().Select(Unquote)];

    private static string Unquote(IParseTree identifier) => SqlIdentifierHelper.NormalizeIdentifier(identifier.GetText());

    private static TrinoLikePattern? Like(SqlBaseParser.StringContext? pattern, SqlBaseParser.StringContext? escape)
    {
        if (pattern is null)
        {
            return null;
        }

        var escapeText = escape is null ? null : SqlIdentifierHelper.UnquoteStringLiteral(escape.GetText());
        return escapeText is null or { Length: 1 }
            ? TrinoLikePattern.Compile(SqlIdentifierHelper.UnquoteStringLiteral(pattern.GetText()), escapeText?[0])
            : throw TrinoJdbcMetadataShapes.NotSupported();
    }

    /// <summary>The rows of a relation before the filter of the statement; its equality filters already narrow what is read.</summary>
    private static async Task<IEnumerable<object?[]>> RowsAsync(SelectPlan plan, ReadContext context)
    {
        if (plan.Relation is not { } relation)
        {
            return [[]];
        }

        switch (relation.Source)
        {
            case TrinoMetadataSource.Fixed:
                return relation.FixedRows;
            case TrinoMetadataSource.JdbcCatalogs or TrinoMetadataSource.JdbcSchemas or TrinoMetadataSource.JdbcTables or TrinoMetadataSource.JdbcColumns:
                return await JdbcRowsAsync(plan, context).ConfigureAwait(false);
        }

        if (string.Equals(plan.Catalog, TrinoJdbcMetadataShapes.SystemCatalog, StringComparison.OrdinalIgnoreCase))
        {
            return relation.Source == TrinoMetadataSource.Schemata
                ? TrinoJdbcMetadataShapes.SystemSchemas.Select(static s => new object?[] { TrinoJdbcMetadataShapes.SystemCatalog, s })
                : [];
        }

        // a schema filter is no limit for the schema listing: every visible catalog also lists information_schema
        var schemas = relation.Source == TrinoMetadataSource.Schemata ? null : plan.Query.KeysOf(relation.SchemaColumn);
        var (tables, discovered) = await LoadTablesAsync(
            context, plan.Catalog, plan.Query.KeysOf(relation.CatalogColumn), schemas, plan.Query.KeysOf(relation.TableColumn)).ConfigureAwait(false);
        return relation.Source switch
        {
            TrinoMetadataSource.Catalogs => tables.Select(static t => t.Identifier.Domain).Append(TrinoJdbcMetadataShapes.SystemCatalog)
                .Where(static c => !string.IsNullOrWhiteSpace(c)).Select(static c => new object?[] { c }),
            TrinoMetadataSource.Schemata => SchemaRows(tables),
            TrinoMetadataSource.Columns => await ColumnRowsAsync(tables, discovered, context).ConfigureAwait(false),
            _ => TableRows(relation.Source, tables, discovered)
        };
    }

    private static async Task<(List<TableMetadata> Tables, Dictionary<string, DiscoveryObject> Discovered)> LoadTablesAsync(
        ReadContext context, string? catalog, IReadOnlySet<string>? catalogs, IReadOnlySet<string>? schemas, IReadOnlySet<string>? names)
    {
        var dataSource = catalog ?? (catalogs is { Count: 1 } ? catalogs.First() : null);
        var query = new CatalogTableQuery(
            DataSource: SanitizeQueryFilter(dataSource), Schema: SanitizeQueryFilter(schemas is { Count: 1 } ? schemas.First() : null), IncludeInactive: false);
        var active = await context.ReadCatalog(query).ConfigureAwait(false);
        var (visible, discovered) = await LoadVisibleTablesAsync(
            active, context.User, context.ConsentRepository, context.GatewayOptions, context.Visibility, context.Ct).ConfigureAwait(false);
        var tables = visible
            .Where(t => (catalog is null || string.Equals(t.Identifier.Domain, catalog, StringComparison.OrdinalIgnoreCase)) &&
                        catalogs?.Contains(t.Identifier.Domain) != false &&
                        schemas?.Contains(t.Identifier.Schema) != false &&
                        names?.Contains(t.Identifier.TableName) != false)
            .OrderBy(static t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return (tables, discovered);
    }

    private static IEnumerable<object?[]> SchemaRows(List<TableMetadata> tables) =>
        tables.Select(static t => (Catalog: t.Identifier.Domain, t.Identifier.Schema))
            .Concat(tables.Select(static t => (Catalog: t.Identifier.Domain, Schema: TrinoJdbcMetadataShapes.InformationSchema)))
            .Distinct()
            .Where(static p => !string.IsNullOrWhiteSpace(p.Schema))
            .OrderBy(static p => p.Catalog, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static p => p.Schema, StringComparer.OrdinalIgnoreCase)
            .Select(static p => new object?[] { p.Catalog, p.Schema });

    /// <summary>The rows of <c>tables</c>, <c>views</c> (without the definition, which is not published) and <c>table_comments</c>.</summary>
    private static IEnumerable<object?[]> TableRows(
        TrinoMetadataSource source, List<TableMetadata> tables, Dictionary<string, DiscoveryObject> discovered)
    {
        foreach (var table in tables)
        {
            var id = table.Identifier;
            var item = discovered[VisibleKey(id.Domain, id.Schema, id.TableName)];
            var isView = IsView(table, item);
            switch (source)
            {
                case TrinoMetadataSource.Tables:
                    yield return [id.Domain, id.Schema, id.TableName, isView ? "VIEW" : "BASE TABLE", item.Description];
                    break;
                case TrinoMetadataSource.TableComments:
                    yield return [id.Domain, id.Schema, id.TableName, item.Description];
                    break;
                case TrinoMetadataSource.Views when isView:
                    yield return [id.Domain, id.Schema, id.TableName, null];
                    break;
            }
        }
    }

    // the same helper as the visibility engine; never a schema string alone.
    private static bool IsView(TableMetadata table, DiscoveryObject item) =>
        item.Kind is DiscoveryObjectKind.View or DiscoveryObjectKind.MetricView or DiscoveryObjectKind.SemanticModel ||
        table.Table.ObjectKind == DiscoveryObjectKind.MetricView ||
        Autheris.Application.Catalog.Semantic.SemanticVirtualTables.IsVirtualTable(table);

    /// <summary>
    /// The readable columns of the tables. Deny columns are hidden for every subject the data path evaluates (user SID, group SIDs and
    /// roles), not only for consents issued directly to the user. The subject set is gathered exactly like CatalogVisibility does and
    /// loaded in one batch call for all tables (no per-table query).
    /// </summary>
    private static async Task<List<object?[]>> ColumnRowsAsync(
        List<TableMetadata> tables, Dictionary<string, DiscoveryObject> discovered, ReadContext context)
    {
        var rows = new List<object?[]>();
        if (tables.Count == 0)
        {
            return rows;
        }

        var visibility = context.Visibility;
        var subjects = await LoadColumnSubjectsAsync(context.User, context.ConsentRepository, visibility.GrantLimits, context.Ct).ConfigureAwait(false);
        var decisions = await TryDecideManyAsync(visibility.DecisionPoint, context.User, tables, context.Ct).ConfigureAwait(false);
        var resolver = context.ConsentResolver ?? new ConsentResolutionService(individualGrantLimits: visibility.GrantLimits);
        var callerScopes = CatalogColumnAccessResolver.ForResolver(TokenAccessScope.GetScopeSet(context.User.Claims));
        for (var i = 0; decisions is not null && i < tables.Count; i++)
        {
            var table = tables[i];
            var id = table.Identifier;
            if (decisions[i] is not { IsAllowed: true } decision ||
                !discovered.TryGetValue(VisibleKey(id.Domain, id.Schema, id.TableName), out var item))
            {
                continue;
            }

            var visible = DiscoveryColumnVisibility.VisibleColumns(item)
                .GroupBy(static c => c.Name, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(static g => g.Key, static g => g.First(), StringComparer.OrdinalIgnoreCase);
            var denied = subjects is null ? null : ResolveDeniedColumns(table, subjects, resolver, callerScopes);
            var position = 1L;
            foreach (var column in table.Columns)
            {
                var hidden = denied is not null
                    ? denied.Contains(column.ColumnName)
                    : table.Table.ObjectKind == DiscoveryObjectKind.MetricView && (column.DiscoveryHidden || column.Role != MetricViewColumnRole.Dimension);
                if (hidden || !visible.TryGetValue(column.ColumnName, out var shown) ||
                    decision.GetEffectiveColumnAccess(column.ColumnName, table) == ColumnAccessLevel.Deny)
                {
                    continue;
                }

                var type = TrinoJdbcMetadataShapes.TrinoType(string.IsNullOrWhiteSpace(column.DataType) ? "varchar" : column.DataType).Name;
                rows.Add([id.Domain, id.Schema, id.TableName, column.ColumnName, position++, null, "YES", type, shown.Description, null, shown.Description]);
            }
        }

        return rows;
    }

    /// <summary>
    /// The readable columns of one table as (name, type, comment). A missing table, a hidden table and a table without a readable column
    /// give the same error, so the answer does not tell them apart.
    /// </summary>
    private static async Task<List<(string Name, string Type, string Comment)>> DescribeAsync(TablePlan plan, ReadContext context)
    {
        if (TrinoJdbcMetadataShapes.Resolve([plan.Schema, plan.Table], new TrinoSession(plan.Catalog)) is { } metadata)
        {
            return [.. metadata.Relation.Columns.Where(static c => !c.Hidden).Select(static c => (c.Name, c.Type, string.Empty))];
        }

        var (tables, discovered) = await LoadTablesAsync(context, plan.Catalog, null, Only(plan.Schema), Only(plan.Table)).ConfigureAwait(false);
        var rows = await ColumnRowsAsync(tables, discovered, context).ConfigureAwait(false);
        var catalogs = rows.Select(static r => (string)r[0]!).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        if (catalogs == 0)
        {
            throw TrinoStatementException.TableNotFound(plan.FullName);
        }

        if (catalogs > 1)
        {
            throw new TrinoStatementException("MISSING_CATALOG_NAME", "Catalog must be specified when session catalog is not set.");
        }

        if (plan.AsStatement && IsView(tables[0], discovered[VisibleKey(tables[0].Identifier.Domain, tables[0].Identifier.Schema, tables[0].Identifier.TableName)]))
        {
            throw new TrinoStatementException("NOT_SUPPORTED", $"Relation '{plan.FullName}' is a view, not a table.");
        }

        return [.. rows.Select(static r => ((string)r[3]!, (string)r[7]!, (string?)r[8] ?? string.Empty))];

        static HashSet<string> Only(string value) => new([value], StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>The <c>CREATE TABLE</c> text of the columns the caller may read; it says nothing about keys, storage or left out columns.</summary>
    private static string CreateTableText(TablePlan plan, List<(string Name, string Type, string Comment)> columns)
    {
        var text = new StringBuilder("CREATE TABLE ")
            .AppendJoin('.', new[] { plan.Catalog, plan.Schema, plan.Table }.OfType<string>().Select(Identifier))
            .Append(" (\n")
            .AppendJoin(",\n", columns.Select(static c => $"   {Identifier(c.Name)} {c.Type}"));
        return text.Append("\n)").ToString();

        static string Identifier(string name) =>
            name.Length > 0 && !char.IsAsciiDigit(name[0]) && name.All(static c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '_')
                ? name
                : "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    /// <summary>Refuses a schema that does not exist or that the caller cannot see, with the same error.</summary>
    private static async Task EnsureSchemaVisibleAsync(UsePlan plan, ReadContext context)
    {
        var listing = Listing(TrinoJdbcMetadataShapes.Schemata, 1, "Schema", null, plan.Catalog, (1, plan.Schema));
        if (listing.Query.Apply(await RowsAsync(listing, context).ConfigureAwait(false), null).Count == 0)
        {
            throw TrinoStatementException.SchemaNotFound($"{plan.Catalog}.{plan.Schema}");
        }
    }
}
