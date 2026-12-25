namespace Autheris.Tests.Common.Enforcement;

/// <summary>
/// One difference that exists today: an identifier, which channels differ in what, and the rule that recognises it. <paramref name="Source"/> names
/// the source an entry needs to occur; null: it occurs on every host.
/// </summary>
public sealed record KnownDifference(string Id, string Description, Func<Difference, bool> Matches, string? Source = null);

/// <summary>
/// The complete list of accepted differences between the channels. A difference without an entry fails, and so does an entry that no fixed case
/// shows any more: whoever unifies a rule removes its entry. Entries are never added to make a new difference pass.
/// </summary>
public static class KnownDifferences
{
    private static readonly HashSet<string> SqlText = ["websql", "trino", "mcp-sql", "async-job", "arrow", "parquet", "sql-endpoint", "cross-source"];
    private static readonly HashSet<string> Tree = ["graphql", "graphql-nested"];
    private static readonly HashSet<FactType> DatabaseTypes = [FactType.Date, FactType.Timestamp, FactType.Uuid];

    public static readonly IReadOnlyList<KnownDifference> All =
    [
        // rows
        new("typed-scope-in-postgresql", "A row scope on a date, timestamp or uuid column fails in PostgreSQL on every channel, reads and row writes",
            d => TypedScope(d) && d.Source is { Kind: SourceKind.Sql, FoldsText: false } && Fails(d)),
        new("typed-scope-in-memory", "A row scope on a date, timestamp or uuid column returns no rows where typed values are filtered in memory: plugin tables, products, change events",
            d => TypedScope(d) && d.Source.Kind != SourceKind.Http && InMemory(d) && d.Aspect == Aspect.MissingRows),
        new("key-source-scope-in-memory", "A grant scope that reads its keys from another table returns no rows on a relation across sources",
            d => d.Case.Policy.Grants.Any(g => g.Policy) && d is { Channel: "graphql-relation", Aspect: Aspect.MissingRows }),
        new("hard-policy-in-memory", "A mandatory row policy is refused where rows are not filtered by the database: plugin tables and products on all channels, HTTP tables on some, relations and change events",
            d => d.Case.Policy.Hard != HardPolicy.None && InMemory(d) && d.Aspect is Aspect.Refused or Aspect.RefusalKind),
        new("text-scope-in-memory", "A row scope on text of a SQL Server source compares exactly on relations and change events; the database ignores case and trailing spaces",
            d => InMemory(d) && d.Source.FoldsText && d.Aspect == Aspect.MissingRows && d.Case.Policy.Grants.SelectMany(g => g.Scope).Any(a => Facts.Column(a.Column).Type == FactType.Text), Source: "ms"),
        new("not-equal-spelling-in-memory", "A row scope with 'not equal' also leaves out values that differ only in case or trailing spaces where rows are filtered in memory",
            d => InMemory(d) && (d.Aspect is Aspect.MissingRows or Aspect.ExtraRows || d is { Aspect: Aspect.Cell, Subject: "n" or "total" })
                && d.Case.Policy.Grants.SelectMany(g => g.Scope).Any(a => a.Op == Op.Ne && Facts.Column(a.Column).Type == FactType.Text)),
        new("key-source-writes", "Row writes fail for a caller whose rows depend on keys of another table",
            d => (d.Case.Policy.Hard != HardPolicy.None || d.Case.Policy.Grants.Any(g => g.Policy)) && d.Channel.StartsWith("write-", StringComparison.Ordinal) && Fails(d)),
        new("sample-count", "The number of sample rows has no effect on HTTP and plugin tables",
            d => d is { Channel: "mcp-sample", Aspect: Aspect.ExtraRows, Source.Kind: SourceKind.Http or SourceKind.Plugin } && d.Case.Request.Limit is not null),
        new("page-offset", "The offset of a page has no effect on HTTP and plugin tables over OData",
            d => d is { Channel: "odata", Source.Kind: SourceKind.Http or SourceKind.Plugin, Case.Request.Offset: > 0, Aspect: Aspect.MissingRows or Aspect.ExtraRows }),

        // masks
        new("tree-mask", "GraphQL over a SQL source shows a constant or NULL instead of the configured mask",
            d => d is { Aspect: Aspect.Cell, Source.Kind: SourceKind.Sql } && Tree.Contains(d.Channel) && !LevelsDiffer(d)),
        new("cell-levels", "A column that some grants of the caller clear, mask or hide only in their rows has its strictest form in all rows, except in SQL and change events",
            d => LevelsDiffer(d) && d.Aspect == Aspect.Cell && (InMemory(d) || Tree.Contains(d.Channel))),
        new("masked-or-hidden-column", "A column that one grant masks and another hides is NULL in every row",
            d => d.Aspect == Aspect.Cell && Levels(d, d.Subject) is var levels && levels.Contains(CellLevel.Hidden) && levels.Contains(CellLevel.Masked)),
        new("hidden-cell-of-event", "A change event leaves out a cell that is hidden in its row instead of sending NULL",
            d => LevelsDiffer(d) && d is { Channel: "change-event", Aspect: Aspect.Columns }),
        new("redaction-text", "A column without a mask of its own is redacted with another text on relations, change events and GraphQL over HTTP and plugin tables",
            d => d.Aspect == Aspect.Cell && InMemory(d) && Unprotected(d) is not null && d.Detail.Contains("'[REDACTED]'", StringComparison.Ordinal)),
        new("redaction-of-other-types", "A redacted column that is not text shows the constant instead of NULL when the value came as JSON text, and a uuid column on every source that is not a database",
            d => d.Aspect == Aspect.Cell && d.Source.Kind != SourceKind.Sql && Unprotected(d) is { Type: not FactType.Text } plain && (d.Source.Kind == SourceKind.Http || plain.Type == FactType.Uuid) && d.Detail.Contains("'***'", StringComparison.Ordinal)),
        new("pseudonym", "The keyed pseudonym of the same value differs between PostgreSQL, SQL Server and the channels that mask in the gateway",
            d => d is { Aspect: Aspect.Token, Detail: EnforcementComparer.OtherPseudonym }),
        new("pseudonym-with-hidden", "The keyed pseudonym of a masked column is another one when a second grant of the caller hides the column",
            d => d is { Aspect: Aspect.Token, Detail: EnforcementComparer.OtherPseudonymWithHidden }),
        new("mcp-email", "MCP shortens an e-mail address also for a caller who may see it in clear",
            d => d is { Aspect: Aspect.Cell, Subject: "mail" } && d.Channel.StartsWith("mcp-", StringComparison.Ordinal) && d.Detail.Contains("***@", StringComparison.Ordinal)),
        new("bucket-mask-in-postgresql", "A mask that shows a number in steps fails in PostgreSQL",
            d => d.Case.Request.Table == Facts.BucketTable && d.Source is { Kind: SourceKind.Sql, FoldsText: false } && Fails(d)),

        // hidden and masked columns in the request
        new("hidden-column-in-sql", "SELECT * in SQL returns a hidden column with NULL, the other channels leave it out",
            d => d.Aspect == Aspect.Columns && SqlText.Contains(d.Channel) && d.Detail == EnforcementComparer.OnlyNull),
        new("hidden-column-in-duckdb", "A statement that runs over staged data answers a query that names a hidden column with NULL instead of refusing it",
            d => d is { Aspect: Aspect.Answered, Subject: "HiddenColumn" } && Staged(d)),
        new("masked-column-in-duckdb", "A statement that runs over staged data groups by a masked column instead of refusing it; OLAP over one source also sorts by it",
            d => d is { Aspect: Aspect.Answered, Subject: "MaskedColumn" } && Staged(d)),
        new("masked-sum-in-duckdb", "The sum of a masked column over staged data is a server error instead of a refusal",
            d => d is { Aspect: Aspect.RefusalKind, Subject: "MaskedColumn" } && Staged(d) && d.Case.Request.GroupBy is not null),
        new("scope-over-masked-column", "A server error when the row scope of one grant uses a column that another grant masks or hides",
            d => (Fails(d) || d is { Channel: "sql-endpoint", Aspect: Aspect.Refused, Subject: "AccessDenied" }) && d.Source.Kind == SourceKind.Sql
                && d.Case.Policy.Grants.SelectMany(g => g.Scope).Any(a => !EnforcementOracle.ClearInEveryGrant(d.Case.Policy, a.Column))),

        new("cell-levels-in-request", "A column cannot be used in a filter, order or group when a grant for some rows does not clear it, although a grant for all rows does",
            d => d is { Aspect: Aspect.Refused, Subject: "MaskedColumn" or "HiddenColumn" or "AccessDenied" or "InvalidRequest" } or { Aspect: Aspect.RefusalKind, Subject: "NegatedFilter" }
                && d.Case.Request.UsedColumns.Any(column => !EnforcementOracle.ClearInEveryGrant(d.Case.Policy, column))),

        // required filter column
        new("required-filter-ignored", "OData, sample rows and analytics read HTTP and plugin tables without the required filter column",
            d => d is { Aspect: Aspect.Answered, Subject: "RequiredFilter", Source.Kind: SourceKind.Http or SourceKind.Plugin }),
        new("required-filter-not-seen", "A statement over staged data is refused although it filters the required column",
            d => d is { Aspect: Aspect.Refused, Subject: "RequiredFilter" } && Staged(d)),

        new("odata-not-equal", "The OData operator ne also matches NULL, as OData defines it; the other channels follow SQL",
            d => d is { Channel: "odata", Aspect: Aspect.ExtraRows or Aspect.MissingRows or Aspect.Order } && d.Case.Request.Filter.Any(a => a.Op == Op.Ne)),

        // availability of a request on a source
        new("uuid-filter", "A filter on a uuid column fails in PostgreSQL",
            d => d.Case.Request.Filter.Any(a => a.Column == "ref") && d.Source is { Kind: SourceKind.Sql, FoldsText: false } && Fails(d)),
        new("uuid-filter-in-sql-server", "A filter on a uuid column of a table with a row policy is refused in SQL Server as an expression that is not permitted",
            d => d.Case.Request.Filter.Any(a => a.Column == "ref") && d.Source.FoldsText && (d is { Aspect: Aspect.Refused, Subject: "Other" } || (d.Aspect == Aspect.RefusalKind && d.Detail.StartsWith("Other", StringComparison.Ordinal))), Source: "ms"),
        new("text-filter-in-duckdb", "A text filter of a statement that runs over staged data compares exactly, also when SQL Server as the source ignores case and trailing spaces",
            d => Staged(d) && d.Source.FoldsText && d.Case.Request.Filter.Any(a => Facts.Column(a.Column).Type == FactType.Text) && (d.Aspect is Aspect.MissingRows or Aspect.ExtraRows || d is { Aspect: Aspect.Cell, Subject: "n" or "total" }), Source: "ms"),
        new("odata-timestamp-filter", "An OData filter on a date or timestamp column fails in PostgreSQL",
            d => d.Channel == "odata" && Fails(d) && d.Case.Request.Filter.Any(a => a.Column is "day" or "at")),
        new("graphql-product-filter", "A GraphQL filter on a data product is a server error",
            d => d is { Channel: "graphql" or "graphql-aggregate", Source.Kind: SourceKind.Product } && Fails(d) && d.Case.Request.Filter.Count > 0),
        new("export-source", "The table form of the Arrow export reads the table of that name in the default data source, whatever source is named; a product is not found",
            d => d.Channel == "arrow" && d.Source.Key != "pg" && d.Case.Request.Columns is null && d is { Aspect: Aspect.Cell, Subject: "note" } or { Aspect: Aspect.Token } or { Aspect: Aspect.Refused, Subject: "AccessDenied" or "ServerError" }
                or { Aspect: Aspect.MissingRows or Aspect.ExtraRows or Aspect.Cell, Source.FoldsText: true }),
        new("analytics-typed-filter", "The analytics endpoints refuse a filter with a date, timestamp or uuid literal, the GraphQL aggregate answers",
            d => d is { Channel: "analytics" or "metrics", Aspect: Aspect.Refused or Aspect.RefusalKind } && d.Case.Request.Filter.Any(a => DatabaseTypes.Contains(Facts.Column(a.Column).Type))),
        new("product-analytics", "The analytics endpoint refuses data products, the GraphQL aggregate answers",
            d => d is { Channel: "analytics", Source.Kind: SourceKind.Product, Aspect: Aspect.Refused or Aspect.RefusalKind }),
        new("olap-http", "OLAP does not read declarative HTTP tables",
            d => d is { Channel: "olap", Source.Kind: SourceKind.Http, Aspect: Aspect.Refused or Aspect.RefusalKind }),
    ];

    public static KnownDifference? Find(Difference difference) => All.FirstOrDefault(k => k.Matches(difference));

    /// <summary>The channel answered with a server error, where rows or another refusal were expected.</summary>
    private static bool Fails(Difference d) => d is { Aspect: Aspect.Refused, Subject: "ServerError" } || (d.Aspect == Aspect.RefusalKind && d.Detail.StartsWith("ServerError", StringComparison.Ordinal));

    /// <summary>The row policy is evaluated by .NET code and not by the database of the source.</summary>
    private static bool InMemory(Difference d) => d.Source.Kind != SourceKind.Sql || d.Channel is "graphql-relation" or "change-event";

    /// <summary>The statement of the caller runs in DuckDB over rows that were read before.</summary>
    private static bool Staged(Difference d) => d.Channel is "olap" or "cross-source" || d.Source.Kind != SourceKind.Sql;

    private static bool TypedScope(Difference d) => d.Case.Policy.Grants.SelectMany(g => g.Scope).Any(a => DatabaseTypes.Contains(Facts.Column(a.Column).Type));

    /// <summary>The column of a cell when it has no mask of its own.</summary>
    private static FactColumn? Unprotected(Difference d) => Facts.Columns.SingleOrDefault(c => c.Name == d.Subject && !c.Protected);

    /// <summary>The levels the grants give a column of the table; none for the count and the sum of a group.</summary>
    private static List<CellLevel> Levels(Difference d, string column) =>
        Facts.Columns.Any(c => c.Name == column) ? [.. d.Case.Policy.Grants.Select(g => g.Level(column)).Distinct()] : [];

    private static bool LevelsDiffer(Difference d) => Levels(d, d.Subject).Count > 1;
}
