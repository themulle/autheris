using System.ComponentModel.DataAnnotations;

namespace Autheris.Domain.Options;

public sealed class GraphQLOptions
{
    /// <summary>HTTP route path where the GraphQL endpoint is mapped.</summary>
    public string EndpointPath { get; init; } = "/graphql";

    [Range(1, 25)] public int MaxAllowedExecutionDepth { get; init; } = 6;
    [Range(100, 10000)] public int MaxAllowedComplexity { get; init; } = 500;

    /// <summary>Enables GraphQL schema introspection queries (prohibited outside Development without explicit opt-in).</summary>
    public bool EnableIntrospection { get; init; }

    /// <summary>When true, rejects ad-hoc GraphQL queries and only executes trusted persisted documents.</summary>
    public bool PersistedQueriesOnly { get; init; }

    /// <summary>
    /// Directory containing the trusted GraphQL documents (*.graphql / *.gql) that are allowed
    /// when PersistedQueriesOnly is true. Required when PersistedQueriesOnly is enabled (fail-fast at startup).
    /// </summary>
    public string TrustedDocumentsDirectory { get; init; } = string.Empty;

    /// <summary>Enables the Banana Cake Pop GraphQL IDE endpoint.</summary>
    public bool EnableBananaCakePop { get; init; }

    /// <summary>HTTP route path where Banana Cake Pop is served when enabled.</summary>
    public string BananaCakePopPath { get; init; } = "/ui/bcp";
    [Range(100, 100000)] public int MaxResponseRows { get; init; } = 5000;
    [Range(1048576, 104857600)] public long MaxResponseBytes { get; init; } = 10485760;
    // SEC M-13: Hard upper bound for root fields/aliases per GraphQL operation (alias amplification).
    [Range(1, 200)] public int MaxRootFieldsPerOperation { get; init; } = 10;
    /// <summary>
    /// SEC M-14 (GAP-B): Interval in seconds after which open WebSocket subscriptions re-check whether the
    /// caller's token was revoked (ITokenRevocationService). Revoked sessions are closed.
    /// </summary>
    [Range(5, 3600)] public int SubscriptionRevalidationSeconds { get; init; } = 60;

    /// <summary>
    /// R-GQL-12: interval in which the GraphQL catalog schema checks the catalog for changes and rebuilds itself
    /// (also after the governance database was unreachable at startup). 0 disables the periodic check only; committed
    /// catalog changes still start a check (<c>SchemaPartitioning=NoCatalogTables</c> switches the catalog schema off).
    /// </summary>
    [Range(0, 3600)] public int CatalogSchemaRefreshSeconds { get; init; } = 60;

    /// <summary>GQL-4: maximum number of open CDC subscriptions per subject (SID).</summary>
    [Range(1, 1000)] public int MaxSubscriptionsPerSubject { get; init; } = 10;

    /// <summary>GQL-10: maximum number of open CDC subscriptions in the cluster.</summary>
    [Range(1, 100000)] public int MaxSubscriptions { get; init; } = 500;
    [Range(100, 1000000)] public int MaxAggregateRowBudget { get; init; } = 50000;
    [Range(0, 10000)] public int MaxAllowedOffset { get; init; } = 10000;
    public List<string> TrustedOrigins { get; init; } = [];

    /// <summary>
    /// Scopes whose tokens may only use catalog table root fields of the GraphQL endpoint: <c>&lt;table&gt;</c>,
    /// <c>&lt;table&gt;_aggregate</c> and <c>&lt;table&gt;Connection</c>, plus <c>__typename</c>. Any other known root
    /// field (the legacy <c>table(...)</c> root, catalog, consent and compliance roots, <c>__schema</c>/<c>__type</c>,
    /// federation roots) and every mutation or subscription operation (WebSocket included) is rejected before validation
    /// with <c>ROOT_FIELD_NOT_ALLOWED</c> and HTTP 403. For WebSQL (<c>POST /api/v1/sql</c> and MCP <c>query_sql</c>),
    /// listed scopes are restricted to fixed statements without a structured <c>view</c> (rejected before composition
    /// with <c>SQL_VIEW_NOT_ALLOWED</c> and HTTP 403). A scope entry matches by bare name, case-insensitively
    /// (<c>Agent.Read</c> equals <c>api://app/agent.read</c>); a token carrying any listed scope is restricted.
    /// REST, OData and plain WebSQL statements without <c>view</c> are unaffected. Entries must be single scope names
    /// without whitespace. Empty (default) = off.
    /// </summary>
    public List<string> TableRootsOnlyScopes { get; init; } = [];

    /// <summary>#112: typed aggregate fields (<c>Gateway:GraphQL:Aggregation</c>).</summary>
    public GraphQLAggregationOptions Aggregation { get; init; } = new();

    /// <summary>Issue #279: GraphQL subscription switch (<c>Gateway:GraphQL:Subscriptions</c>).</summary>
    public GraphQLSubscriptionOptions Subscriptions { get; init; } = new();

    /// <summary>Issue #281: runtime-managed, app-scoped trusted documents (<c>Gateway:GraphQL:AppScopedTrustedDocuments</c>).</summary>
    public AppScopedTrustedDocumentsOptions AppScopedTrustedDocuments { get; init; } = new();

    /// <summary>Issue #443: Slow-list reporting in GraphQL response extensions (<c>Gateway:GraphQL:SlowLists</c>).</summary>
    public GraphQLSlowListReportOptions SlowLists { get; init; } = new();

    /// <summary>
    /// Issue #254: which catalog tables the GraphQL schema contains. <c>None</c>: all visible tables. <c>ByConsentScope</c> and
    /// <c>ByPermissionTier</c>: the tables of <c>PartitionAllowedDomains</c> (and <c>PartitionAllowedConsentScopes</c>).
    /// <c>NoCatalogTables</c> (issue #1872): the catalog part of the schema is switched off for deployments that do not use
    /// GraphQL; no catalog read and no catalog schema build at startup, on a catalog change or by the refresh timer, and no
    /// table or procedure root fields. The GraphQL endpoint stays mapped with its static root fields only; a query for a
    /// catalog table fails validation because the field does not exist. Read once at startup. The declared table relations of
    /// the catalog tools (search join relations, describe_dataset relations) do not depend on this setting (issue #1902).
    /// </summary>
    public GraphQlSchemaPartitioningMode SchemaPartitioning { get; init; } = GraphQlSchemaPartitioningMode.None;

    /// <summary>Domains permitted in partitioned GraphQL schemas when <see cref="SchemaPartitioning"/> is active.</summary>
    public List<string> PartitionAllowedDomains { get; init; } = [];

    /// <summary>Consent scopes permitted in partitioned GraphQL schemas when <see cref="SchemaPartitioning"/> is active.</summary>
    public List<string> PartitionAllowedConsentScopes { get; init; } = [];
}

/// <summary>Issue #279: switch for the GraphQL subscription root type and its in-memory provider.</summary>
public sealed class GraphQLSubscriptionOptions
{
    /// <summary>Default false; when false the schema exposes no Subscription type (read once at startup).</summary>
    public bool Enabled { get; init; } = false;
}

public enum GraphQlSchemaPartitioningMode
{
    None = 0,
    ByConsentScope = 1,
    ByPermissionTier = 2,
    NoCatalogTables = 3
}

/// <summary>Issue #443: options for slow-list reporting in GraphQL response extensions (<c>Gateway:GraphQL:SlowLists</c>).</summary>
public sealed class GraphQLSlowListReportOptions
{
    /// <summary>Enables slow-list diagnostic reporting in GraphQL response extensions.</summary>
    public bool Enabled { get; init; } = false;
    [Range(50, 600000)] public int ThresholdMs { get; init; } = 1000;
    [Range(1, 5)] public int MaxEntries { get; init; } = 3;
}

/// <summary>#112: bounds of the typed GraphQL aggregation surface.</summary>
public sealed class GraphQLAggregationOptions
{
    public const int MinFieldsPerOperation = 1;
    public const int DefaultMaxFieldsPerOperation = 3;
    public const int MaxFieldsPerOperationUpperBound = 10;

    /// <summary>
    /// Upper bound for aliased <c>T_aggregate</c> and <c>queryMetrics</c>fields in one operation. Out of range (1..10) is a
    /// start-up failure, never clamped.
    /// </summary>
    public int MaxFieldsPerOperation { get; init; } = DefaultMaxFieldsPerOperation;
}

/// <summary>
/// F-PERF-12: Incremental Delivery Options (@defer &amp; @stream).
/// Governs multipart streaming chunk delivery and connection resource bounds.
/// </summary>
public sealed class IncrementalDeliveryOptions
{
    /// <summary>Maximum execution time in milliseconds for deferred GraphQL fragments.</summary>
    public int MaxDeferredExecutionTimeMs { get; init; } = 30000;

    /// <summary>Maximum concurrent incremental delivery streams permitted per client.</summary>
    public int MaxConcurrentStreamsPerClient { get; init; } = 10;

    /// <summary>Maximum number of incremental chunks emitted per GraphQL response stream.</summary>
    public int MaxIncrementalChunks { get; init; } = 100;
}

/// <summary>Golden query catalog and MCP discovery options (<c>Gateway:GoldenQueries</c>).</summary>
public sealed class GoldenQueryOptions
{
    /// <summary>Maximum number of golden query matches returned per MCP search request.</summary>
    public int MaxResultsPerRequest { get; init; } = 20;

    /// <summary>Seeded golden query definitions registered at startup.</summary>
    public List<GoldenQueryDefinition> InitialQueries { get; init; } = [];
}

public sealed record GoldenQueryDefinition(
    string Id,
    string Domain,
    string TableName,
    string Title,
    string Description,
    string QueryText,
    string? VariablesJson = null,
    List<string>? Tags = null
);
