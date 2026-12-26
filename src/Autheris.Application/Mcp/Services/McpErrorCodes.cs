namespace Autheris.Application.Mcp.Services;

using System.Collections.Frozen;
using System.Reflection;
using Autheris.Application.Analytics;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// The catalogue of error codes of MCP tool results. Every tool failure carries one of these codes (or a governed SQL code of
/// <see cref="GovernedSqlErrorCodes"/>) together with the fixed message of <see cref="FixedMessage"/>.
/// </summary>
public static class McpErrorCodes
{
    /// <summary>The caller may not use the requested data.</summary>
    public const string Forbidden = "FORBIDDEN";

    /// <summary>An argument is missing, malformed or ambiguous.</summary>
    public const string InvalidParams = "INVALID_PARAMS";

    /// <summary>The tool failed for a reason that has no more specific code.</summary>
    public const string ExecutionFailed = "EXECUTION_FAILED";

    /// <summary>A backing service is not configured or not ready.</summary>
    public const string NotAvailable = "NOT_AVAILABLE";

    /// <summary>A documentation item does not exist.</summary>
    public const string NotFound = "NOT_FOUND";

    /// <summary>The tool is unknown, disabled, hidden for the session or denied for the caller (one answer for all causes).</summary>
    public const string ToolNotAvailable = "TOOL_NOT_AVAILABLE";

    /// <summary>The dataset is unknown, invisible, inactive or cannot be classified (one answer for all causes).</summary>
    public const string DatasetNotFound = "DATASET_NOT_FOUND";

    /// <summary>The effective-access explanation could not include its complete decision trace (no partial answer is given).</summary>
    public const string ExplainTraceUnavailable = "EXPLAIN_TRACE_UNAVAILABLE";

    /// <summary>The input guardrail refused the request.</summary>
    public const string RequestBlocked = "REQUEST_BLOCKED";

    /// <summary>An unexpected failure; details stay in the server log.</summary>
    public const string InternalError = "INTERNAL_ERROR";

    /// <summary>The result exceeds the per-call token budget.</summary>
    public const string TokenBudgetExceeded = "TOKEN_BUDGET_EXCEEDED";

    /// <summary>The call ran into a time limit.</summary>
    public const string QueryTimeout = "QUERY_TIMEOUT";

    /// <summary>The scope has too many concurrent queries.</summary>
    public const string ScopeConcurrencyExceeded = "SCOPE_CONCURRENCY_EXCEEDED";

    /// <summary>An administrator tool rejected the operation.</summary>
    public const string AdminOperationRejected = "ADMIN_OPERATION_REJECTED";

    /// <summary>The filter, projection or ordering of a dataset query is invalid.</summary>
    public const string InvalidQuery = "INVALID_QUERY";

    /// <summary>A filter column that the dataset requires was not constrained.</summary>
    public const string RequiredFilterColumnMissing = "REQUIRED_FILTER_COLUMN_MISSING";
    public const string HttpRequiredArgumentMissing = "HTTP_REQUIRED_ARGUMENT_MISSING";
    public const string HttpUpstreamError = "HTTP_UPSTREAM_ERROR";
    public const string HttpPageLimitExceeded = Autheris.Domain.Exceptions.HttpEndpointErrorCodes.PageLimitExceeded;
    public const string HttpStagingLimitExceeded = Autheris.Domain.Exceptions.HttpEndpointErrorCodes.StagingLimitExceeded;

    /// <summary>The metric is unknown or not visible (one answer for both).</summary>
    public const string MetricNotFound = "METRIC_NOT_FOUND";

    /// <summary>The parameters of a semantic metric query are invalid.</summary>
    public const string InvalidMetricQuery = "INVALID_METRIC_QUERY";

    /// <summary>The resource (procedure endpoint) is unknown or not visible.</summary>
    public const string ResourceNotFound = "RESOURCE_NOT_FOUND";

    /// <summary>A procedure refused the call for a business reason.</summary>
    public const string ProcedureRejected = "PROCEDURE_REJECTED";

    /// <summary>The arguments bound to a governed procedure call are invalid.</summary>
    public const string ProcedureArgumentInvalid = "PROCEDURE_ARGUMENT_INVALID";

    /// <summary>The GraphQL document of a query_graphql call cannot be parsed (the code /graphql answers).</summary>
    public const string GraphQlParseFailed = "GRAPHQL_PARSE_FAILED";

    /// <summary>The arguments of a tool are not valid JSON.</summary>
    public const string InvalidJson = "INVALID_JSON";

    /// <summary>A documentation store operation failed.</summary>
    public const string DocError = "DOC_ERROR";

    /// <summary>A deposited document is empty.</summary>
    public const string DocEmpty = "DOC_EMPTY";

    /// <summary>A deposited document exceeds the size limit.</summary>
    public const string DocTooLarge = "DOC_TOO_LARGE";

    /// <summary>The requested targetScope is missing, empty, or not allowlisted for static query analysis.</summary>
    public const string InvalidTargetScope = "INVALID_TARGET_SCOPE";

    /// <summary>The caller is not authenticated.</summary>
    public const string Unauthorized = "UNAUTHORIZED";

    /// <summary>An aggregation column is not available to the caller (the exception class keeps this code).</summary>
    public const string AggregationColumnUnavailable = "AGGREGATION_COLUMN_UNAVAILABLE";

    /// <summary>An aggregation exceeds the row cap (the exception class keeps this code).</summary>
    public const string AggregationRowCapExceeded = "AGGREGATION_ROW_CAP_EXCEEDED";

    /// <summary>Quota or rate limit reached.</summary>
    public const string RateLimitExceeded = "RATE_LIMIT_EXCEEDED";

    /// <summary>Generic fixed message for every code without a dedicated text.</summary>
    /// <summary>The data source does not admit the MCP transport (same code and text as the HTTP surfaces).</summary>
    public const string TransportNotAllowed = Autheris.Domain.Exceptions.TransportNotAllowedException.Code;

    /// <summary>Human-in-the-loop step-up approval is required before executing an operation on restricted data.</summary>
    public const string StepUpRequired = "STEP_UP_REQUIRED";

    /// <summary>A step-up ticket cannot be issued or redeemed while the shared cluster state is unreachable (retry later).</summary>
    public const string StepUpUnavailable = Autheris.Domain.Exceptions.HitLStepUpUnavailableException.Code;

    /// <summary>The async query job is unknown, malformed or owned by another caller (one answer for all causes).</summary>
    public const string JobNotFound = "JOB_NOT_FOUND";

    /// <summary>The gateway or the caller has reached the maximum number of queued or running async jobs, or the scratch quota.</summary>
    public const string JobQueueLimitExceeded = "JOB_QUEUE_LIMIT_EXCEEDED";

    /// <summary>The change cursor is older than the retention of the source or than its maximum age.</summary>
    public const string CursorExpired = Autheris.Application.DataSources.Changes.ChangeDetectionErrorCodes.CursorExpired;

    /// <summary>The change cursor is malformed, tampered with, or issued to another caller or dataset (one answer for all causes).</summary>
    public const string CursorInvalid = Autheris.Application.DataSources.Changes.ChangeDetectionErrorCodes.CursorInvalid;

    /// <summary>The dataset's source has no change tracking for this caller, or a single change version exceeds the per-call cap.</summary>
    public const string ChangeTrackingNotSupported = Autheris.Application.DataSources.Changes.ChangeDetectionErrorCodes.ChangeTrackingNotSupported;

    /// <summary>A primary key column of the dataset is masked or hidden for the caller, so changes cannot be keyed.</summary>
    public const string PrimaryKeyNotClear = Autheris.Application.DataSources.Changes.ChangeDetectionErrorCodes.PrimaryKeyNotClear;

    internal const string DefaultMessage = "Tool execution failed.";

    /// <summary>The fixed message of a query_graphql failure whose code is the GraphQL error code (not a catalogue code).</summary>
    internal const string GraphQlErrorsMessage = "GraphQL execution returned errors.";

    // The GraphQL query simulator reads the same datasets as query_graphql and is answered alike.
    private const string SimulateQueryTool = "simulate_query";

    private static readonly FrozenSet<string> ProductLoadCodes = new[]
    {
        Autheris.Application.Products.ProductErrorCodes.Unavailable,
        Autheris.Application.Products.ProductErrorCodes.Stale,
        Autheris.Application.Products.ProductErrorCodes.LoadInProgress,
        Autheris.Application.Products.ProductErrorCodes.BaseObjectInactive,
        Autheris.Application.Products.ProductErrorCodes.LimitExceeded,
        Autheris.Application.Products.ProductErrorCodes.DefinitionChanged,
        Autheris.Application.Products.ProductErrorCodes.LoadFailed
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string> Catalogue = BuildCatalogue();

    /// <summary>Every catalogue code (MCP codes, governed SQL codes and aggregation codes).</summary>
    public static IReadOnlyCollection<string> All => Catalogue;

    /// <summary>Whether a code belongs to the catalogue (MCP codes and governed SQL codes).</summary>
    public static bool IsCatalogueCode(string? code) => code is not null && Catalogue.Contains(code);

    /// <summary>The fixed, value-free message of a code.</summary>
    public static string FixedMessage(string? code) => code switch
    {
        ToolNotAvailable => "The tool is not available.",
        DatasetNotFound => "Dataset not found or not visible.",
        ExplainTraceUnavailable => "The access explanation is temporarily unavailable.",
        RequestBlocked => "The request was blocked by the input guardrail.",
        InternalError => "An internal error occurred.",
        TokenBudgetExceeded => "The result exceeds the per-call token budget.",
        QueryTimeout => "The query timed out.",
        ScopeConcurrencyExceeded => "Too many concurrent queries for this scope. Retry later.",
        AdminOperationRejected => "The admin operation was rejected.",
        InvalidQuery => "The query parameters are invalid.",
        RequiredFilterColumnMissing => "A required filter column was not constrained by the query.",
        HttpRequiredArgumentMissing => "A required operation argument for this HTTP dataset is missing.",
        HttpUpstreamError => "The upstream HTTP API of this dataset answered with a non-success status.",
        HttpPageLimitExceeded or HttpStagingLimitExceeded => Autheris.Domain.Exceptions.HttpTableLimitExceededException.TitleOf(code!),
        MetricNotFound => "One or more requested metrics were not found in the semantic catalog.",
        InvalidMetricQuery => "The semantic metric query parameters are invalid.",
        ResourceNotFound => "Procedure endpoint not found.",
        ProcedureRejected => "The procedure rejected the request.",
        ProcedureArgumentInvalid => "The procedure arguments are invalid.",
        InvalidParams => "The request arguments are invalid.",
        InvalidTargetScope => "The requested targetScope is invalid or not in the configured allowlist.",
        NotAvailable => "The requested service is not available.",
        NotFound => "The requested item was not found.",
        Forbidden => "Access denied by data governance policy.",
        RateLimitExceeded => "Query cost quota exhausted.",
        GraphQlParseFailed => "The GraphQL document could not be parsed.",
        InvalidJson => "Arguments must be valid JSON.",
        DocError => "The documentation operation failed.",
        DocEmpty => "The document is empty.",
        DocTooLarge => "The document exceeds the size limit.",
        Unauthorized => "Authentication is required.",
        TransportNotAllowed => "Access to the data source is not allowed over this transport.",
        ExecutionFailed => DefaultMessage,
        AggregationColumnUnavailable => "An aggregation column is not available.",
        AggregationRowCapExceeded => "The aggregation exceeds the row cap.",
        StepUpRequired => "Human-in-the-loop step-up approval is required before executing this operation.",
        StepUpUnavailable => Autheris.Domain.Exceptions.HitLStepUpUnavailableException.FixedMessage,
        JobNotFound => "The job was not found.",
        JobQueueLimitExceeded => "Too many queued or running async jobs. Retry later.",
        CursorExpired => "The change cursor has expired; start again without a cursor.",
        CursorInvalid => "The change cursor is invalid for this caller and dataset.",
        ChangeTrackingNotSupported => "Change tracking is not available for this dataset and request.",
        PrimaryKeyNotClear => "A primary key column of the dataset is not visible in clear text to the caller.",
        not null when IsAggregationCode(code) => "The aggregation request was rejected.",
        not null when IsGovernedSqlCode(code) => GovernedSqlErrorCodes.FixedMessage(code),
        not null when ProductLoadCodes.Contains(code) => Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.ProductLoadTitle(code),
        _ => DefaultMessage
    };

    /// <summary>
    /// The code that answers every kind of denied or unresolvable target of a tool, so that "unknown" and "not allowed" are one
    /// answer (query_sql: the governed SQL policy code; query_metrics: the metric code; call_procedure: the resource code; dataset
    /// tools: the dataset code; every other tool: the tool code).
    /// </summary>
    public static string TargetDeniedCode(string? toolName)
    {
        if (string.Equals(toolName, McpDatasetTools.QuerySql, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(toolName, McpDatasetTools.SubmitQueryJob, StringComparison.OrdinalIgnoreCase)) return GovernedSqlErrorCodes.PolicyDenied;
        if (string.Equals(toolName, McpSemanticTools.QueryMetrics, StringComparison.OrdinalIgnoreCase)) return MetricNotFound;
        if (string.Equals(toolName, McpDatasetTools.CallProcedure, StringComparison.OrdinalIgnoreCase)) return ResourceNotFound;
        return McpDatasetTools.IsDatasetTool(toolName) || string.Equals(toolName, SimulateQueryTool, StringComparison.OrdinalIgnoreCase) ? DatasetNotFound : ToolNotAvailable;
    }

    /// <summary>A sentence for a tool description that names the error codes the caller can act on.</summary>
    public static string ErrorsSentence(params string[] codes) => " Errors (see the query guide): " + string.Join(", ", codes) + ".";

    /// <summary>The codes an agent can act on, each with a one-line action.</summary>
    public static IReadOnlyList<(string Code, string Action)> AgentActionable { get; } =
    [
        (ToolNotAvailable, "Do not retry; use one of the tools the server lists."),
        (DatasetNotFound, "Check the dataset id against the dataset catalog; do not retry with the same id."),
        (InvalidParams, "Fix the arguments and call again."),
        (GovernedSqlErrorCodes.SyntaxError, "Correct the statement at the given line and column."),
        (GovernedSqlErrorCodes.PolicyDenied, "Use only tables the dataset catalog lists for you."),
        (GovernedSqlErrorCodes.PagingTokenInvalid, "Repeat the call without 'next' to restart; a 'next' is valid only with the same sql, parameters and dataSource."),
        (GovernedSqlErrorCodes.QueryCostExceeded, "Lower the LIMIT or page with page.size, add a filter or use fewer joins; the SQL cost per statement is listed under your limits."),
        (InvalidQuery, "Fix the filter, select or orderBy and call again."),
        (RequiredFilterColumnMissing, "Add a filter on the required column."),
        (HttpRequiredArgumentMissing, "Provide the required operation argument(s) of this dataset, or filter on a column with the same name."),
        (MetricNotFound, "Use a metric name returned by the semantic catalog."),
        (TokenBudgetExceeded, "Narrow the request (fewer columns, a filter or a smaller limit)."),
        (QueryTimeout, "Narrow the request or retry later."),
        (RateLimitExceeded, "Retry after retryAfterSeconds."),
        (ScopeConcurrencyExceeded, "Retry after retryAfterSeconds."),
        (JobNotFound, "Use a jobId that submit_query_job returned to you."),
        (JobQueueLimitExceeded, "Wait for one of your jobs to finish (or cancel one), then retry after retryAfterSeconds."),
        (CursorExpired, "Call get_changes without a cursor to get a new baseline, then re-read the dataset if you need the full state."),
        (CursorInvalid, "Use the nextCursor of your own last get_changes call for the same dataset, or start without a cursor."),
        (StepUpRequired, "Have a different authorized approver approve the returned ticketId (or challengeId), then retry the exact same call passing approvalTicketId."),
        (RequestBlocked, "Rephrase the request without instructions aimed at the assistant."),
        (InternalError, "Retry later; report the problem to an operator if it persists.")
    ];

    private static readonly FrozenSet<string> GovernedSqlCodes = typeof(GovernedSqlErrorCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(f => f.IsLiteral && f.FieldType == typeof(string) && f.GetRawConstantValue() is string)
        .Select(f => (string)f.GetRawConstantValue()!)
        .ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string> AggregationCodes = typeof(AggregationErrorCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(f => f.IsLiteral && f.FieldType == typeof(string) && f.GetRawConstantValue() is string)
        .Select(f => (string)f.GetRawConstantValue()!)
        .ToFrozenSet(StringComparer.Ordinal);

    private static bool IsAggregationCode(string code) => AggregationCodes.Contains(code) && !GovernedSqlCodes.Contains(code);

    private static bool IsGovernedSqlCode(string code) => GovernedSqlCodes.Contains(code);

    /// <summary>Whether a code is one of the governed SQL codes (their mapper hints are server-generated).</summary>
    internal static bool IsGovernedSql(string? code) => code is not null && GovernedSqlCodes.Contains(code);

    private static FrozenSet<string> BuildCatalogue()
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var type in new[] { typeof(McpErrorCodes), typeof(GovernedSqlErrorCodes), typeof(AggregationErrorCodes) })
        {
            foreach (var field in type.GetFields(BindingFlags.Public | BindingFlags.Static))
            {
                if (field.IsLiteral && field.FieldType == typeof(string) && field.GetRawConstantValue() is string value)
                {
                    set.Add(value);
                }
            }
        }

        // The load failures of a data product answer on MCP with their own code (the envelope must keep it, not fall back to EXECUTION_FAILED).
        foreach (var code in ProductLoadCodes)
        {
            set.Add(code);
        }

        return set.ToFrozenSet(StringComparer.Ordinal);
    }
}
