namespace Autheris.Application.Sql.Errors;

using System.Diagnostics.Metrics;
using System.Security;
using Antlr4.Runtime;
using Antlr4.Runtime.Misc;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Exceptions;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;

/// <summary>
/// The result of <see cref="SqlCompilerErrorMapper.TryMap"/>: HTTP status, stable code and the fixed client message. <c>Limit</c> is
/// the <see cref="SqlLimitKind"/> name of a limit error and never a count.
/// </summary>
public readonly record struct SqlErrorMapping(int Status, string Code, string Title, string? Limit = null, int? Line = null, int? Column = null, string? Hint = null, SqlErrorSubject? Subject = null, string? Reason = null);

/// <summary>
/// The sanitized name a rejection may echo: <c>Kind</c> is the response extension key (<c>function</c>, <c>construct</c> or
/// <c>columnName</c>). The name is either a catalogued construct label or a value that passed <see cref="PublicSqlName.TryCreate"/>.
/// </summary>
public readonly record struct SqlErrorSubject(string Kind, string Name)
{
    public const string Function = "function";
    public const string Construct = "construct";
    public const string ColumnName = "columnName";
}

/// <summary>
/// WP-X0a (plan section 28.4.3): the one mapping of compiler and execution errors to a status, a stable code
/// and a fixed message, shared by every surface that returns or persists an error of a governed entry point (WebSQL, the global
/// handler, Arrow Flight, MCP, async statements, async jobs). The message is always <see cref="GovernedSqlErrorCodes.FixedMessage"/>:
/// never <c>Exception.Message</c>, driver text, values, object names or counts. Precedence is the row order of the plan table; a
/// security exception is never downgraded to a 4xx data code.
/// </summary>
public static class SqlCompilerErrorMapper
{
    /// <summary>Depth of the inner-exception walk (<c>GovernedSqlRewriter</c> wraps engine exceptions).</summary>
    private const int MaxDepth = 8;

    private static readonly Counter<long> InvariantFailures = GatewayDiagnostics.Meter.CreateCounter<long>(
        "autheris_sql_compiler_invariant_failures_total",
        description: "Gateway defects of the governed SQL compiler that failed closed (SQL_COMPILER_INVARIANT, DML_CHECKED_EXECUTION_REQUIRED).");

    /// <summary>The first <see cref="Autheris.Application.Products.ProductLoadException"/> of the exception chain, or null; one probe for every channel adapter.</summary>
    public static Autheris.Application.Products.ProductLoadException? FindProductLoad(Exception? exception)
    {
        for (var (current, depth) = (exception, 0); current is not null && depth < MaxDepth; current = current.InnerException, depth++)
        {
            if (current is Autheris.Application.Products.ProductLoadException found)
            {
                return found;
            }
        }

        return null;
    }

    /// <summary>Maps an exception (or an exception in its inner chain) to the stable error; false when it is not a governed SQL error.</summary>
    public static bool TryMap(Exception? exception, out SqlErrorMapping mapping)
    {
        bool mapped = TryMapCore(exception, out mapping);
        if (mapped && TrinoSqlEngine.CompilerHooks.IsDisabled(TrinoSqlEngine.SecurityControl.ErrorMapperFixedMessage))
        {
            mapping = mapping with { Title = exception!.Message };
        }
        return mapped;
    }

    private static bool TryMapCore(Exception? exception, out SqlErrorMapping mapping)
    {
        if (exception is null)
        {
            mapping = default;
            return false;
        }

        // Row order of the plan table: the first rule that matches any exception of the chain wins.
        foreach (var rule in Rules)
        {
            for (var (current, depth) = (exception, 0); current is not null && depth < MaxDepth; current = current.InnerException, depth++)
            {
                if (rule(current) is { } found)
                {
                    if (found.Code == GovernedSqlErrorCodes.SyntaxError)
                    {
                        for (var (c, d) = (exception, 0); c is not null && d < MaxDepth; c = c.InnerException, d++)
                        {
                            if (c is SqlSyntaxErrorException syn)
                            {
                                found = found with { Line = syn.Line, Column = syn.Column };
                                break;
                            }
                        }

                        if (found.Line is null && SqlFailureClassifier.ExtractErrorLocation(exception) is { } extLoc)
                        {
                            found = found with { Line = extLoc.LineNumber, Column = extLoc.ColumnNumber };
                        }
                    }
                    mapping = found;
                    return true;
                }
            }
        }

        // Timeout and unavailable are classified before the sanitizer can turn them into a generic error.
        switch (DataAccessErrorClassifier.Classify(exception))
        {
            case DataAccessErrorKind.Timeout:
                mapping = Of(504, GovernedSqlErrorCodes.Timeout);
                return true;
            case DataAccessErrorKind.Unavailable:
                mapping = Of(503, GovernedSqlErrorCodes.SourceUnavailable);
                return true;
            case DataAccessErrorKind.SourceSchemaMismatch:
                mapping = new SqlErrorMapping(502, SourceDriftErrors.SchemaMismatchCode, SourceDriftErrors.SchemaMismatchMessage, null);
                return true;
            case DataAccessErrorKind.SourcePermissionDenied:
                mapping = new SqlErrorMapping(502, SourceDriftErrors.PermissionDeniedCode, SourceDriftErrors.PermissionDeniedMessage, null);
                return true;
            case DataAccessErrorKind.StatementRejected:
                mapping = Of(400, GovernedSqlErrorCodes.StatementRejected);
                return true;
            default:
                mapping = default;
                return false;
        }
    }

    /// <summary>The fixed message of the mapped error, or <paramref name="fallback"/> when the exception is not a governed SQL error.</summary>
    public static string FixedMessageOrDefault(Exception? exception, string fallback) =>
        TryMap(exception, out var mapping) ? mapping.Title : fallback;

    /// <summary>Counts a gateway defect (<c>SQL_COMPILER_INVARIANT</c>, <c>DML_CHECKED_EXECUTION_REQUIRED</c>) once per answered request.</summary>
    public static void RecordOutcome(in SqlErrorMapping mapping)
    {
        if (mapping.Code is GovernedSqlErrorCodes.CompilerInvariant or GovernedSqlErrorCodes.CheckedExecutionRequired)
        {
            InvariantFailures.Add(1);
        }
    }

    /// <summary>An overflow raised inside a database driver while it converted a numeric value (outside what the reader can return).</summary>
    private static bool IsDriverNumericOverflow(Exception e)
    {
        if (e is not OverflowException)
        {
            return false;
        }

        foreach (var frame in new System.Diagnostics.StackTrace(e).GetFrames())
        {
            if (frame.GetMethod()?.DeclaringType?.Namespace is { } ns
                && (ns.StartsWith("Oracle", StringComparison.Ordinal) || ns.StartsWith("Npgsql", StringComparison.Ordinal)))
            {
                return true;
            }
        }

        return false;
    }

    private static SqlErrorMapping Of(int status, string code, string? limit = null) =>
        new(status, code, GovernedSqlErrorCodes.FixedMessage(code), limit);

    private static readonly Func<Exception, SqlErrorMapping?>[] Rules =
    [
        // A product load failure precedes every other row: its inner exception belongs to the definer and must never decide the caller's answer.
        e => e is Autheris.Application.Products.ProductLoadException ple ? MapProductLoad(ple.Code) : null,
        e => e is SqlCostExceededException ? Of(400, GovernedSqlErrorCodes.QueryCostExceeded) : null,
        e => e is Autheris.Application.Policy.WriteGrants.WriteBudgetExhaustedException
            or Autheris.Application.Sql.WebSqlPolicyException { Code: GovernedSqlErrorCodes.WriteBudgetExhausted }
            ? Of(429, GovernedSqlErrorCodes.WriteBudgetExhausted)
            : null,
        e => e is Autheris.Application.Sql.WebSqlPolicyException { Code: GovernedSqlErrorCodes.DmlWriteConnectionMissing }
            ? Of(403, GovernedSqlErrorCodes.DmlWriteConnectionMissing)
            : null,
        e => e is Autheris.Application.Sql.WebSqlPolicyException { Code: GovernedSqlErrorCodes.DmlNotSupportedForSource }
            ? Of(403, GovernedSqlErrorCodes.DmlNotSupportedForSource)
            : null,
        e => e is SqlQuotaExhaustedException ? Of(429, GovernedSqlErrorCodes.RateLimitExceeded) : null,
        e => e is SqlQuotaUnavailableException ? Of(503, GovernedSqlErrorCodes.ServiceUnavailable) : null,
        e => e is SqlPagingUnsupportedException ? Of(400, GovernedSqlErrorCodes.PagingUnsupported) : null,
        e => e is SqlPagingTokenInvalidException ? Of(400, GovernedSqlErrorCodes.PagingTokenInvalid) : null,
        e => e is SqlNumericNotRepresentableException || IsDriverNumericOverflow(e) ? Of(422, GovernedSqlErrorCodes.NumericNotRepresentable) : null,
        // Issue #447: a transport denial keeps its own code and the fixed text (no source name); the row precedes every
        // SecurityException row, which would otherwise turn it into SQL_POLICY_DENIED / SQL_POLICY_VIOLATION and hide the cause.
        e => e is TransportNotAllowedException
            ? new SqlErrorMapping(403, TransportNotAllowedException.Code, "Access to the data source is not allowed over this transport.")
            : null,
        e => e is HitLStepUpRequiredException
            ? new SqlErrorMapping(403, HitLStepUpRequiredException.Code, HitLStepUpRequiredException.FixedMessage)
            : null,
        e => e is HitLStepUpUnavailableException
            ? new SqlErrorMapping(503, HitLStepUpUnavailableException.Code, HitLStepUpUnavailableException.FixedMessage)
            : null,
        // A parser time budget overrun and parser-slot exhaustion are ParseCanceledExceptions with a TimeoutException cause (FastSqlEngine):
        // a limit, not a syntax error. This row precedes the syntax row, which would otherwise match first.
        e => e is ParseCanceledException { InnerException: TimeoutException } ? Of(422, GovernedSqlErrorCodes.LimitExceeded, nameof(SqlLimitKind.CompileTime)) : null,
        // #296: matched by type only, before the generic syntax row. Any other ParseCanceledException stays a syntax error.
        e => e is LiteralTokenRejectedException ? Of(400, GovernedSqlErrorCodes.LiteralNotPermitted) : null,
        e => e switch
        {
            SqlSyntaxErrorException { Rejection: not SqlSyntaxRejection.Syntax } syn => new SqlErrorMapping(
                400,
                GovernedSqlErrorCodes.CommentNotPermitted,
                GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.CommentNotPermitted),
                Line: syn.Line,
                Column: syn.Column,
                Hint: syn.Rejection == SqlSyntaxRejection.NestedComment ? NestedCommentHint : StrictCommentHint),
            SqlSyntaxErrorException syn => new SqlErrorMapping(400, GovernedSqlErrorCodes.SyntaxError, GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.SyntaxError), Line: syn.Line, Column: syn.Column, Hint: SyntaxHint(syn.Hint)),
            ParseCanceledException or RecognitionException => Of(400, GovernedSqlErrorCodes.SyntaxError),
            _ => null
        },
        // #310: a caller mistake (an aggregate over a type it does not accept), not a policy refusal.
        e => e is AggregateTypeInvalidException ? Of(400, GovernedSqlErrorCodes.AggregationInvalidFunctionForType) : null,
        e => e is MissingClientParameterException ? Of(400, GovernedSqlErrorCodes.ParameterMissing) : null,
        // a caller mistake with a list parameter. The code is stable, the message fixed, no count or name. The row precedes
        // the generic SecurityException row (403), which a wrapped list error must never reach.
        e => e is ClientListException list ? Of(400, list.Code) : null,
        // 130 (A-10): a refused time zone conversion has its own stable code per cause. SqlTimeZoneException is not a SecurityException,
        // and this row precedes the generic 403 row, so a wrapped one never becomes a policy violation. The message is the fixed one of the code.
        e => e is SqlTimeZoneException zone ? MapTimeZone(zone) : null,
        // Phase 5 L3: a user error (a reserved identifier), not a gateway defect: no invariant metric.
        e => e is ReservedIdentifierException ? Of(400, GovernedSqlErrorCodes.ReservedIdentifier) : null,
        // A function refused by the client statement gate. The row precedes the generic SecurityException row (the type derives from it).
        // The name is echoed only when it passes the one sanitizer; otherwise the body carries neither name nor hint.
        e => e is FunctionNotPermittedException fn ? MapFunctionNotPermitted(fn) : null,
        e => e switch
        {
            SqlCompileNotSupportedException { Reason: SqlCompileNotSupportedReason.Construct } nse => MapConstruct(nse.PublicConstruct, nse.Line, nse.Column),
            AstBuildException abe => MapConstruct(abe.PublicConstruct, abe.Line, abe.Column),
            _ => null
        },
        e => e is SqlCompileNotSupportedException { Reason: SqlCompileNotSupportedReason.StatementClass } ? Of(403, GovernedSqlErrorCodes.StatementNotPermitted) : null,
        e => e is SqlCompileNotSupportedException { Reason: SqlCompileNotSupportedReason.Dialect } ? Of(501, GovernedSqlErrorCodes.DialectNotSupported) : null,
        e => e switch
        {
            SqlLimitExceededException limit => Of(422, GovernedSqlErrorCodes.LimitExceeded, limit.Kind.ToString()),
            OperationCanceledException { InnerException: TimeoutException } => Of(422, GovernedSqlErrorCodes.LimitExceeded, nameof(SqlLimitKind.CompileTime)),
            _ => null
        },
        e => e is UnfilteredDmlException ? Of(403, GovernedSqlErrorCodes.UnfilteredDml) : null,
        // one code for every "table not usable" cause, so a response never tells whether a table exists.
        e => e is PolicyParseException or PolicyConflictException or WebSqlTableDeniedException ? PolicyDenied() : null,
        // Gateway defects fail closed. They precede the generic SecurityException row because they derive from it.
        e => e is SecurityCoverageException or EmittedSqlInvariantViolationException or SqlCompileConfigurationException
            or Autheris.Application.Sql.WebSqlPolicyException { Code: GovernedSqlErrorCodes.CompilerInvariant }
            ? Of(500, GovernedSqlErrorCodes.CompilerInvariant)
            : null,
        // #321: the AST-level degree check of a set operation (fixed message, no column text); a caller mistake like a syntax error.
        e => e is SetOperationDegreeMismatchException ? Of(400, GovernedSqlErrorCodes.SyntaxError) : null,
        e => e is MaskedAggregationException masked ? Of(403, GovernedSqlErrorCodes.AggregationOnMaskedColumn) with { Hint = masked.Hint } : null,
        e => e is MaskedColumnPredicateException or FilterOnMaskedColumnException or WebSqlPolicyException { Code: GovernedSqlErrorCodes.FilterOnMaskedColumn }
            || (e is SecurityException sec && sec.Data.Contains(GovernedSqlErrorCodes.FilterOnMaskedColumn))
            ? Of(403, GovernedSqlErrorCodes.FilterOnMaskedColumn)
            : null,
        e => e is WebSqlPolicyException { Code: GovernedSqlErrorCodes.MethodNotAllowed } ? Of(405, GovernedSqlErrorCodes.MethodNotAllowed) : null,
        e => e is WebSqlPolicyException { Code: GovernedSqlErrorCodes.EndpointDisabled } ? Of(403, GovernedSqlErrorCodes.EndpointDisabled) : null,
        e => e is WebSqlPolicyException { Code: GovernedSqlErrorCodes.StatementNotPermitted } ? Of(403, GovernedSqlErrorCodes.StatementNotPermitted) : null,
        e => e is RequiredFilterColumnMissingException ? Of(400, GovernedSqlErrorCodes.RequiredFilterColumnMissing) : null,
        e => e is Autheris.Domain.Exceptions.HttpRequiredArgumentMissingException
            ? new SqlErrorMapping(400, Autheris.Domain.Exceptions.HttpEndpointErrorCodes.RequiredArgumentMissing, "A required operation argument is missing.")
            : null,
        e => e is Autheris.Domain.Exceptions.HttpTableLimitExceededException pages
            ? new SqlErrorMapping(400, pages.ErrorCode, Autheris.Domain.Exceptions.HttpTableLimitExceededException.TitleOf(pages.ErrorCode), Hint: pages.Hint)
            : null,
        // #1924: a non-success upstream status of a declarative HTTP table; only the numeric status is exposed.
        e => e is Autheris.Domain.Exceptions.HttpUpstreamException upstream
            ? new SqlErrorMapping(502, Autheris.Domain.Exceptions.HttpUpstreamException.Code, Autheris.Domain.Exceptions.HttpUpstreamException.FixedMessage(upstream.UpstreamStatus))
            : null,
        e => e is WebSqlPolicyException { Code: GovernedSqlErrorCodes.InvalidIdentifierQualification } ? Of(400, GovernedSqlErrorCodes.InvalidIdentifierQualification) : null,
        e => e is WebSqlPolicyException { Code: Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.ViewGroupingNotSupportedCode }
            ? new SqlErrorMapping(400, Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.ViewGroupingNotSupportedCode, "view.groupBy and view.aggregates are not supported over semantic layer queries. Specify the desired grain directly in the semantic query GROUP BY.")
            : null,
        e => e is WebSqlPolicyException { Code: Autheris.Application.Analytics.Semantic.SemanticPostProcessorSupport.UnsupportedCode } unsupported
            ? new SqlErrorMapping(400, Autheris.Application.Analytics.Semantic.SemanticPostProcessorSupport.UnsupportedCode, unsupported.Message)
            : null,
        e => e is WebSqlPolicyException { Code: Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.TimeGrainNotAllowedCode }
            or Autheris.Application.Analytics.Semantic.SemanticTimeGrainNotAllowedException
            ? new SqlErrorMapping(400, Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.TimeGrainNotAllowedCode, "The requested time grain is not allowed for the selected metrics or time dimension.")
            : null,
        e => e is WebSqlStatementShapeException shape ? Of(422, shape.Code!) with { Hint = shape.Hint } : null,
        // A statement without a table: the fixed way out (a table of the source, or SHOW FUNCTIONS); decided from the parse alone.
        e => e is WebSqlTablelessStatementException
            ? Of(403, GovernedSqlErrorCodes.PolicyViolation) with { Hint = WebSqlTablelessStatementException.Hint }
            : null,
        e => e is RowPolicyExpressionRejectedException rpe
            ? new SqlErrorMapping(422, GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed, GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed), Hint: SqlDialectGuidance.RowPolicyExpressionHint(rpe))
            : null,
        e => e is SecurityException ? Of(403, GovernedSqlErrorCodes.PolicyViolation) : null,
        e => e is SqlUnknownColumnException col ? MapUnknownColumn(col) : null,
        e => e is GovernedSqlException governed ? MapGoverned(governed.Code) : null,
        // Phase 5 M4: a data source that cannot hand out a correctly pinned session (missing or invalid default schema, a pin that did
        // not verify). The exception derives from InvalidOperationException, so the classifier would not know it.
        e => e is SqlSourceUnavailableException ? Of(503, GovernedSqlErrorCodes.SourceUnavailable) : null
    ];

    /// <summary>The fixed way out of a refused SQL Server LIKE pattern (no statement text).</summary>
    internal const string LikePatternExpressionHint =
        "On this data source a LIKE pattern must be a string literal, a parameter, or a || or CONCAT of string literals and parameters, and ESCAPE is allowed only with a string literal. To search for another expression inside a column, use POSITION(expr IN col) > 0.";

    /// <summary>The way out of the option on a path that cannot honour it; the query guide states the same rule.</summary>
    internal const string MaskedAggregatesHint =
        "The option maskedAggregates works only for a SELECT on the tables of one SQL data source. Send the request without it.";

    /// <summary>The way out of a parenthesized query (for example a recursive anchor with its own ORDER BY ... LIMIT): a derived table.</summary>
    internal const string ParenthesizedQueryHint =
        "A parenthesized query is not supported. Write it as a derived table: SELECT x.* FROM (SELECT ... ORDER BY ... LIMIT 1) AS x.";

    /// <summary>The way out of a parameter in LIMIT, OFFSET or FETCH; the query guide states it verbatim.</summary>
    internal const string ParameterInRowCountHint =
        "A parameter is not supported in LIMIT, OFFSET or FETCH, which take integer literals only. Use page.size to choose the rows per call, or rank with ROW_NUMBER() OVER (ORDER BY ...) AS rank in a derived table and filter rank <= @n.";

    /// <summary>
    /// The case rule of names, on a keyword used as an unquoted name and on every SQL_POLICY_DENIED. It is one fixed text for a denied and a
    /// missing object alike, so it never tells whether a table or column exists. The query guide states it verbatim.
    /// </summary>
    internal const string QuotedNamesHint =
        "Names are case-sensitive: an unquoted name is folded to lower case. Write a name with upper-case letters, or a name that is a keyword, in double quotes exactly as describe_dataset returns it (sqlName), also in the table part: src.public.\"Orders\".";

    private static string? SyntaxHint(SqlSyntaxHint hint) => hint switch
    {
        SqlSyntaxHint.ParameterInRowCount => ParameterInRowCountHint,
        SqlSyntaxHint.KeywordAsIdentifier => QuotedNamesHint,
        _ => null
    };

    /// <summary>The one SQL_POLICY_DENIED body for every "not usable" cause: fixed message and the fixed name hint, nothing else.</summary>
    private static SqlErrorMapping PolicyDenied() => Of(403, GovernedSqlErrorCodes.PolicyDenied) with { Hint = QuotedNamesHint };

    private const string NestedCommentHint = "Nested block comments are not permitted. Remove the inner /* ... */.";
    private const string StrictCommentHint = "Comments are not permitted on this surface. Remove -- and /* */ comments.";

    private static SqlErrorMapping MapFunctionNotPermitted(FunctionNotPermittedException fn)
    {
        var plain = Of(403, GovernedSqlErrorCodes.FunctionNotPermitted);
        if (!PublicSqlName.TryCreate(fn.FunctionName?.ToLowerInvariant(), out var name))
        {
            return plain;
        }

        return plain with
        {
            Line = fn.Line is not null && fn.Column is not null ? fn.Line : null,
            Column = fn.Line is not null && fn.Column is not null ? fn.Column : null,
            Hint = FunctionNotPermittedHint(name, fn),
            Subject = new SqlErrorSubject(SqlErrorSubject.Function, name),
            Reason = fn.Reason == FunctionNotPermittedException.FederatedReason ? fn.Reason : null
        };
    }

    /// <summary>The way out of a refused function: the permitted form when one is known, and where the permitted functions are listed.</summary>
    internal static string FunctionNotPermittedHint(string name, FunctionNotPermittedException fn)
    {
        if (fn.Reason == FunctionNotPermittedException.FederatedReason)
        {
            return $"The function '{name}' is permitted only in a statement on a single data source. Use a core function; SHOW FUNCTIONS FROM <source>, <source> lists the functions permitted for the sources of the statement.";
        }

        return fn.Alternative is { Length: > 0 } alternative
            ? $"The function '{name}' is not permitted for this data source. Use {alternative} instead; SHOW FUNCTIONS FROM <source> lists the permitted functions."
            : $"The function '{name}' is not permitted for this data source. Remove it or use a permitted function; SHOW FUNCTIONS FROM <source> lists them.";
    }

    private static SqlErrorMapping MapConstruct(string? publicConstruct, int? line, int? column)
    {
        var plain = Of(422, GovernedSqlErrorCodes.ConstructNotSupported);
        if (!SqlConstructCatalog.IsPublic(publicConstruct))
        {
            return plain;
        }

        bool located = line is not null && column is not null;
        return plain with
        {
            Line = located ? line : null,
            Column = located ? column : null,
            Hint = publicConstruct switch
            {
                SqlConstructCatalog.LikePatternExpression => LikePatternExpressionHint,
                SqlConstructCatalog.ParenthesizedQuery => ParenthesizedQueryHint,
                SqlConstructCatalog.TryCast => SqlDialectGuidance.TryCastHint,
                SqlConstructCatalog.MaskedAggregates => MaskedAggregatesHint,
                _ => $"{publicConstruct} is not supported for this data source. Rewrite the statement without it."
            },
            Subject = new SqlErrorSubject(SqlErrorSubject.Construct, publicConstruct!)
        };
    }

    private static SqlErrorMapping MapUnknownColumn(SqlUnknownColumnException col)
    {
        // Fail closed to the denial body (identical for an unknown and a hidden column) when the name does not pass the sanitizer.
        if (!PublicSqlName.TryCreate(col.ColumnName, out var name))
        {
            return PolicyDenied();
        }

        bool located = col.Line is not null && col.Column is not null;
        return Of(400, GovernedSqlErrorCodes.UnknownColumn) with
        {
            Line = located ? col.Line : null,
            Column = located ? col.Column : null,
            Hint = $"The column '{name}' does not exist on the referenced tables. Check the spelling against the catalog.",
            Subject = new SqlErrorSubject(SqlErrorSubject.ColumnName, name)
        };
    }

    private const string ProductLoadLimit = "ProductLoad";
    private const string ProductUnavailableTitle = "The data product is temporarily unavailable. Retry later.";
    private const string ProductLoadFailedTitle = "The data product could not be loaded. Retry later.";
    private const string ProductStaleTitle = "The data product is out of date and is being refreshed. Retry later.";
    private const string ProductLoadInProgressTitle = "The data product is being loaded. Retry later.";
    private const string ProductBaseObjectInactiveTitle = "A base object of the data product is not available. Retry later.";
    private const string ProductLimitExceededTitle = "The data product exceeds a load limit.";
    private const string ProductDefinitionChangedTitle = "The data product definition changed. Retry the request.";

    /// <summary>The fixed text of a product load code; the same text on every channel.</summary>
    internal static string ProductLoadTitle(string code) => MapProductLoad(code).Title;

    /// <summary>The fixed status, code and text of a product load failure; an unknown code is the generic load failure and is never echoed.</summary>
    private static SqlErrorMapping MapProductLoad(string? code)
    {
        return code switch
        {
            Autheris.Application.Products.ProductErrorCodes.Unavailable => new(503, code, ProductUnavailableTitle),
            Autheris.Application.Products.ProductErrorCodes.Stale => new(503, code, ProductStaleTitle),
            Autheris.Application.Products.ProductErrorCodes.LoadInProgress => new(503, code, ProductLoadInProgressTitle),
            Autheris.Application.Products.ProductErrorCodes.BaseObjectInactive => new(503, code, ProductBaseObjectInactiveTitle),
            Autheris.Application.Products.ProductErrorCodes.LimitExceeded => new(422, code, ProductLimitExceededTitle, ProductLoadLimit),
            Autheris.Application.Products.ProductErrorCodes.DefinitionChanged => new(409, code, ProductDefinitionChangedTitle),
            _ => new(503, Autheris.Application.Products.ProductErrorCodes.LoadFailed, ProductLoadFailedTitle)
        };
    }

    private static SqlErrorMapping MapTimeZone(SqlTimeZoneException zone) => zone.Code switch
    {
        GovernedSqlErrorCodes.TimeZoneInvalid => Of(400, zone.Code),
        GovernedSqlErrorCodes.TimeZoneArgument => Of(422, zone.Code) with { Line = zone.Line, Column = zone.Column, Hint = TimeZoneHints.For(zone) },
        // GAP-002 (#308): a function the dialect cannot offer is a request the caller can change, not a missing gateway feature (422, was 501).
        GovernedSqlErrorCodes.FunctionUnsupportedDialect => Of(422, zone.Code),
        GovernedSqlErrorCodes.TimeZoneUnavailable => Of(503, zone.Code),
        // An unknown code is a gateway defect: fail closed.
        _ => Of(500, GovernedSqlErrorCodes.CompilerInvariant)
    };

    private static SqlErrorMapping? MapGoverned(string code) => code switch
    {
        GovernedSqlErrorCodes.QueryCostExceeded => Of(400, code),
        GovernedSqlErrorCodes.RateLimitExceeded => Of(429, code),
        GovernedSqlErrorCodes.ServiceUnavailable => Of(503, code),
        GovernedSqlErrorCodes.PagingUnsupported => Of(400, code),
        GovernedSqlErrorCodes.PagingTokenInvalid => Of(400, code),
        GovernedSqlErrorCodes.RequiredFilterColumnMissing => Of(400, code),
        Autheris.Domain.Exceptions.HttpEndpointErrorCodes.RequiredArgumentMissing => new SqlErrorMapping(400, code, "A required operation argument is missing."),
        GovernedSqlErrorCodes.InvalidIdentifierQualification => Of(400, code),
        GovernedSqlErrorCodes.CheckOptionViolation => Of(403, code),
        GovernedSqlErrorCodes.FilterOnMaskedColumn => Of(403, code),
        GovernedSqlErrorCodes.EndpointDisabled => Of(403, code),
        GovernedSqlErrorCodes.MethodNotAllowed => Of(405, code),
        GovernedSqlErrorCodes.StatementNotPermitted => Of(403, code),
        GovernedSqlErrorCodes.ConstraintViolation => Of(409, code),
        GovernedSqlErrorCodes.AffectedRowsLimit => Of(422, code),
        GovernedSqlErrorCodes.DataError => Of(422, code),
        GovernedSqlErrorCodes.TypeMismatch => Of(400, code),
        // Issue #277: SQL Server MAXRECURSION (530) and Oracle cycle detection (ORA-32044) end a recursive statement; a limit, like the
        // compile-time limits (422), with the fixed message and no limit kind.
        GovernedSqlErrorCodes.LimitExceeded => Of(422, code),
        GovernedSqlErrorCodes.ProviderError => Of(502, code),
        GovernedSqlErrorCodes.SourceUnavailable => Of(503, code),
        GovernedSqlErrorCodes.StatementRejected => Of(400, code),
        // #312: the executor classified an unknown identifier by provider code; it answers exactly like a denied column.
        GovernedSqlErrorCodes.PolicyDenied => PolicyDenied(),
        // Reached only for an unknown column without a usable name; the named variant has its own row.
        GovernedSqlErrorCodes.UnknownColumn => Of(400, code),
        // #321: a provider set-operation column-count error, classified by provider code in the sanitizer.
        GovernedSqlErrorCodes.SyntaxError => Of(400, code),
        // A statement parameter the caller did not supply (the semantic surface checks the names before planning).
        GovernedSqlErrorCodes.ParameterMissing => Of(400, code),
        GovernedSqlErrorCodes.CheckedExecutionRequired => Of(500, code),
        // An unknown governed code is a gateway defect: fail closed.
        _ => Of(500, GovernedSqlErrorCodes.CompilerInvariant)
    };
}
