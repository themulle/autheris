using Autheris.Application.Analytics;
using Autheris.Application.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using HotChocolate;

namespace Autheris.GraphQL.Catalog;

/// <summary>
/// #112 11 / C-11: the one place that builds typed aggregation errors. Every message is fixed, every code stable; no column,
/// table, alias or value of the request is echoed.
/// </summary>
internal static class AggregateErrors
{
    public const string AliasInvalidMessage = "The aggregate alias is not valid.";
    public const string ArgumentInvalidMessage = "The aggregation arguments are not valid.";
    public const string LimitExceededMessage = "The requested limit is above the allowed maximum.";
    public const string OrderInvalidMessage = "The aggregation ordering is not valid.";
    public const string InvalidFunctionMessage = "The aggregate function is not valid for the column type.";
    public const string ResultTypeMismatchMessage = "An aggregation result could not be converted to its declared type.";
    public const string UnknownMetricMessage = "The metric is not available.";
    public const string AccessDeniedMessage = "Access denied.";
    public const string UnauthorizedMessage = "Authentication is required.";
    public const string BudgetExhaustedMessage = "Privacy budget exhausted.";
    public const string DisabledMessage = "Governed aggregation queries are disabled by configuration.";
    public const string TooComplexMessage = "The aggregation is too complex.";
    public const string ThrottledMessage = "Too many requests.";
    public const string NotSupportedMessage = "The requested aggregation is not supported for this dataset.";
    public const string MaskedMessage = "A requested column is masked for the current caller and cannot be used in an aggregation.";
    public const string RowPolicyExpressionMessage = "The statement uses an expression that is not permitted on a table with a row policy. Use an expression that cannot fail on a row the caller cannot see; the hint names the forms this data source accepts.";

    public static GraphQLException Create(string code, string message) =>
        new(ErrorBuilder.New().SetMessage(message).SetCode(code).Build());

    public static GraphQLException StepUpRequired(string ticketId) =>
        new(ErrorBuilder.New()
            .SetMessage(HitLStepUpRequiredException.FixedMessage)
            .SetCode(HitLStepUpRequiredException.Code)
            .SetExtension("ticketId", ticketId)
            .Build());

    public static GraphQLException RowPolicyExpressionNotAllowed(string? hint = null)
    {
        var builder = ErrorBuilder.New()
            .SetMessage(RowPolicyExpressionMessage)
            .SetCode(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed);
        if (!string.IsNullOrWhiteSpace(hint))
        {
            builder.SetExtension("hint", hint);
        }

        return new GraphQLException(builder.Build());
    }

    public static GraphQLException AliasInvalid() => Create(AggregationErrorCodes.AliasInvalid, AliasInvalidMessage);

    public static GraphQLException ArgumentInvalid() => Create(AggregationErrorCodes.ArgumentInvalid, ArgumentInvalidMessage);

    public static GraphQLException LimitExceeded() => Create(AggregationErrorCodes.LimitExceeded, LimitExceededMessage);

    public static GraphQLException OrderInvalid() => Create(AggregationErrorCodes.OrderInvalid, OrderInvalidMessage);

    public static GraphQLException InvalidFunctionForType() => Create(AggregationErrorCodes.InvalidFunctionForType, InvalidFunctionMessage);

    public static GraphQLException ResultTypeMismatch() => Create(AggregationErrorCodes.ResultTypeMismatch, ResultTypeMismatchMessage);

    public const string TimeBucketUnsupportedMessage = "Time bucketing is not supported for this column.";

    /// <summary>#1107: fixed text naming the bound (<c>AggregationOptions.MaxTimeBucketedLimit</c>); never echoes the requested value.</summary>
    public const string TimeBucketLimitExceededMessage = "Time-bucketed aggregation queries cannot exceed a limit of 1000 groups. Lower limit to 1000 or less.";

    public static GraphQLException TimeBucketLimitExceeded() => Create(AggregationErrorCodes.TimeBucketLimitExceeded, TimeBucketLimitExceededMessage);

    public static GraphQLException TimeBucketUnsupported(string? field = null, string? bucket = null)
    {
        var builder = ErrorBuilder.New()
            .SetMessage(TimeBucketUnsupportedMessage)
            .SetCode(AggregationErrorCodes.TimeBucketUnsupported);
        if (field != null) builder.SetExtension("field", field);
        if (bucket != null) builder.SetExtension("bucket", bucket);
        return new GraphQLException(builder.Build());
    }
}

/// <summary>Maps engine and service failures to the fixed typed errors; unknown failures are not mapped (the error filter sanitises them).</summary>
internal static class AggregateFailureMapper
{
    public static GraphQLException? ForAggregate(Exception ex) => ex switch
    {
        GraphQLException g => g,
        MaskedAggregationException => AggregateErrors.Create(MaskedAggregationException.ErrorCodeConst, AggregateErrors.MaskedMessage),
        AggregationColumnUnavailableException => AggregateErrors.Create(AggregationColumnUnavailableException.ErrorCodeConst, AggregationColumnUnavailableException.FixedMessage),
        AggregationRowCapExceededException => AggregateErrors.Create(AggregationRowCapExceededException.ErrorCodeConst, AggregationRowCapExceededException.FixedMessage),
        GatewayUnauthorizedException => AggregateErrors.Create("UNAUTHORIZED", AggregateErrors.UnauthorizedMessage),
        HitLStepUpRequiredException stepUp => AggregateErrors.StepUpRequired(stepUp.TicketId),
        GatewayForbiddenException or TableNotFoundException => AggregateErrors.Create("ACCESS_DENIED", AggregateErrors.AccessDeniedMessage),
        CostLimitExceededException => AggregateErrors.Create("QUERY_TOO_COMPLEX", AggregateErrors.TooComplexMessage),
        TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException => AggregateErrors.Create("REQUIRED_FILTER_COLUMN_MISSING", "A required filter column is missing."),
        GatewayThrottledException => AggregateErrors.Create("TOO_MANY_REQUESTS", AggregateErrors.ThrottledMessage),
        // #389 (I389-SC-03): by type only, never by message; the derived type must precede the GatewayInvalidQueryException arm.
        AggregationPrivacyRestrictedException => AggregateErrors.Create(AggregationErrorCodes.PrivacyRestricted, AggregationPrivacyRestrictedException.FixedMessage),
        AggregationFilterRejectedException => AggregateErrors.Create(AggregationFilterRejectedException.ErrorCodeConst, AggregationFilterRejectedException.FixedMessage),
        AggregationTimeBucketUnsupportedException => AggregateErrors.TimeBucketUnsupported(),
        HttpTableLimitExceededException => null, // the error filter shows its text
        GatewayInvalidQueryException or ArgumentException => AggregateErrors.ArgumentInvalid(),
        // #333: compiler refusals of planner output are fixed 4xx/UNAVAILABLE answers; no exception text, inner exception or SQL is passed on.
        TrinoSqlEngine.SqlTimeZoneException { Code: TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.TimeZoneUnavailable } => AggregateErrors.Create("UNAVAILABLE", "The database is currently unavailable."),
        // The caller supplied the zone: an invalid or malformed zone is an argument error.
        TrinoSqlEngine.SqlTimeZoneException { Code: TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.TimeZoneInvalid or TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.TimeZoneArgument } => AggregateErrors.ArgumentInvalid(),
        // #389: every other translation limit (dialect or construct) is one indistinguishable code (I389-T-04).
        TrinoSqlEngine.SqlTimeZoneException or TrinoSqlEngine.Ast.Builder.AstBuildException or TrinoSqlEngine.SqlCompileNotSupportedException => AggregateErrors.Create(AggregationErrorCodes.NotSupported, AggregateErrors.NotSupportedMessage),
        TrinoSqlEngine.Ast.Security.RowPolicyExpressionRejectedException rpe => AggregateErrors.RowPolicyExpressionNotAllowed(Autheris.Application.Sql.SqlDialectGuidance.RowPolicyExpressionHint(rpe)),
        _ => ForDataAccess(ex)
    };

    public static GraphQLException? ForMetrics(Exception ex) => ex switch
    {
        GraphQLException g => g,
        // Anti-oracle (C-11, T-S-09): an unknown metric and a metric without consent look the same.
        System.Collections.Generic.KeyNotFoundException or TableNotFoundException or InvalidOperationException => AggregateErrors.Create(AggregationErrorCodes.UnknownMetric, AggregateErrors.UnknownMetricMessage),
        HitLStepUpRequiredException stepUp => AggregateErrors.StepUpRequired(stepUp.TicketId),
        GatewayForbiddenException f when f.Message.Contains("disabled by configuration", StringComparison.Ordinal) =>
            AggregateErrors.Create("AGGREGATION_DISABLED", AggregateErrors.DisabledMessage),
        GatewayForbiddenException => AggregateErrors.Create(AggregationErrorCodes.UnknownMetric, AggregateErrors.UnknownMetricMessage),
        MetricFilterInvalidException => AggregateErrors.Create(AggregationErrorCodes.MetricFilterInvalid, MetricFilterInvalidException.FixedMessage),
        _ => ForAggregate(ex)
    };

    private static GraphQLException? ForDataAccess(Exception ex) => Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.FindProductLoad(ex) is not null ? null : DataAccessErrorClassifier.Classify(ex) switch
    {
        DataAccessErrorKind.Timeout => AggregateErrors.Create("TIMEOUT", "The database query timed out."),
        DataAccessErrorKind.Unavailable => AggregateErrors.Create("UNAVAILABLE", "The database is currently unavailable."),
        _ => null
    };
}
