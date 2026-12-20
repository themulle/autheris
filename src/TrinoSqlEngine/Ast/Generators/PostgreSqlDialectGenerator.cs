namespace TrinoSqlEngine.Ast.Generators;

using System;
using TrinoSqlEngine;
using System.Collections.Frozen;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// PostgreSQL code generator.
/// Handles "identifier" double-quote quoting with "" escaping, $1 parameter placeholders (budget 65,535),
/// native TRUE/FALSE booleans, standard-conforming string literals, and LIMIT ... OFFSET ... pagination.
/// </summary>
public sealed class PostgreSqlDialectGenerator : SqlDialectGeneratorBase
{
    public override TargetSqlDialect TargetDialect => TargetSqlDialect.PostgreSql;
    protected override bool SupportsAggregateFilter => true;
    protected override bool SupportsOrderedAggregates => true;
    protected override bool SupportsGroupByDistinct => true;
    protected override SubqueryFenceStyle FenceStyle => SubqueryFenceStyle.PostgresOffsetZero;

    /// <summary>Wunsch 4: PostgreSQL has no double, tinyint or varbinary.</summary>
    protected override string FormatTypeName(TrinoType type) => type.Name switch
    {
        "double" => "double precision",
        "tinyint" => "smallint",
        "varbinary" => "bytea",
        _ => StandardTypeName(type)
    };

    /// <summary>#1966: the JSON functions have their own form on this dialect; everything else is the base emission.</summary>
    public override void GenerateExpression(Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        switch (expression)
        {
            case JsonValueExpression jsonValue:
                FormatJsonValue(ref builder, jsonValue, context);
                break;
            case JsonExistsExpression jsonExists:
                FormatJsonExists(ref builder, jsonExists, context);
                break;
            default:
                base.GenerateExpression(expression, ref builder, context);
                break;
        }
    }

    /// <summary>
    /// #1966: <c>jsonb_path_query_first</c> (PostgreSQL 12+) in silent mode, so a missing item or an error is NULL. The path runs in strict mode
    /// with a final filter that drops objects and arrays: JSON_VALUE returns scalars only, and a lax filter would unwrap an array result.
    /// <c>#&gt;&gt; '{}'</c> yields the scalar as text (JSON null as NULL). A RETURNING type other than varchar has no conversion without a
    /// data-dependent error on PostgreSQL (no TRY_CAST), so it is refused. #2011 L-2: <c>CAST(… AS jsonb)</c> raises on input that is not JSON,
    /// so the call only runs when <c>pg_input_is_valid</c> (PostgreSQL 16+) accepts the input as jsonb; malformed input is NULL.
    /// </summary>
    private void FormatJsonValue(ref ValueStringBuilder builder, JsonValueExpression json, SqlEmitterContext context)
    {
        if (json.ReturningType is not null && json.ReturningType != JsonValueReturningTypes.Varchar)
        {
            throw UnsupportedConstruct("JSON_VALUE RETURNING a non-text type", TargetDialect, TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.JsonValue);
        }

        AppendValidJsonbCase(ref builder, json.Input, context);
        builder.Append("jsonb_path_query_first(CAST(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(" AS jsonb), ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path, prefix: "strict ", suffix: " ? (@.type() != \"object\" && @.type() != \"array\")"));
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, "'{}'");
        builder.Append(", true) #>> ");
        AppendConstantFragment(ref builder, context, "'{}'");
        builder.Append(" END)");
    }

    /// <summary>
    /// #1966: <c>jsonb_path_exists</c> (PostgreSQL 12+) in lax mode; silent, so an error is FALSE (Trino: FALSE ON ERROR). #2011 L-2: input that
    /// is not valid jsonb is FALSE as well instead of failing the cast; NULL input stays NULL.
    /// </summary>
    private void FormatJsonExists(ref ValueStringBuilder builder, JsonExistsExpression json, SqlEmitterContext context)
    {
        AppendValidJsonbCase(ref builder, json.Input, context);
        builder.Append("jsonb_path_exists(CAST(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(" AS jsonb), ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path, prefix: "lax "));
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, "'{}'");
        builder.Append(", true) WHEN FALSE THEN FALSE END)");
    }

    /// <summary>
    /// #2011 L-2: opens <c>(CASE pg_input_is_valid(CAST(input AS text), 'jsonb') WHEN TRUE THEN </c>. The text cast accepts text, json and
    /// jsonb input alike; NULL input matches no branch and stays NULL.
    /// </summary>
    private void AppendValidJsonbCase(ref ValueStringBuilder builder, Expression input, SqlEmitterContext context)
    {
        builder.Append("(CASE pg_input_is_valid(CAST(");
        GenerateExpression(input, ref builder, context);
        builder.Append(" AS text), ");
        AppendConstantFragment(ref builder, context, "'jsonb'");
        builder.Append(") WHEN TRUE THEN ");
    }

    /// <summary>Trino <c>replace(s, search)</c> removes the search string; <c>substr</c>/<c>substring</c> match Trino <c>start &lt;= 0</c> rules.</summary>
    protected override void GenerateFunctionCall(FunctionCallExpression fn, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (fn.Name.Parts.Count == 1 && !fn.Name.Parts[0].IsQuoted && fn.Window == null && fn.Filter == null && !fn.Distinct)
        {
            switch (fn.Name.Parts[0].Value.ToLowerInvariant())
            {
                case "substr" or "substring" when fn.Arguments.Count is 2 or 3:
                    string functionName = fn.Name.Parts[0].Value.Equals("substr", StringComparison.OrdinalIgnoreCase)
                        ? "SUBSTR"
                        : SubstringFunctionName;
                    FormatTrinoSubstring(
                        ref builder,
                        new SubstringExpression(fn.Arguments[0], fn.Arguments[1], fn.Arguments.Count == 3 ? fn.Arguments[2] : null),
                        functionName,
                        "CHAR_LENGTH",
                        requireLength: false,
                        context);
                    return;
                case "replace" when fn.Arguments.Count == 2:
                    base.GenerateFunctionCall(fn with
                    {
                        Arguments = new[] { fn.Arguments[0], fn.Arguments[1], new LiteralExpression(string.Empty, LiteralType.String) }
                    }, ref builder, context);
                    return;
            }
        }

        base.GenerateFunctionCall(fn, ref builder, context);
    }

    protected override void FormatSubstring(ref ValueStringBuilder builder, SubstringExpression substring, SqlEmitterContext context) =>
        FormatTrinoSubstring(ref builder, substring, SubstringFunctionName, "CHAR_LENGTH", requireLength: false, context);

    // The inline structural positions of this generator are registered with the emitter context.
    protected override bool BindLiterals => true;

    protected override bool EmitsTimeZoneConversion => true;

    /// <summary>
    /// <c>(((ts) AT TIME ZONE from) AT TIME ZONE to)</c>: a <c>timestamp without time zone</c> read as local time of <c>from</c> is a <c>timestamptz</c> instant,
    /// the second operator returns the local wall clock of <c>to</c> as <c>timestamp without time zone</c>. The session <c>TimeZone</c> plays no part.
    /// Under 2 arguments: <c>((ts) AT TIME ZONE to)</c> converts a <c>timestamptz</c> instant directly to local wall clock.
    /// </summary>
    protected override void FormatConvertTimeZone(ref ValueStringBuilder builder, FunctionCallExpression fn, SqlEmitterContext context)
    {
        if (fn.Arguments.Count == 2)
        {
            builder.Append("((");
            GenerateExpression(fn.Arguments[1], ref builder, context);
            builder.Append(") AT TIME ZONE ");
            AppendZoneArgument(ref builder, fn.Arguments[0], context);
            builder.Append(')');
            return;
        }

        builder.Append("(((");
        GenerateExpression(fn.Arguments[2], ref builder, context);
        builder.Append(") AT TIME ZONE ");
        AppendZoneArgument(ref builder, fn.Arguments[0], context);
        builder.Append(") AT TIME ZONE ");
        AppendZoneArgument(ref builder, fn.Arguments[1], context);
        builder.Append(')');
    }

    protected override void FormatConvertTimeZoneZoned(ref ValueStringBuilder builder, FunctionCallExpression fn, SqlEmitterContext context) =>
        FormatConvertTimeZone(ref builder, fn, context);

    /// <summary>Virtual filters (phase 7b): <c>(x + (n) * INTERVAL '1 unit')</c>; on the governed path the amount is bound.</summary>
    protected override void FormatDateAdd(ref ValueStringBuilder builder, DateUnit unit, long amount, Expression source, SqlEmitterContext context)
    {
        if (unit == DateUnit.Quarter)
        {
            // INTERVAL '1 quarter' does not exist: three calendar months, the amount and the source are each emitted once.
            builder.Append('(');
            GenerateExpression(source, ref builder, context);
            builder.Append(" + MAKE_INTERVAL(months => ");
            if (context.IsBound)
            {
                builder.Append("CAST(");
                builder.Append(BindInteger(amount, context));
                builder.Append(" AS int)");
            }
            else
            {
                builder.Append('(');
                builder.Append(amount.ToString(System.Globalization.CultureInfo.InvariantCulture));
                builder.Append(')');
            }

            AppendStructural(ref builder, context, " * 3))");
            return;
        }

        if (context.IsBound)
        {
            builder.Append('(');
            GenerateExpression(source, ref builder, context);
            builder.Append(" + CAST(");
            builder.Append(BindInteger(amount, context));
            builder.Append(" AS bigint) * ");
            AppendConstantFragment(ref builder, context, "INTERVAL '1 " + DateUnitName(unit) + "'");
            builder.Append(')');
            return;
        }

        builder.Append('(');
        GenerateExpression(source, ref builder, context);
        builder.Append(" + (");
        builder.Append(amount.ToString(System.Globalization.CultureInfo.InvariantCulture));
        builder.Append(") * INTERVAL '1 ");
        builder.Append(DateUnitName(unit));
        builder.Append("')");
    }

    /// <summary><c>DATE_TRUNC('unit', x)</c>: the unit comes from a closed enum and is a reviewed constant fragment.</summary>
    protected override void FormatDateTrunc(ref ValueStringBuilder builder, DateUnit unit, Expression source, SqlEmitterContext context)
    {
        builder.Append("DATE_TRUNC(");
        AppendConstantFragment(ref builder, context, "'" + DateUnitName(unit) + "'");
        builder.Append(", ");
        GenerateExpression(source, ref builder, context);
        builder.Append(')');
    }

    protected override void FormatTypedLiteral(ref ValueStringBuilder builder, TypedLiteralExpression literal, SqlEmitterContext context)
    {
        if (!context.IsBound)
        {
            base.FormatTypedLiteral(ref builder, literal, context);
            return;
        }

        var (value, type) = ParseTypedLiteralValue(literal);
        builder.Append("CAST(");
        builder.Append(context.BindValue(value, type, TrinoSqlEngine.Ast.Emit.ParameterOrigin.QueryLiteral));
        builder.Append(literal.Kind switch
        {
            TypedLiteralKind.Date => " AS date)",
            TypedLiteralKind.Time => " AS time)",
            _ => " AS timestamp)"
        });
    }

    protected override void FormatIntervalLiteral(ref ValueStringBuilder builder, IntervalLiteralExpression interval, SqlEmitterContext context)
    {
        if (!context.IsBound)
        {
            base.FormatIntervalLiteral(ref builder, interval, context);
            return;
        }

        builder.Append("(CAST(");
        builder.Append(BindInteger(long.Parse(interval.Value, System.Globalization.CultureInfo.InvariantCulture), context));
        builder.Append(" AS bigint) * ");
        AppendConstantFragment(ref builder, context, "INTERVAL '1 " + interval.Field.ToLowerInvariant() + "'");
        builder.Append(')');
    }

    // ---- typed column masks ----

    private static readonly System.Text.RegularExpressions.Regex NativeTypeRegex = new(
        @"\A(?<name>[a-z][a-z0-9_]*(?: [a-z][a-z0-9_]*)*?)(?:\((?<args>[0-9]{1,4}(?:, ?[0-9]{1,4})?)\))?\z",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly System.Collections.Frozen.FrozenSet<string> NumericOrTemporalTypes = new[]
    {
        "integer", "int", "int4", "bigint", "int8", "smallint", "int2", "numeric", "decimal", "real", "float4", "double precision",
        "float8", "boolean", "bool", "date", "time", "time without time zone", "time with time zone", "timestamp",
        "timestamp without time zone", "timestamp with time zone", "timestamptz", "uuid"
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly System.Collections.Frozen.FrozenSet<string> TextTypes = new[]
    {
        "text", "varchar", "character varying", "char", "character", "bpchar", "name", "citext", "bytea"
    }.ToFrozenSet(StringComparer.Ordinal);

    private static (string Text, bool NumericOrTemporal) NativeType(string? dataType)
    {
        if (string.IsNullOrWhiteSpace(dataType))
        {
            throw new System.Security.SecurityException("A typed column mask requires the catalog data type of the column.");
        }

        var match = NativeTypeRegex.Match(dataType.Trim());
        if (!match.Success)
        {
            throw new System.Security.SecurityException("The catalog data type of a masked column is not permitted.");
        }

        string name = match.Groups["name"].Value.ToLowerInvariant();
        bool numeric = NumericOrTemporalTypes.Contains(name);
        if (!numeric && !TextTypes.Contains(name))
        {
            throw new System.Security.SecurityException("The catalog data type of a masked column is not permitted.");
        }

        string args = match.Groups["args"].Success ? "(" + match.Groups["args"].Value.Replace(" ", string.Empty, StringComparison.Ordinal) + ")" : string.Empty;
        return (name + args, numeric);
    }

    private static void Put(ref ValueStringBuilder builder, params ReadOnlySpan<string> parts)
    {
        foreach (var part in parts) builder.Append(part);
    }

    protected override void FormatMask(ref ValueStringBuilder builder, MaskExpression mask, SqlEmitterContext context)
    {
        var (type, numeric) = NativeType(mask.DataType);
        string column = "\"" + mask.Column.Name.SimpleName.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        string text = "CAST(" + column + " AS text)";
        var args = mask.Arguments;

        switch (mask.Kind)
        {
            case TrinoSqlEngine.Governance.MaskKind.Nullify:
                AppendStructural(ref builder, context, "CAST(NULL AS " + type + ")");
                break;

            case TrinoSqlEngine.Governance.MaskKind.Redact:
                if (numeric)
                {
                    AppendStructural(ref builder, context, "CAST(NULL AS " + type + ")");
                }
                else
                {
                    builder.Append("CAST(");
                    builder.Append(context.BindPolicy(args.Constant ?? throw MissingArgument(mask, "Constant")));
                    builder.Append(" AS text)");
                }

                break;

            case TrinoSqlEngine.Governance.MaskKind.Constant:
                builder.Append("CAST(");
                builder.Append(context.BindPolicy(args.Constant ?? throw MissingArgument(mask, "Constant")));
                AppendStructural(ref builder, context, " AS " + type + ")");
                break;

            case TrinoSqlEngine.Governance.MaskKind.PartialMask:
            {
                // GREATEST(n, 0): a negative count would make left()/right() count from the other end and expose the value.
                string prefix = "GREATEST(CAST(" + context.BindPolicy(args.KeepPrefix ?? throw MissingArgument(mask, "KeepPrefix")) + " AS integer), ";
                string suffix = "GREATEST(CAST(" + context.BindPolicy(args.KeepSuffix ?? throw MissingArgument(mask, "KeepSuffix")) + " AS integer), ";
                string maskChar = "CAST(" + context.BindPolicy(args.MaskChar ?? throw MissingArgument(mask, "MaskChar")) + " AS text)";
                // prefix/suffix expressions are emitted several times; build them once as text with the registered zero.
                int zeroStart;
                string P(ref ValueStringBuilder b)
                {
                    b.Append(prefix);
                    zeroStart = b.Length;
                    b.Append('0');
                    context.RegisterInlineNumericPosition(zeroStart, 1);
                    b.Append(')');
                    return string.Empty;
                }

                string S(ref ValueStringBuilder b)
                {
                    b.Append(suffix);
                    zeroStart = b.Length;
                    b.Append('0');
                    context.RegisterInlineNumericPosition(zeroStart, 1);
                    b.Append(')');
                    return string.Empty;
                }

                void Keep(ref ValueStringBuilder b)
                {
                    b.Append('(');
                    P(ref b);
                    b.Append(" + ");
                    S(ref b);
                    b.Append(')');
                }

                Put(ref builder, "CASE WHEN ", column, " IS NULL THEN NULL WHEN length(", text, ") <= ");
                Keep(ref builder);
                Put(ref builder, " THEN repeat(", maskChar, ", ");
                AppendInlineInteger(ref builder, 5, context);
                Put(ref builder, ") ELSE concat(left(", text, ", ");
                P(ref builder);
                Put(ref builder, "), repeat(", maskChar, ", CASE WHEN length(", text, ") > ");
                Keep(ref builder);
                Put(ref builder, " THEN length(", text, ") - ");
                Keep(ref builder);
                Put(ref builder, " ELSE ");
                AppendInlineInteger(ref builder, 5, context);
                Put(ref builder, " END), right(", text, ", ");
                S(ref builder);
                builder.Append(")) END");
                break;
            }

            case TrinoSqlEngine.Governance.MaskKind.Hmac:
            {
                // HMAC-SHA256 through pgcrypto; the algorithm and encoding names are reviewed constant fragments.
                string key = context.BindPolicy(args.HmacKey ?? throw MissingArgument(mask, "HmacKey"));
                Put(ref builder, "ENCODE(HMAC(", text, ", CAST(", key, " AS text), ");
                AppendConstantFragment(ref builder, context, "'sha256'");
                builder.Append("), ");
                AppendConstantFragment(ref builder, context, "'hex'");
                builder.Append(')');
                break;
            }

            case TrinoSqlEngine.Governance.MaskKind.GeoJitter:
            {
                int decimals = Math.Clamp(args.Decimals ?? 2, 0, 6);
                Put(ref builder, "CASE WHEN ", column, " IS NULL OR ", column, " = ");
                AppendStructural(ref builder, context, "0.0");
                Put(ref builder, " THEN ", column, " ELSE CAST(ROUND(CAST(", column, " AS numeric), ");
                AppendInlineInteger(ref builder, decimals, context);
                builder.Append(") AS double precision) END");
                break;
            }

            case TrinoSqlEngine.Governance.MaskKind.TruncateDate:
            {
                string unitFrag = (args.TruncateUnit ?? throw MissingArgument(mask, "TruncateUnit")) switch
                {
                    TrinoSqlEngine.Governance.MaskDateTruncateUnit.Year => "'year'",
                    TrinoSqlEngine.Governance.MaskDateTruncateUnit.Month => "'month'",
                    TrinoSqlEngine.Governance.MaskDateTruncateUnit.Day => "'day'",
                    _ => throw UnsupportedConstruct($"column mask {mask.Kind}", TargetDialect)
                };
                builder.Append("CAST(DATE_TRUNC(");
                AppendConstantFragment(ref builder, context, unitFrag);
                Put(ref builder, ", ", column, ")");
                AppendStructural(ref builder, context, " AS " + type + ")");
                break;
            }

            case TrinoSqlEngine.Governance.MaskKind.BucketNumber:
            {
                string width = context.BindPolicy(args.BucketWidth ?? throw MissingArgument(mask, "BucketWidth"));
                string calc = IsFloatingType(type) ? "double precision" : "numeric";
                Put(ref builder, "CAST(FLOOR(CAST(", column, " AS ", calc, ") / CAST(", width, " AS ", calc, ")) * CAST(", width, " AS ", calc, ")");
                AppendStructural(ref builder, context, ") AS " + type + ")");
                break;
            }

            case TrinoSqlEngine.Governance.MaskKind.RoundNumber:
            {
                string digits = context.BindPolicy(args.RoundDigits ?? throw MissingArgument(mask, "RoundDigits"));
                Put(ref builder, "CAST(ROUND(CAST(", column, " AS numeric), CAST(", digits, " AS integer))");
                AppendStructural(ref builder, context, " AS " + type + ")");
                break;
            }

            case TrinoSqlEngine.Governance.MaskKind.EmailDomain:
            {
                Put(ref builder, "CASE WHEN ", column, " IS NULL THEN ");
                AppendStructural(ref builder, context, "CAST(NULL AS text)");
                builder.Append(" WHEN POSITION(");
                AppendConstantFragment(ref builder, context, "'@'");
                Put(ref builder, " IN ", text, ") > ");
                AppendInlineInteger(ref builder, 1, context);
                builder.Append(" AND POSITION(");
                AppendConstantFragment(ref builder, context, "'@'");
                Put(ref builder, " IN ", text, ") < length(", text, ") THEN concat(");
                AppendConstantFragment(ref builder, context, "'***@'");
                Put(ref builder, ", substring(", text, " FROM POSITION(");
                AppendConstantFragment(ref builder, context, "'@'");
                Put(ref builder, " IN ", text, ") + ");
                AppendInlineInteger(ref builder, 1, context);
                builder.Append(")) ELSE ");
                AppendConstantFragment(ref builder, context, "'***@***'");
                builder.Append(" END");
                break;
            }

            case TrinoSqlEngine.Governance.MaskKind.Tokenize:
            {
                string domain = context.BindPolicy(args.TokenDomain ?? throw MissingArgument(mask, "TokenDomain"));
                string key = context.BindPolicy(args.HmacKey ?? throw MissingArgument(mask, "HmacKey"));
                Put(ref builder, "CASE WHEN ", column, " IS NULL THEN ");
                AppendStructural(ref builder, context, "CAST(NULL AS text)");
                builder.Append(" ELSE concat(");
                AppendConstantFragment(ref builder, context, "'TOK_'");
                Put(ref builder, ", CAST(", domain, " AS text), ");
                AppendConstantFragment(ref builder, context, "'_'");
                Put(ref builder, ", left(ENCODE(HMAC(", text, ", CAST(", key, " AS text), ");
                AppendConstantFragment(ref builder, context, "'sha256'");
                builder.Append("), ");
                AppendConstantFragment(ref builder, context, "'hex'");
                builder.Append("), ");
                AppendInlineInteger(ref builder, 8, context);
                builder.Append(")) END");
                break;
            }

            default:
                throw UnsupportedConstruct($"column mask {mask.Kind}", TargetDialect);
        }
    }

    private static bool IsFloatingType(string nativeType) =>
        nativeType.StartsWith("real", StringComparison.Ordinal) ||
        nativeType.StartsWith("double", StringComparison.Ordinal) ||
        nativeType.StartsWith("float", StringComparison.Ordinal);

    private static System.Security.SecurityException MissingArgument(MaskExpression mask, string argument) =>
        new($"The {mask.Kind} mask requires the {argument} argument.");

    public override void FormatIdentifier(ref ValueStringBuilder builder, SqlIdentifier identifier, SqlEmitterContext context)
    {
        builder.Append('"');
        string val = identifier.IsQuoted ? identifier.Value : identifier.Value.ToLowerInvariant();
        builder.Append(val.Replace("\"", "\"\"", StringComparison.Ordinal));
        builder.Append('"');
    }

    public override void FormatStringLiteral(ref ValueStringBuilder builder, string value, SqlEmitterContext context)
    {
        builder.Append('\'');
        builder.Append(value.Replace("'", "''", StringComparison.Ordinal));
        builder.Append('\'');
    }

    public override void FormatBoolean(ref ValueStringBuilder builder, bool value, SqlEmitterContext context)
    {
        builder.Append(value ? "TRUE" : "FALSE");
    }

    protected override void GeneratePagination(PaginationClause pagination, OrderByClause? orderBy, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (pagination.WithTies)
        {
            if (orderBy == null)
            {
                throw new TrinoSqlEngine.Ast.Builder.AstBuildException("FETCH … WITH TIES requires an ORDER BY clause.");
            }

            if (pagination.Offset != null)
            {
                builder.Append("OFFSET ");
                GenerateStructuralInteger(pagination.Offset, ref builder, context);
                builder.Append(" ROWS ");
            }

            if (pagination.Limit != null)
            {
                builder.Append("FETCH FIRST ");
                GenerateStructuralInteger(pagination.Limit, ref builder, context);
                builder.Append(" ROWS WITH TIES");
            }
            return;
        }

        bool hasLimit = pagination.Limit != null;
        if (hasLimit)
        {
            builder.Append("LIMIT ");
            GenerateStructuralInteger(pagination.Limit!, ref builder, context);
        }

        if (pagination.Offset != null)
        {
            if (hasLimit) builder.Append(' ');
            builder.Append("OFFSET ");
            GenerateStructuralInteger(pagination.Offset, ref builder, context);
        }
    }

    public const int MaxJsonObjectFieldsPerChunk = 50;

    /// <summary>
    /// Formats pre-validated key/expression pairs into PostgreSQL <c>jsonb_build_object(...)</c> chunks
    /// (50 fields per call, joined with <c>||</c>, or <c>'{}'::jsonb</c> when empty).
    /// </summary>
    public static string FormatJsonObjectSql(System.Collections.Generic.IEnumerable<(string Key, string Expression)> fields)
    {
        var chunks = new System.Collections.Generic.List<string>();
        var current = new System.Text.StringBuilder();
        int inChunk = 0;

        foreach (var (key, expression) in fields)
        {
            if (inChunk == MaxJsonObjectFieldsPerChunk)
            {
                current.Append(')');
                chunks.Add(current.ToString());
                current.Clear();
                inChunk = 0;
            }

            if (inChunk == 0)
            {
                current.Append("jsonb_build_object(");
            }
            else
            {
                current.Append(", ");
            }

            current.Append('\'').Append(JsonExpressionEmitter.EscapeJsonKeyLiteral(key)).Append("', ").Append(expression);
            inChunk++;
        }

        if (inChunk > 0)
        {
            current.Append(')');
            chunks.Add(current.ToString());
        }

        return chunks.Count == 0 ? "'{}'::jsonb" : string.Join(" || ", chunks);
    }

    /// <summary>
    /// Formats a PostgreSQL <c>jsonb_agg(...)</c> expression with optional <c>ORDER BY</c>,
    /// <c>coalesce(..., '[]'::jsonb)</c> wrapping, and <c>::text</c> cast.
    /// </summary>
    public static string FormatJsonArrayAggSql(
        string elementSql,
        string? orderBySql = null,
        bool coalesceEmptyArray = true,
        bool castToText = false)
    {
        var agg = string.IsNullOrWhiteSpace(orderBySql)
            ? $"jsonb_agg({elementSql})"
            : $"jsonb_agg({elementSql} ORDER BY {orderBySql})";

        if (!coalesceEmptyArray)
        {
            return castToText ? $"({agg})::text" : agg;
        }

        var coalesced = $"coalesce({agg}, '[]'::jsonb)";
        return castToText ? $"{coalesced}::text" : coalesced;
    }

    protected internal override void FormatJsonObject(ref ValueStringBuilder builder, JsonObjectExpression json, SqlEmitterContext context)
    {
        if (json.Fields.Count == 0)
        {
            builder.Append("'{}'::jsonb");
            return;
        }

        for (int i = 0; i < json.Fields.Count; i++)
        {
            int posInChunk = i % MaxJsonObjectFieldsPerChunk;
            if (posInChunk == 0)
            {
                if (i > 0) builder.Append(") || ");
                builder.Append("jsonb_build_object(");
            }
            else
            {
                builder.Append(", ");
            }

            JsonExpressionEmitter.AppendJsonKeyLiteral(ref builder, json.Fields[i].Key);
            builder.Append(", ");
            GenerateExpression(json.Fields[i].Value, ref builder, context);
        }

        builder.Append(')');
    }

    protected internal override void FormatJsonArrayAgg(ref ValueStringBuilder builder, JsonArrayAggExpression json, SqlEmitterContext context)
    {
        if (json.CoalesceEmptyArray)
        {
            builder.Append("COALESCE(");
        }

        builder.Append("jsonb_agg(");
        GenerateExpression(json.Element, ref builder, context);
        if (json.OrderBy is { Count: > 0 } orderBy)
        {
            JsonExpressionEmitter.FormatJsonOrderBy(this, ref builder, orderBy, context);
        }
        builder.Append(')');

        if (json.CoalesceEmptyArray)
        {
            builder.Append(", '[]'::jsonb)");
        }
    }
}
