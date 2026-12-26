namespace TrinoSqlEngine.Ast.Generators;

using System;
using System.Linq;
using TrinoSqlEngine;
using System.Collections.Frozen;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Oracle Database code generator (Oracle 12c+ / 23c).
/// Handles double-quoted identifiers with uppercase folding for unquoted identifiers,
/// parameter placeholders (:p1, budget 1000), omission of AS keyword in FROM clause table aliases,
/// 1/0 and (1=1)/(1=0) booleans, and OFFSET ... ROWS FETCH NEXT ... ROWS ONLY pagination.
/// </summary>
public sealed class OracleDialectGenerator : SqlDialectGeneratorBase
{
    public override TargetSqlDialect TargetDialect => TargetSqlDialect.Oracle;

    protected override string SubstringFunctionName => "SUBSTR";
    protected override SubqueryFenceStyle FenceStyle => SubqueryFenceStyle.OracleWhereRowNum;

    // The inline structural positions of this generator are registered with the emitter context.
    protected override bool BindLiterals => true;

    protected override string? FromlessSource => "DUAL";

    /// <summary>
    /// Oracle MERGE: the ON condition is parenthesized, a clause condition is the WHERE of the clause (there is no WHEN ... AND),
    /// and at most one UPDATE and one INSERT clause exist. A stand-alone DELETE clause cannot be expressed with the same semantics
    /// (Oracle deletes only rows it just updated), so the capability validator rejects it before emission; this generator refuses it
    /// again as a second line (fail closed).
    /// </summary>
    protected override void GenerateMerge(MergeStatement merge, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (merge.Clauses.Any(c => c is MergeDeleteClause) ||
            merge.Clauses.Count(c => c is MergeUpdateClause) > 1 || merge.Clauses.Count(c => c is MergeInsertClause) > 1)
        {
            throw UnsupportedConstruct("MERGE with a DELETE clause or repeated WHEN clause kinds", TargetDialect);
        }

        builder.Append("MERGE INTO ");
        GenerateTableSource(merge.Target, ref builder, context);
        builder.Append(" USING ");
        GenerateTableSource(merge.Source, ref builder, context);
        builder.Append(" ON (");
        GenerateMergePredicate(merge.On, ref builder, context);
        builder.Append(')');
        foreach (var clause in merge.Clauses)
        {
            builder.Append(' ');
            switch (clause)
            {
                case MergeUpdateClause update:
                    builder.Append("WHEN MATCHED THEN UPDATE SET ");
                    GenerateAssignments(update.Assignments, ref builder, context);
                    GenerateOracleClauseWhere(update.Condition, ref builder, context);
                    break;
                case MergeInsertClause insert:
                    builder.Append("WHEN NOT MATCHED THEN INSERT ");
                    GenerateMergeInsertBody(insert, ref builder, context);
                    GenerateOracleClauseWhere(insert.Condition, ref builder, context);
                    break;
                default:
                    throw UnsupportedConstruct($"MERGE clause {clause.GetType().Name}", TargetDialect);
            }
        }
    }

    private void GenerateOracleClauseWhere(Expression? condition, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (condition is null) return;
        builder.Append(" WHERE ");
        GenerateMergePredicate(condition, ref builder, context);
    }

    /// <summary>
    /// Trino function names with a different Oracle name or arity: <c>strpos(s, t)</c> is <c>INSTR(s, t)</c> (same argument order),
    /// <c>concat</c> with three or more arguments nests the two-argument <c>CONCAT</c>, <c>substring</c> is <c>SUBSTR</c>,
    /// <c>octet_length</c> is <c>LENGTHB</c>, <c>char_length</c> and <c>character_length</c> are <c>LENGTH</c> and
    /// <c>log10(x)</c> is <c>LOG(10, x)</c>. Other functions pass through. NULL handling of <c>CONCAT</c> is backend semantics
    /// (Oracle treats NULL as the empty string).
    /// </summary>
    protected override void GenerateFunctionCall(FunctionCallExpression fn, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (fn.Name.Parts.Count == 1 && !fn.Name.Parts[0].IsQuoted && fn.Window == null && fn.Filter == null && !fn.Distinct && !fn.IsStar)
        {
            int count = fn.Arguments.Count;
            switch (fn.Name.Parts[0].Value.ToLowerInvariant())
            {
                case "strpos" when count == 2:
                    base.GenerateFunctionCall(fn with { Name = new SqlQualifiedName("INSTR") }, ref builder, context);
                    return;
                case "concat" when count > 2:
                    Expression nested = fn.Arguments[0];
                    for (int i = 1; i < count; i++)
                    {
                        nested = new FunctionCallExpression(new SqlQualifiedName("CONCAT"), new[] { nested, fn.Arguments[i] }, false, null, false, null, null);
                    }

                    GenerateExpression(nested, ref builder, context);
                    return;
                case "substr" or "substring" when count is 2 or 3:
                    FormatSubstring(
                        ref builder,
                        new SubstringExpression(fn.Arguments[0], fn.Arguments[1], count == 3 ? fn.Arguments[2] : null),
                        context);
                    return;
                case "ceiling" when count == 1:
                    base.GenerateFunctionCall(fn with { Name = new SqlQualifiedName("CEIL") }, ref builder, context);
                    return;
                case "octet_length" when count == 1:
                    base.GenerateFunctionCall(fn with { Name = new SqlQualifiedName("LENGTHB") }, ref builder, context);
                    return;
                case "char_length" or "character_length" when count == 1:
                    base.GenerateFunctionCall(fn with { Name = new SqlQualifiedName("LENGTH") }, ref builder, context);
                    return;
                case "log10" when count == 1:
                    builder.Append("LOG(");
                    AppendStructural(ref builder, context, "10");
                    builder.Append(", ");
                    GenerateExpression(fn.Arguments[0], ref builder, context);
                    builder.Append(')');
                    return;
            }
        }

        base.GenerateFunctionCall(fn, ref builder, context);
    }

    /// <summary>Wunsch 4: Oracle has no IS DISTINCT FROM; DECODE treats two NULLs as equal.</summary>
    protected override void FormatIsDistinctFrom(ref ValueStringBuilder builder, IsDistinctFromExpression dist, SqlEmitterContext context)
    {
        builder.Append("DECODE(");
        GenerateExpression(dist.Left, ref builder, context);
        builder.Append(", ");
        GenerateExpression(dist.Right, ref builder, context);
        AppendStructural(ref builder, context, dist.IsNotDistinctFrom ? ", 0, 1) = 0" : ", 0, 1) = 1");
    }

    /// <summary>Wunsch 4: Oracle spellings (VARCHAR2, NUMBER, BINARY_DOUBLE); no BOOLEAN or TIME before 23ai.</summary>
    protected override string FormatTypeName(TrinoType type) => type.Name switch
    {
        "double" or "double precision" => "BINARY_DOUBLE",
        "real" => "BINARY_FLOAT",
        "varchar" => "VARCHAR2" + (type.Arguments ?? "(4000)"),
        "char" => "CHAR" + type.Arguments,
        "tinyint" => "NUMBER(3)",
        "smallint" => "NUMBER(5)",
        "integer" or "int" => "NUMBER(10)",
        "bigint" => "NUMBER(19)",
        "decimal" or "numeric" => "NUMBER" + type.Arguments,
        "date" => "DATE",
        "timestamp" => "TIMESTAMP" + type.Arguments + (type.WithTimeZone ? " WITH TIME ZONE" : string.Empty),
        _ => throw UnsupportedConstruct($"CAST(… AS {type.Normalized})", TargetDialect)
    };

    /// <summary>Oracle's CURRENT_DATE carries a time of day; Oracle has no TIME type.</summary>
    protected override void FormatCurrentDateTime(ref ValueStringBuilder builder, CurrentDateTimeKind kind, SqlEmitterContext context)
    {
        builder.Append(kind switch
        {
            CurrentDateTimeKind.CurrentDate => "TRUNC(CURRENT_DATE)",
            CurrentDateTimeKind.CurrentTimestamp => "CURRENT_TIMESTAMP",
            CurrentDateTimeKind.LocalTimestamp => "LOCALTIMESTAMP",
            _ => throw UnsupportedConstruct("current_time/localtime (no TIME type)", TargetDialect)
        });
    }

    protected override void FormatPosition(ref ValueStringBuilder builder, PositionExpression position, SqlEmitterContext context) =>
        FormatInstr(ref builder, position, context);

    /// <summary>Oracle <c>SUBSTR(s, 0[, len])</c> treats 0 as 1; Trino returns <c>''</c>.</summary>
    protected override void FormatSubstring(ref ValueStringBuilder builder, SubstringExpression substring, SqlEmitterContext context)
    {
        if (TryGetIntegerLiteral(substring.Start, out long start) && start == 0)
        {
            AppendConstantFragment(ref builder, context, "''");
            return;
        }

        base.FormatSubstring(ref builder, substring, context);
    }

    /// <summary>
    /// Wunsch 4: Oracle EXTRACT knows YEAR…SECOND (time fields only from TIMESTAMP); quarter, ISO week and day of year via
    /// TO_CHAR. The day of week depends on NLS settings and is rejected.
    /// </summary>
    protected override void FormatExtract(ref ValueStringBuilder builder, string field, Expression source, SqlEmitterContext context)
    {
        switch (field)
        {
            case "YEAR" or "MONTH" or "DAY":
                builder.Append("EXTRACT(");
                builder.Append(field);
                builder.Append(" FROM ");
                GenerateExpression(source, ref builder, context);
                builder.Append(')');
                return;
            case "HOUR" or "MINUTE" or "SECOND":
                builder.Append("EXTRACT(");
                builder.Append(field);
                builder.Append(" FROM CAST(");
                GenerateExpression(source, ref builder, context);
                builder.Append(" AS TIMESTAMP))");
                return;
            case "QUARTER" or "WEEK" or "DAY_OF_YEAR":
                builder.Append("TO_NUMBER(TO_CHAR(");
                GenerateExpression(source, ref builder, context);
                builder.Append(", ");
                AppendConstantFragment(ref builder, context, field switch { "QUARTER" => "'Q'", "WEEK" => "'IW'", _ => "'DDD'" });
                builder.Append("))");
                return;
            default:
                throw UnsupportedExtract(field, TargetDialect);
        }
    }

    /// <summary>Wunsch 4: Oracle has DATE and TIMESTAMP literals but no TIME type.</summary>
    protected override void FormatTypedLiteral(ref ValueStringBuilder builder, TypedLiteralExpression literal, SqlEmitterContext context)
    {
        if (literal.Kind == TypedLiteralKind.Time)
        {
            throw new TrinoSqlEngine.Ast.Builder.AstBuildException("SQL construct TIME literal is not supported for Oracle (no TIME type).");
        }

        if (!context.IsBound)
        {
            base.FormatTypedLiteral(ref builder, literal, context);
            return;
        }

        var (value, type) = ParseTypedLiteralValue(literal);
        builder.Append("CAST(");
        builder.Append(context.BindValue(value, type, ParameterOrigin.QueryLiteral));
        builder.Append(literal.Kind == TypedLiteralKind.Date ? " AS DATE)" : " AS TIMESTAMP)");
    }

    protected override void FormatIntervalLiteral(ref ValueStringBuilder builder, IntervalLiteralExpression interval, SqlEmitterContext context)
    {
        if (!context.IsBound)
        {
            base.FormatIntervalLiteral(ref builder, interval, context);
            return;
        }

        // NUMTODSINTERVAL has no MONTH or YEAR field and an interval value cannot be emitted as a literal: no bound form.
        // (x +/- INTERVAL with TranslateTrinoDateFunctions never reaches this method; it becomes a date_add node.)
        throw NoBoundForm("INTERVAL literal", TargetDialect);
    }


    /// <summary>
    /// Calendar-month addition with Trino semantics. <c>ADD_MONTHS</c> keeps an end-of-month source at the end of the target month
    /// (<c>2026-02-28 + 1 month = 2026-03-31</c>), Trino keeps the day (<c>2026-03-28</c>). A simple operand is re-emitted to correct the
    /// day; a compound operand is emitted once (plain <c>ADD_MONTHS</c>) so nested calls never multiply the operand text.
    /// </summary>
    private void AppendAddMonths(ref ValueStringBuilder builder, Expression source, long months, SqlEmitterContext context)
    {
        string Months() => context.IsBound ? BindInteger(months, context) : months.ToString(System.Globalization.CultureInfo.InvariantCulture);

        void Added(ref ValueStringBuilder b)
        {
            b.Append("ADD_MONTHS(");
            GenerateExpression(source, ref b, context);
            b.Append(", ");
            b.Append(Months());
            b.Append(')');
        }

        if (!IsSimpleDateOperand(source))
        {
            Added(ref builder);
            return;
        }

        // (r - (EXTRACT(DAY FROM r) - LEAST(EXTRACT(DAY FROM x), EXTRACT(DAY FROM LAST_DAY(r))))) with r = ADD_MONTHS(x, n)
        builder.Append('(');
        Added(ref builder);
        builder.Append(" - (EXTRACT(DAY FROM ");
        Added(ref builder);
        builder.Append(") - LEAST(EXTRACT(DAY FROM ");
        GenerateExpression(source, ref builder, context);
        builder.Append("), EXTRACT(DAY FROM LAST_DAY(");
        Added(ref builder);
        builder.Append(")))))");
    }

    private static bool IsSimpleDateOperand(Expression source) => source switch
    {
        ColumnReference or LiteralExpression or ParameterReference or TypedLiteralExpression => true,
        CastExpression cast => IsSimpleDateOperand(cast.Operand),
        _ => false
    };

    /// <summary>
    /// Virtual filters (phase 7b): <c>ADD_MONTHS</c> for month, quarter and year (calendar months), otherwise
    /// <c>(x + NUMTODSINTERVAL(n, 'UNIT'))</c>; a week is seven days.
    /// </summary>
    protected override void FormatDateAdd(ref ValueStringBuilder builder, DateUnit unit, long amount, Expression source, SqlEmitterContext context)
    {
        string Amount(long n) => context.IsBound ? BindInteger(n, context) : n.ToString(System.Globalization.CultureInfo.InvariantCulture);

        if (unit is DateUnit.Month or DateUnit.Quarter or DateUnit.Year)
        {
            // The amount is bounded by the AST builder, so the month count cannot overflow.
            long months = unit == DateUnit.Year ? checked(amount * 12) : unit == DateUnit.Quarter ? checked(amount * 3) : amount;
            AppendAddMonths(ref builder, source, months, context);
            return;
        }

        (long value, string field) = unit == DateUnit.Week ? (amount * 7, "DAY") : (amount, DateUnitName(unit).ToUpperInvariant());
        builder.Append('(');
        GenerateExpression(source, ref builder, context);
        builder.Append(" + NUMTODSINTERVAL(");
        builder.Append(Amount(value));
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, "'" + field + "'");
        builder.Append("))");
    }

    /// <summary>Virtual filters (phase 7b): <c>TRUNC(x, 'format')</c>; Oracle cannot truncate to the second.</summary>
    protected override void FormatDateTrunc(ref ValueStringBuilder builder, DateUnit unit, Expression source, SqlEmitterContext context)
    {
        string format = unit switch
        {
            DateUnit.Minute => "MI",
            DateUnit.Hour => "HH24",
            DateUnit.Day => "DD",
            DateUnit.Week => "IW",
            DateUnit.Month => "MM",
            DateUnit.Quarter => "Q",
            DateUnit.Year => "YYYY",
            _ => throw UnsupportedDateFunction("date_trunc", unit, TargetDialect)
        };
        builder.Append("TRUNC(");
        GenerateExpression(source, ref builder, context);
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, "'" + format + "'");
        builder.Append(')');
    }

    protected override string TableAliasKeyword => " ";

    // ---- typed column masks ----

    private static readonly System.Text.RegularExpressions.Regex NativeTypeRegex = new(
        @"\A(?<name>[a-z][a-z0-9_]*(?: [a-z][a-z0-9_]*)*?)(?:\((?<args>[0-9]{1,4}(?:, ?[0-9]{1,4})?)\)(?<zone> with(?: local)? time zone)?)?\z",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly System.Collections.Frozen.FrozenSet<string> NumericOrTemporalTypes = new[]
    {
        "number", "integer", "int", "smallint", "float", "binary_double", "binary_float", "date", "timestamp",
        "timestamp with time zone", "timestamp with local time zone", "raw"
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly System.Collections.Frozen.FrozenSet<string> TextTypes = new[]
    {
        "varchar2", "nvarchar2", "char", "nchar", "varchar", "clob", "nclob"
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

        // Oracle writes the precision of a timestamp before its zone: TIMESTAMP(6) WITH TIME ZONE.
        string zone = match.Groups["zone"].Value.ToLowerInvariant();
        string name = match.Groups["name"].Value.ToLowerInvariant();
        bool numeric = NumericOrTemporalTypes.Contains(name + zone);
        if (!numeric && !TextTypes.Contains(name))
        {
            throw new System.Security.SecurityException("The catalog data type of a masked column is not permitted.");
        }

        string args = match.Groups["args"].Success ? "(" + match.Groups["args"].Value.Replace(" ", string.Empty, StringComparison.Ordinal) + ")" : string.Empty;
        return (name.ToUpperInvariant() + args + zone.ToUpperInvariant(), numeric);
    }

    // Mask templates contain reviewed constants (types with digits) and markers; they are registered as structural text.
    private static void Put(ref ValueStringBuilder builder, SqlEmitterContext context, params ReadOnlySpan<string> parts)
    {
        int start = builder.Length;
        foreach (var part in parts) builder.Append(part);
        context.RegisterInlineNumericPosition(start, builder.Length - start);
    }

    protected override void FormatMask(ref ValueStringBuilder builder, MaskExpression mask, SqlEmitterContext context)
    {
        var (type, numeric) = NativeType(mask.DataType);
        string column = "\"" + mask.Column.Name.SimpleName.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        var args = mask.Arguments;

        switch (mask.Kind)
        {
            case Governance.MaskKind.Nullify:
                AppendStructural(ref builder, context, "CAST(NULL AS " + type + ")");
                break;

            case Governance.MaskKind.Redact:
                if (numeric)
                {
                    AppendStructural(ref builder, context, "CAST(NULL AS " + type + ")");
                }
                else
                {
                    builder.Append("CAST(");
                    builder.Append(context.BindPolicy(args.Constant ?? throw MissingArgument(mask, "Constant")));
                    AppendStructural(ref builder, context, " AS VARCHAR2(4000))");
                }

                break;

            case Governance.MaskKind.Constant:
                builder.Append("CAST(");
                builder.Append(context.BindPolicy(args.Constant ?? throw MissingArgument(mask, "Constant")));
                AppendStructural(ref builder, context, " AS " + type + ")");
                break;

            case Governance.MaskKind.PartialMask:
            {
                // GREATEST(n, 0): a negative count must not make SUBSTR count from the other end.
                string prefix = "GREATEST(CAST(" + context.BindPolicy(args.KeepPrefix ?? throw MissingArgument(mask, "KeepPrefix")) + " AS NUMBER(10)), ";
                string suffix = "GREATEST(CAST(" + context.BindPolicy(args.KeepSuffix ?? throw MissingArgument(mask, "KeepSuffix")) + " AS NUMBER(10)), ";
                string maskChar = "CAST(" + context.BindPolicy(args.MaskChar ?? throw MissingArgument(mask, "MaskChar")) + " AS VARCHAR2(4000))";

                void Clamped(ref ValueStringBuilder b, string head)
                {
                    AppendStructural(ref b, context, head);
                    AppendInlineInteger(ref b, 0, context);
                    b.Append(')');
                }

                void Keep(ref ValueStringBuilder b)
                {
                    b.Append('(');
                    Clamped(ref b, prefix);
                    b.Append(" + ");
                    Clamped(ref b, suffix);
                    b.Append(')');
                }

                // LENGTH/SUBSTR/RPAD: RPAD(c, n, c) repeats the mask character; SUBSTR(x, len - s + 1, s) is the last s characters
                // (and NULL for s = 0, which || treats as empty).
                Put(ref builder, context, "CASE WHEN ", column, " IS NULL THEN NULL WHEN LENGTH(", column, ") <= ");
                Keep(ref builder);
                Put(ref builder, context, " THEN RPAD(", maskChar, ", ");
                AppendInlineInteger(ref builder, 5, context);
                Put(ref builder, context, ", ", maskChar, ") ELSE SUBSTR(", column, ", ");
                AppendInlineInteger(ref builder, 1, context);
                Put(ref builder, context, ", ");
                Clamped(ref builder, prefix);
                Put(ref builder, context, ") || RPAD(", maskChar, ", LENGTH(", column, ") - ");
                Keep(ref builder);
                Put(ref builder, context, ", ", maskChar, ") || SUBSTR(", column, ", LENGTH(", column, ") - ");
                Clamped(ref builder, suffix);
                Put(ref builder, context, " + ");
                AppendInlineInteger(ref builder, 1, context);
                Put(ref builder, context, ", ");
                Clamped(ref builder, suffix);
                builder.Append(") END");
                break;
            }

            case Governance.MaskKind.GeoJitter:
            {
                int decimals = Math.Clamp(args.Decimals ?? 2, 0, 6);
                Put(ref builder, context, "CASE WHEN ", column, " IS NULL OR ", column, " = ");
                AppendStructural(ref builder, context, "0.0");
                Put(ref builder, context, " THEN ", column, " ELSE ROUND(", column, ", ");
                AppendInlineInteger(ref builder, decimals, context);
                builder.Append(") END");
                break;
            }

            case Governance.MaskKind.TruncateDate:
            {
                string fmt = (args.TruncateUnit ?? throw MissingArgument(mask, "TruncateUnit")) switch
                {
                    Governance.MaskDateTruncateUnit.Year => "'YYYY'",
                    Governance.MaskDateTruncateUnit.Month => "'MM'",
                    Governance.MaskDateTruncateUnit.Day => "'DD'",
                    _ => throw UnsupportedConstruct($"column mask {mask.Kind}", TargetDialect)
                };
                builder.Append("CAST(TRUNC(");
                builder.Append(column);
                builder.Append(", ");
                AppendConstantFragment(ref builder, context, fmt);
                AppendStructural(ref builder, context, ") AS " + type + ")");
                break;
            }

            case Governance.MaskKind.BucketNumber:
            {
                string width = context.BindPolicy(args.BucketWidth ?? throw MissingArgument(mask, "BucketWidth"));
                string calc = type.StartsWith("BINARY_", StringComparison.Ordinal) || type.StartsWith("FLOAT", StringComparison.Ordinal)
                    ? "BINARY_DOUBLE"
                    : "NUMBER";
                Put(ref builder, context, "CAST(FLOOR(CAST(", column, " AS ", calc, ") / CAST(", width, " AS ", calc, ")) * CAST(", width, " AS ", calc, ") AS ", type, ")");
                break;
            }

            case Governance.MaskKind.RoundNumber:
            {
                string digits = context.BindPolicy(args.RoundDigits ?? throw MissingArgument(mask, "RoundDigits"));
                builder.Append("CAST(ROUND(");
                builder.Append(column);
                builder.Append(", CAST(");
                builder.Append(digits);
                AppendStructural(ref builder, context, " AS NUMBER(10))) AS " + type + ")");
                break;
            }

            case Governance.MaskKind.EmailDomain:
            {
                builder.Append("CASE WHEN ");
                builder.Append(column);
                builder.Append(" IS NULL THEN NULL WHEN INSTR(");
                builder.Append(column);
                builder.Append(", ");
                AppendConstantFragment(ref builder, context, "'@'");
                builder.Append(") > ");
                AppendInlineInteger(ref builder, 1, context);
                builder.Append(" AND INSTR(");
                builder.Append(column);
                builder.Append(", ");
                AppendConstantFragment(ref builder, context, "'@'");
                builder.Append(") < LENGTH(");
                builder.Append(column);
                builder.Append(") THEN ");
                AppendConstantFragment(ref builder, context, "'***@'");
                builder.Append(" || SUBSTR(");
                builder.Append(column);
                builder.Append(", INSTR(");
                builder.Append(column);
                builder.Append(", ");
                AppendConstantFragment(ref builder, context, "'@'");
                builder.Append(") + ");
                AppendInlineInteger(ref builder, 1, context);
                builder.Append(") ELSE ");
                AppendConstantFragment(ref builder, context, "'***@***'");
                builder.Append(" END");
                break;
            }

            default:
                // HMAC and Tokenize need DBMS_CRYPTO (InDbHmac = false by default): the compiler degrades them to Redact before emission.
                throw UnsupportedConstruct($"column mask {mask.Kind}", TargetDialect);
        }
    }

    private static System.Security.SecurityException MissingArgument(MaskExpression mask, string argument) =>
        new($"The {mask.Kind} mask requires the {argument} argument.");

    public override void FormatIdentifier(ref ValueStringBuilder builder, SqlIdentifier identifier, SqlEmitterContext context)
    {
        builder.Append('"');
        // The reserved target alias is defined unquoted by the security rewriter (folded to upper case) and referenced quoted in lower case by the
        // typed policy builders; both spellings must name the same alias (issue #107 , found by the Oracle alias test). The name is reserved
        // (user SQL cannot contain the autheris_ prefix), so one canonical spelling for every occurrence is safe.
        string val = string.Equals(identifier.Value, RowFilterAliases.Target, StringComparison.OrdinalIgnoreCase)
            ? RowFilterAliases.Target.ToUpperInvariant()
            : identifier.IsQuoted ? identifier.Value : identifier.Value.ToUpperInvariant();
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
        if (context.InPredicateContext)
        {
            builder.Append(value ? "(1 = 1)" : "(1 = 0)");
        }
        else
        {
            builder.Append(value ? '1' : '0');
        }
    }

    public override void GenerateExpression(Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        // Oracle has no array type: ARRAY[...] and x[i] have no form. Rejected with the typed not-supported error.
        if (expression is SubscriptExpression or ArrayConstructorExpression)
        {
            throw NoBoundForm("array constructors and subscripts", TargetDialect);
        }

        if (context.InProjectionContext && IsPredicateExpression(expression))
        {
            builder.Append("CASE WHEN ");
            GenerateProjectedPredicateOnce(expression, ref builder, context);
            if (ProjectedPredicates.CanBeNull(expression))
            {
                // An unknown predicate stays NULL, as in the source dialect: 1 when true, 0 when NOT true, NULL otherwise.
                AppendStructural(ref builder, context, " THEN 1 WHEN NOT (");
                GenerateProjectedPredicateOnce(expression, ref builder, context);
                AppendStructural(ref builder, context, ") THEN 0 END");
            }
            else
            {
                AppendStructural(ref builder, context, " THEN 1 ELSE 0 END");
            }

            return;
        }

        GenerateJsonOrBase(expression, ref builder, context);
    }

    private void GenerateProjectedPredicateOnce(Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        bool prevProj = context.InProjectionContext;
        bool prevPred = context.InPredicateContext;
        context.InProjectionContext = false;
        context.InPredicateContext = true;
        GenerateJsonOrBase(expression, ref builder, context);
        context.InProjectionContext = prevProj;
        context.InPredicateContext = prevPred;
    }

    /// <summary>#1966: the JSON functions have their own form on this dialect; everything else is the base emission.</summary>
    private void GenerateJsonOrBase(Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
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

    protected override bool RequiresCustomBinaryFormat(BinaryExpression b) =>
        b.Operator == BinaryOperator.Modulo || (b.Operator == BinaryOperator.Divide && b.IsIntegralDivision);

    protected override void FormatBinaryExpression(ref ValueStringBuilder builder, BinaryExpression b, SqlEmitterContext context)
    {
        if (b.Operator == BinaryOperator.Modulo)
        {
            builder.Append("MOD(");
            GenerateExpression(b.Left, ref builder, context);
            builder.Append(", ");
            GenerateExpression(b.Right, ref builder, context);
            builder.Append(')');
            return;
        }

        if (b.Operator == BinaryOperator.Divide && b.IsIntegralDivision)
        {
            builder.Append("TRUNC(");
            FormatStandardBinary(ref builder, b, context);
            builder.Append(')');
            return;
        }

        base.FormatBinaryExpression(ref builder, b, context);
    }

    private static bool IsPredicateExpression(Expression expr) => expr switch
    {
        BinaryExpression b => b.Operator is BinaryOperator.Equal or BinaryOperator.NotEqual or
                                           BinaryOperator.LessThan or BinaryOperator.LessThanOrEqual or
                                           BinaryOperator.GreaterThan or BinaryOperator.GreaterThanOrEqual or
                                           BinaryOperator.And or BinaryOperator.Or,
        UnaryExpression u => u.Operator is UnaryOperator.Not or UnaryOperator.IsNull or UnaryOperator.IsNotNull,
        LikeExpression => true,
        InListExpression => true,
        InSubqueryExpression => true,
        BetweenExpression => true,
        ExistsExpression => true,
        JsonExistsExpression => true,
        IsDistinctFromExpression => true,
        _ => false
    };

    /// <summary>
    /// #1966: native <c>JSON_VALUE</c> with the Trino defaults spelled out. The path is a literal (Oracle requires one). RETURNING BOOLEAN needs
    /// Oracle 23ai, which the gateway does not model, so it is refused.
    /// </summary>
    private void FormatJsonValue(ref ValueStringBuilder builder, JsonValueExpression json, SqlEmitterContext context)
    {
        if (json.ReturningType == JsonValueReturningTypes.Boolean)
        {
            throw UnsupportedConstruct("JSON_VALUE RETURNING boolean", TargetDialect, TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.JsonValue);
        }

        builder.Append("JSON_VALUE(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path));
        builder.Append(" RETURNING ");
        AppendStructural(ref builder, context, FormatTypeName(ParseTypeName(json.ReturningType ?? JsonValueReturningTypes.Varchar)));
        builder.Append(" NULL ON EMPTY NULL ON ERROR)");
    }

    /// <summary>#1966: native <c>JSON_EXISTS</c> condition with the Trino default <c>FALSE ON ERROR</c>.</summary>
    private void FormatJsonExists(ref ValueStringBuilder builder, JsonExistsExpression json, SqlEmitterContext context)
    {
        builder.Append("JSON_EXISTS(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path));
        builder.Append(" FALSE ON ERROR)");
    }

    protected override void GenerateWithClause(WithClause with, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        builder.Append("WITH ");
        // Oracle does not support the RECURSIVE keyword on CTE definitions
        for (int i = 0; i < with.Ctes.Count; i++)
        {
            if (i > 0) builder.Append(", ");
            var cte = with.Ctes[i];
            FormatIdentifier(ref builder, cte.Name, context);
            if (cte.ColumnAliases != null && cte.ColumnAliases.Count > 0)
            {
                builder.Append(" (");
                for (int j = 0; j < cte.ColumnAliases.Count; j++)
                {
                    if (j > 0) builder.Append(", ");
                    FormatIdentifier(ref builder, cte.ColumnAliases[j], context);
                }
                builder.Append(')');
            }
            builder.Append(" AS (");
            GenerateSelect(cte.Query, ref builder, context);
            builder.Append(')');
        }
    }

    protected override void GeneratePagination(PaginationClause pagination, OrderByClause? orderBy, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (pagination.WithTies && orderBy == null)
        {
            throw new TrinoSqlEngine.Ast.Builder.AstBuildException("FETCH … WITH TIES requires an ORDER BY clause.");
        }

        string tiesOrOnly = pagination.WithTies ? " ROWS WITH TIES" : " ROWS ONLY";

        if (pagination.Offset != null)
        {
            builder.Append("OFFSET ");
            GenerateStructuralInteger(pagination.Offset, ref builder, context);
            builder.Append(" ROWS");
            if (pagination.Limit != null)
            {
                builder.Append(" FETCH NEXT ");
                GenerateStructuralInteger(pagination.Limit, ref builder, context);
                builder.Append(tiesOrOnly);
            }
        }
        else if (pagination.Limit != null)
        {
            builder.Append("FETCH FIRST ");
            GenerateStructuralInteger(pagination.Limit, ref builder, context);
            builder.Append(tiesOrOnly);
        }
    }
}
