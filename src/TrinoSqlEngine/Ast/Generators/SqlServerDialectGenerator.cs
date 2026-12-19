namespace TrinoSqlEngine.Ast.Generators;

using System;
using System.Collections.Frozen;
using System.Globalization;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Microsoft SQL Server (T-SQL) code generator.
/// Handles [identifier] bracket quoting with ]] escaping, @p0 parameters (budget 2,100),
/// N'...' Unicode strings, synthetic ORDER BY (SELECT NULL) for OFFSET/FETCH, and boolean representations.
/// </summary>
public sealed partial class SqlServerDialectGenerator : SqlDialectGeneratorBase
{
    private readonly bool _nativeIsDistinctFrom;
    private readonly bool _jsonPathExists;

    /// <summary>Creates the generator for a SQL Server version; the default is the portable 2017 SQL.</summary>
    public SqlServerDialectGenerator(SqlServerVersion version = SqlServerVersion.Sql2017)
    {
        if (!Enum.IsDefined(version))
        {
            throw new ArgumentOutOfRangeException(nameof(version), "Unsupported SQL Server version.");
        }

        _nativeIsDistinctFrom = version >= SqlServerVersion.Sql2022;
        _jsonPathExists = version >= SqlServerVersion.Sql2022;
    }

    public override TargetSqlDialect TargetDialect => TargetSqlDialect.SqlServer;

    // every inline structural position of this generator is registered with the emitter context.
    protected override bool BindLiterals => true;

    protected override bool SupportsTryCast => true;
    protected override bool SupportsJoinUsing => false;
    protected override SubqueryFenceStyle FenceStyle => SubqueryFenceStyle.SqlServerOrderByNullOffsetZero;

    protected override bool EmitsTimeZoneConversion => true;

    /// <summary>
    /// <c>CAST(((ts) AT TIME ZONE from) AT TIME ZONE to AS datetime2)</c>: the first operator reads the plain value as local time of <c>from</c>, the second
    /// moves the instant to <c>to</c>, and the cast to <c>datetime2</c> keeps the local date and time and drops the offset. Both zones are bound (Windows ids).
    /// Under 2 arguments: <c>CAST((ts) AT TIME ZONE to AS datetime2)</c> converts a <c>datetimeoffset</c> directly to local wall clock.
    /// </summary>
    protected override void FormatConvertTimeZone(ref ValueStringBuilder builder, FunctionCallExpression fn, SqlEmitterContext context)
    {
        if (fn.Arguments.Count == 2)
        {
            builder.Append("CAST((");
            GenerateExpression(fn.Arguments[1], ref builder, context);
            builder.Append(") AT TIME ZONE ");
            AppendZoneArgument(ref builder, fn.Arguments[0], context);
            builder.Append(" AS ");
            AppendStructural(ref builder, context, "datetime2");
            builder.Append(')');
            return;
        }

        builder.Append("CAST(((");
        GenerateExpression(fn.Arguments[2], ref builder, context);
        builder.Append(") AT TIME ZONE ");
        AppendZoneArgument(ref builder, fn.Arguments[0], context);
        builder.Append(") AT TIME ZONE ");
        AppendZoneArgument(ref builder, fn.Arguments[1], context);
        builder.Append(" AS ");
        AppendStructural(ref builder, context, "datetime2");
        builder.Append(')');
    }

    protected override void FormatConvertTimeZoneZoned(ref ValueStringBuilder builder, FunctionCallExpression fn, SqlEmitterContext context) =>
        FormatConvertTimeZone(ref builder, fn, context);

    /// <summary>
    /// T-SQL requires a terminating semicolon after MERGE. It is appended exactly once, as the last character, and registered with
    /// the emitted-text checker, which allows a semicolon nowhere else (08 c).
    /// </summary>
    protected override void GenerateMerge(MergeStatement merge, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        base.GenerateMerge(merge, ref builder, context);
        int start = builder.Length;
        builder.Append(';');
        context.RegisterStatementTerminator(start);
    }

    /// <summary>
    /// IS [NOT] DISTINCT FROM needs SQL Server 2022 and is emitted natively only for it; every other version uses the INTERSECT form,
    /// which compares NULLs as equal on every version and returns the same true/false result.
    /// </summary>
    protected override void FormatIsDistinctFrom(ref ValueStringBuilder builder, IsDistinctFromExpression dist, SqlEmitterContext context)
    {
        if (_nativeIsDistinctFrom)
        {
            base.FormatIsDistinctFrom(ref builder, dist, context);
            return;
        }

        builder.Append(dist.IsNotDistinctFrom ? "EXISTS (SELECT " : "NOT EXISTS (SELECT ");
        GenerateExpression(dist.Left, ref builder, context);
        builder.Append(" INTERSECT SELECT ");
        GenerateExpression(dist.Right, ref builder, context);
        builder.Append(')');
    }

    /// <summary>Wunsch 4: T-SQL names; <c>timestamp</c> would be rowversion, so it maps to datetime2.</summary>
    protected override string FormatTypeName(TrinoType type) => type.Name switch
    {
        "double" or "double precision" => "float",
        "boolean" => "bit",
        "timestamp" when type.WithTimeZone => "datetimeoffset" + type.Arguments,
        "timestamp" => "datetime2" + type.Arguments,
        "varchar" => "nvarchar" + (type.Arguments ?? "(max)"),
        "char" => "nchar" + (type.Arguments ?? "(1)"),
        "varbinary" => "varbinary" + (type.Arguments ?? "(max)"),
        "integer" => "int",
        "uuid" => "uniqueidentifier",
        "json" => "nvarchar(max)",
        "tinyint" or "smallint" or "int" or "bigint" or "real" or "decimal" or "numeric" or "date" or "time" when !type.WithTimeZone
            => type.Name + type.Arguments,
        _ => throw UnsupportedConstruct($"CAST(… AS {type.Normalized})", TargetDialect)
    };

    protected override void FormatCurrentDateTime(ref ValueStringBuilder builder, CurrentDateTimeKind kind, SqlEmitterContext context)
    {
        builder.Append(kind switch
        {
            CurrentDateTimeKind.CurrentDate => "CAST(SYSDATETIME() AS date)",
            CurrentDateTimeKind.CurrentTimestamp => "SYSDATETIMEOFFSET()",
            CurrentDateTimeKind.LocalTimestamp => "SYSDATETIME()",
            _ => "CAST(SYSDATETIME() AS time)"
        });
    }

    /// <summary>T-SQL SUBSTRING requires a length and diverges from Trino on <c>start &lt;= 0</c>.</summary>
    protected override void FormatSubstring(ref ValueStringBuilder builder, SubstringExpression substring, SqlEmitterContext context) =>
        FormatTrinoSubstring(ref builder, substring, SubstringFunctionName, "LEN", requireLength: true, context);

    /// <summary>
    /// TRIM(x) and TRIM(chars FROM x) exist from SQL Server 2017; LTRIM/RTRIM with characters only from 2022, so leading or
    /// trailing trims of characters other than spaces are rejected.
    /// </summary>
    protected override void FormatTrim(ref ValueStringBuilder builder, TrimExpression trim, SqlEmitterContext context)
    {
        if (trim.Specification != TrimSpecification.Both && trim.Characters != null)
        {
            throw UnsupportedConstruct("TRIM(LEADING|TRAILING chars FROM …)", TargetDialect);
        }

        builder.Append(trim.Specification switch
        {
            TrimSpecification.Leading => "LTRIM(",
            TrimSpecification.Trailing => "RTRIM(",
            _ => "TRIM("
        });
        if (trim.Characters != null)
        {
            GenerateExpression(trim.Characters, ref builder, context);
            builder.Append(" FROM ");
        }
        GenerateExpression(trim.Source, ref builder, context);
        builder.Append(')');
    }

    protected override void FormatPosition(ref ValueStringBuilder builder, PositionExpression position, SqlEmitterContext context)
    {
        builder.Append("CHARINDEX(");
        GenerateExpression(position.Needle, ref builder, context);
        builder.Append(", ");
        GenerateExpression(position.Haystack, ref builder, context);
        builder.Append(')');
    }

    /// <summary>Wunsch 4: T-SQL has no EXTRACT; DATEPART, with the ISO day of week independent of @@DATEFIRST.</summary>
    protected override void FormatExtract(ref ValueStringBuilder builder, string field, Expression source, SqlEmitterContext context)
    {
        if (field == "DAY_OF_WEEK")
        {
            builder.Append("((DATEPART(weekday, ");
            GenerateExpression(source, ref builder, context);
            AppendStructural(ref builder, context, ") + @@DATEFIRST + 5) % 7 + 1)");
            return;
        }

        string datepart = field switch
        {
            "YEAR" => "year",
            "QUARTER" => "quarter",
            "MONTH" => "month",
            "WEEK" => "iso_week",
            "DAY" => "day",
            "DAY_OF_YEAR" => "dayofyear",
            "HOUR" => "hour",
            "MINUTE" => "minute",
            "SECOND" => "second",
            "MILLISECOND" => "millisecond",
            "MICROSECOND" => "microsecond",
            _ => throw UnsupportedExtract(field, TargetDialect)
        };
        builder.Append("DATEPART(");
        builder.Append(datepart);
        builder.Append(", ");
        GenerateExpression(source, ref builder, context);
        builder.Append(')');
    }

    /// <summary>Wunsch 4: T-SQL GROUPING() takes one column; the multi-column bitmask is GROUPING_ID().</summary>
    protected override void FormatGroupingOperation(ref ValueStringBuilder builder, GroupingOperationExpression grouping, SqlEmitterContext context)
    {
        builder.Append(grouping.Columns.Count == 1 ? "GROUPING(" : "GROUPING_ID(");
        for (int i = 0; i < grouping.Columns.Count; i++)
        {
            if (i > 0) builder.Append(", ");
            GenerateExpression(grouping.Columns[i], ref builder, context);
        }
        builder.Append(')');
    }

    /// <summary>Wunsch 4: T-SQL has no DATE/TIMESTAMP literal syntax; <c>timestamp</c> would even mean rowversion.</summary>
    protected override void FormatTypedLiteral(ref ValueStringBuilder builder, TypedLiteralExpression literal, SqlEmitterContext context)
    {
        builder.Append("CAST(");
        if (context.IsBound)
        {
            var (value, type) = ParseTypedLiteralValue(literal);
            builder.Append(context.BindValue(value, type, ParameterOrigin.QueryLiteral));
        }
        else
        {
            FormatStringLiteral(ref builder, literal.Value, context);
        }
        builder.Append(literal.Kind switch
        {
            TypedLiteralKind.Date => " AS date)",
            TypedLiteralKind.Time => " AS time)",
            _ => " AS datetime2)"
        });
    }

    protected override void FormatIntervalLiteral(ref ValueStringBuilder builder, IntervalLiteralExpression interval, SqlEmitterContext context) =>
        throw new TrinoSqlEngine.Ast.Builder.AstBuildException($"SQL construct INTERVAL literal is not supported for {TargetDialect} (no interval type).");


    /// <summary>Virtual filters (phase 7b): <c>DATEADD(unit, n, x)</c>.</summary>
    protected override void FormatDateAdd(ref ValueStringBuilder builder, DateUnit unit, long amount, Expression source, SqlEmitterContext context)
    {
        builder.Append("DATEADD(");
        builder.Append(DateUnitName(unit));
        builder.Append(", ");
        builder.Append(context.IsBound ? BindInteger(amount, context) : amount.ToString(System.Globalization.CultureInfo.InvariantCulture));
        builder.Append(", ");
        GenerateExpression(source, ref builder, context);
        builder.Append(')');
    }

    /// <summary>
    /// Virtual filters (phase 7b): SQL Server before 2022 has no DATETRUNC. Day, month and year are rebuilt from the date
    /// parts as <c>datetimeoffset</c> (comparable with the <c>datetimeoffset</c> columns and SYSDATETIMEOFFSET()); other
    /// units are rejected.
    /// </summary>
    protected override void FormatDateTrunc(ref ValueStringBuilder builder, DateUnit unit, Expression source, SqlEmitterContext context)
    {
        switch (unit)
        {
            case DateUnit.Day:
                builder.Append("CAST(CAST(");
                GenerateExpression(source, ref builder, context);
                builder.Append(" AS date) AS datetimeoffset)");
                return;
            case DateUnit.Month:
                builder.Append("CAST(DATEFROMPARTS(YEAR(");
                GenerateExpression(source, ref builder, context);
                builder.Append("), MONTH(");
                GenerateExpression(source, ref builder, context);
                AppendStructural(ref builder, context, "), 1) AS datetimeoffset)");
                return;
            case DateUnit.Year:
                builder.Append("CAST(DATEFROMPARTS(YEAR(");
                GenerateExpression(source, ref builder, context);
                AppendStructural(ref builder, context, "), 1, 1) AS datetimeoffset)");
                return;
            case DateUnit.Hour:
                // #333: culture and session independent; no @@DATEFIRST, SET LANGUAGE, FORMAT or string conversions.
                builder.Append("CAST(DATEADD(hour, DATEPART(hour, ");
                GenerateExpression(source, ref builder, context);
                builder.Append("), CAST(CAST(");
                GenerateExpression(source, ref builder, context);
                AppendStructural(ref builder, context, " AS date) AS datetime2)) AS datetimeoffset)");
                return;
            case DateUnit.Week:
                // ISO Monday: 1900-01-01 was a Monday, so the distance modulo 7 does not depend on @@DATEFIRST or LANGUAGE.
                builder.Append("CAST(DATEADD(day, -((DATEDIFF(day, CAST(");
                AppendConstantFragment(ref builder, context, "'19000101'");
                builder.Append(" AS date), CAST(");
                GenerateExpression(source, ref builder, context);
                AppendStructural(ref builder, context, " AS date)) % 7 + 7) % 7), CAST(");
                GenerateExpression(source, ref builder, context);
                builder.Append(" AS date)) AS datetimeoffset)");
                return;
            case DateUnit.Quarter:
                builder.Append("CAST(DATEFROMPARTS(YEAR(");
                GenerateExpression(source, ref builder, context);
                builder.Append("), (MONTH(");
                GenerateExpression(source, ref builder, context);
                AppendStructural(ref builder, context, ") - 1) / 3 * 3 + 1, 1) AS datetimeoffset)");
                return;
            default:
                throw UnsupportedDateFunction("date_trunc", unit, TargetDialect);
        }
    }

    public override void FormatIdentifier(ref ValueStringBuilder builder, SqlIdentifier identifier, SqlEmitterContext context)
    {
        builder.Append('[');
        builder.Append(identifier.Value.Replace("]", "]]", StringComparison.Ordinal));
        builder.Append(']');
    }

    public override void FormatStringLiteral(ref ValueStringBuilder builder, string value, SqlEmitterContext context)
    {
        builder.Append("N'");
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

    protected override bool GreatestLeastAsPureCase => true;

    /// <summary>
    /// Trino function names with a different T-SQL name or argument order. Everything else passes through unchanged, so the
    /// database rejects what it does not know. Backend semantics are kept (LEN ignores trailing spaces: a semantic note).
    /// </summary>
    protected override void GenerateFunctionCall(FunctionCallExpression fn, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (fn.Name.Parts.Count == 1 && !fn.Name.Parts[0].IsQuoted)
        {
            // Pure renames keep DISTINCT, FILTER and OVER as they are (the aggregates are also used as window functions).
            string? renamed = fn.Name.Parts[0].Value.ToLowerInvariant() switch
            {
                "stddev" or "stddev_samp" => "STDEV",
                "stddev_pop" => "STDEVP",
                "variance" or "var_samp" => "VAR",
                "var_pop" => "VARP",
                _ => null
            };
            if (renamed is not null)
            {
                base.GenerateFunctionCall(fn with { Name = new SqlQualifiedName(renamed) }, ref builder, context);
                return;
            }

            if (fn.Name.Parts[0].Value.Equals("nth_value", StringComparison.OrdinalIgnoreCase))
            {
                // T-SQL has no NTH_VALUE.
                throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "nth_value on SQL Server");
            }
        }

        if (fn.Name.Parts.Count == 1 && !fn.Name.Parts[0].IsQuoted && fn.Window == null && fn.Filter == null)
        {
            switch (fn.Name.Parts[0].Value.ToLowerInvariant())
            {
                case "length" or "char_length" or "character_length" when fn.Arguments.Count == 1:
                    base.GenerateFunctionCall(fn with { Name = new SqlQualifiedName("LEN") }, ref builder, context);
                    return;
                case "ceil" when fn.Arguments.Count == 1:
                    base.GenerateFunctionCall(fn with { Name = new SqlQualifiedName("CEILING") }, ref builder, context);
                    return;
                case "substr" or "substring" when fn.Arguments.Count is 2 or 3 && !fn.Distinct:
                    // T-SQL has no SUBSTR and needs the length; FormatSubstring supplies the maximum length for the two-argument form.
                    FormatSubstring(ref builder, new SubstringExpression(fn.Arguments[0], fn.Arguments[1], fn.Arguments.Count == 3 ? fn.Arguments[2] : null), context);
                    return;
                case "replace" when fn.Arguments.Count == 2 && !fn.Distinct:
                    // Trino replace(s, search) removes the search string; T-SQL REPLACE needs the replacement (an empty bound string).
                    base.GenerateFunctionCall(fn with
                    {
                        Arguments = new[] { fn.Arguments[0], fn.Arguments[1], new LiteralExpression(string.Empty, LiteralType.String) }
                    }, ref builder, context);
                    return;
                case "mod" when fn.Arguments.Count == 2 && !fn.Distinct:
                    // T-SQL has no MOD; % keeps the sign of the dividend like Trino mod (integer and decimal operands only).
                    builder.Append("((");
                    GenerateExpression(fn.Arguments[0], ref builder, context);
                    builder.Append(") % (");
                    GenerateExpression(fn.Arguments[1], ref builder, context);
                    builder.Append("))");
                    return;
                case "round" when fn.Arguments.Count == 1 && !fn.Distinct:
                    // T-SQL ROUND needs the number of decimals.
                    builder.Append("ROUND(");
                    GenerateExpression(fn.Arguments[0], ref builder, context);
                    AppendStructural(ref builder, context, ", 0)");
                    return;
                case "ltrim" or "rtrim" or "trim" when fn.Arguments.Count == 2:
                    // LTRIM/RTRIM with a character set exist only from SQL Server 2022 and T-SQL TRIM has no second argument.
                    throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, $"{fn.Name.Parts[0].Value.ToLowerInvariant()} with two arguments on SQL Server");
                case "ln" when fn.Arguments.Count == 1 && !fn.Distinct:
                    // T-SQL has no LN; LOG(x) is the natural logarithm.
                    builder.Append("LOG(");
                    GenerateExpression(fn.Arguments[0], ref builder, context);
                    builder.Append(')');
                    return;
                case "log" when fn.Arguments.Count == 2 && !fn.Distinct:
                    // Trino log(base, x); T-SQL LOG(x, base) takes the base second.
                    builder.Append("LOG(");
                    GenerateExpression(fn.Arguments[1], ref builder, context);
                    builder.Append(", ");
                    GenerateExpression(fn.Arguments[0], ref builder, context);
                    builder.Append(')');
                    return;
                case "format" or "lpad" or "rpad" or "octet_length":
                    // No exact T-SQL equivalent: format differs between Trino printf and SQL Server .NET format strings; LPAD/RPAD truncate and repeat.
                    throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, $"{fn.Name.Parts[0].Value.ToLowerInvariant()} on SQL Server");
                case "iif" when fn.Arguments.Count == 3 && !fn.Distinct:
                    // T-SQL IIF takes a search condition; a projected predicate wrapped as CASE ... THEN 1 ELSE 0 is an int, which IIF rejects.
                    FormatFunctionName(ref builder, fn.Name, context);
                    builder.Append('(');
                    GeneratePredicate(fn.Arguments[0], ref builder, context);
                    for (int i = 1; i < 3; i++) { builder.Append(", "); GenerateExpression(fn.Arguments[i], ref builder, context); }
                    builder.Append(')');
                    return;
                case "strpos" when fn.Arguments.Count == 2 && !fn.Distinct:
                    builder.Append("CHARINDEX((");
                    GenerateExpression(fn.Arguments[1], ref builder, context);
                    builder.Append(") ");
                    AppendConstantFragment(ref builder, context, "COLLATE Latin1_General_BIN2");
                    builder.Append(", (");
                    GenerateExpression(fn.Arguments[0], ref builder, context);
                    builder.Append(") ");
                    AppendConstantFragment(ref builder, context, "COLLATE Latin1_General_BIN2");
                    builder.Append(')');
                    return;
            }
        }

        base.GenerateFunctionCall(fn, ref builder, context);
    }

    // ---- typed column masks ----

    private static readonly System.Text.RegularExpressions.Regex NativeTypeRegex = new(
        @"\A(?<name>[a-z][a-z0-9]*)(?:\((?<args>max|[0-9]{1,4}(?:, ?[0-9]{1,4})?)\))?\z",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly FrozenSet<string> NumericOrTemporalTypes = new[]
    {
        "int", "bigint", "smallint", "tinyint", "decimal", "numeric", "money", "smallmoney", "float", "real", "bit",
        "date", "datetime", "datetime2", "datetimeoffset", "smalldatetime", "time", "uniqueidentifier"
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string> TextAndBinaryTypes = new[]
    {
        "char", "varchar", "nchar", "nvarchar", "binary", "varbinary", "text", "ntext"
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// A catalog (SQL Server native) type name validated against a closed set; an unknown or malformed type fails closed.
    /// </summary>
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
        if (!numeric && !TextAndBinaryTypes.Contains(name))
        {
            throw new System.Security.SecurityException("The catalog data type of a masked column is not permitted.");
        }

        string args = match.Groups["args"].Success ? "(" + match.Groups["args"].Value.Replace(" ", string.Empty, StringComparison.Ordinal).ToLowerInvariant() + ")" : string.Empty;
        return (name + args, numeric);
    }

    protected override void FormatMask(ref ValueStringBuilder builder, MaskExpression mask, SqlEmitterContext context)
    {
        var (type, numeric) = NativeType(mask.DataType);
        string column = "[" + mask.Column.Name.SimpleName.Replace("]", "]]", StringComparison.Ordinal) + "]";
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
                    builder.Append(context.BindPolicy(args.Constant ?? throw MissingArgument(mask, "Constant")));
                }

                break;

            case Governance.MaskKind.Constant:
                builder.Append("CAST(");
                builder.Append(context.BindPolicy(args.Constant ?? throw MissingArgument(mask, "Constant")));
                AppendStructural(ref builder, context, " AS " + type + ")");
                break;

            case Governance.MaskKind.PartialMask:
            {
                // Clamp with a CASE instead of GREATEST so the mask also runs on SQL Server before 2022. A count above zero is kept, zero and
                // negative counts (LEFT/RIGHT would throw with Msg 536) become 0; the result equals GREATEST(n, 0) for every input.
                string prefixMarker = "CAST(" + context.BindPolicy(args.KeepPrefix ?? throw MissingArgument(mask, "KeepPrefix")) + " AS int)";
                string suffixMarker = "CAST(" + context.BindPolicy(args.KeepSuffix ?? throw MissingArgument(mask, "KeepSuffix")) + " AS int)";
                string maskChar = context.BindPolicy(args.MaskChar ?? throw MissingArgument(mask, "MaskChar"));

                void Clamped(ref ValueStringBuilder b, string marker)
                {
                    b.Append("CASE WHEN ");
                    b.Append(marker);
                    b.Append(" > ");
                    AppendInlineInteger(ref b, 0, context);
                    b.Append(" THEN ");
                    b.Append(marker);
                    b.Append(" ELSE ");
                    AppendInlineInteger(ref b, 0, context);
                    b.Append(" END");
                }

                void Keep(ref ValueStringBuilder b)
                {
                    b.Append('(');
                    Clamped(ref b, prefixMarker);
                    b.Append(" + ");
                    Clamped(ref b, suffixMarker);
                    b.Append(')');
                }

                Put(ref builder, "CASE WHEN ", column, " IS NULL THEN NULL WHEN LEN(", column, ") <= ");
                Keep(ref builder);
                Put(ref builder, " THEN REPLICATE(", maskChar, ", ");
                AppendInlineInteger(ref builder, 5, context);
                Put(ref builder, ") ELSE CONCAT(LEFT(", column, ", ");
                Clamped(ref builder, prefixMarker);
                Put(ref builder, "), REPLICATE(", maskChar, ", CASE WHEN LEN(", column, ") > ");
                Keep(ref builder);
                Put(ref builder, " THEN LEN(", column, ") - ");
                Keep(ref builder);
                Put(ref builder, " ELSE ");
                AppendInlineInteger(ref builder, 5, context);
                Put(ref builder, " END), RIGHT(", column, ", ");
                Clamped(ref builder, suffixMarker);
                builder.Append(")) END");
                break;
            }

            case Governance.MaskKind.Hmac:
            {
                // HMAC-SHA256 from two bound key pads (inner, outer); the algorithm literal is a reviewed constant (HASHBYTES needs one).
                string inner = context.BindPolicy(args.HmacKey ?? throw MissingArgument(mask, "HmacKey"));
                string outer = context.BindPolicy(args.HmacKeyOuter ?? throw MissingArgument(mask, "HmacKeyOuter"));
                AppendConstantFragment(ref builder, context, "CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ");
                builder.Append(outer);
                AppendConstantFragment(ref builder, context, " + HASHBYTES('SHA2_256', ");
                builder.Append(inner);
                AppendConstantFragment(ref builder, context, " + CAST(CAST(");
                builder.Append(column);
                AppendConstantFragment(ref builder, context, " AS NVARCHAR(MAX)) AS VARBINARY(MAX)))), 2)");
                break;
            }

            case Governance.MaskKind.GeoJitter:
            {
                int decimals = Math.Clamp(args.Decimals ?? 2, 0, 6);
                Put(ref builder, "CASE WHEN ", column, " IS NULL OR ", column, " = ");
                AppendStructural(ref builder, context, "0.0");
                Put(ref builder, " THEN ", column, " ELSE ROUND(", column, ", ");
                AppendInlineInteger(ref builder, decimals, context);
                builder.Append(") END");
                break;
            }

            case Governance.MaskKind.TruncateDate:
            {
                switch (args.TruncateUnit ?? throw MissingArgument(mask, "TruncateUnit"))
                {
                    case Governance.MaskDateTruncateUnit.Day:
                        Put(ref builder, "CAST(CAST(", column, " AS date)");
                        AppendStructural(ref builder, context, " AS " + type + ")");
                        break;
                    case Governance.MaskDateTruncateUnit.Month:
                        Put(ref builder, "CAST(DATEFROMPARTS(YEAR(", column, "), MONTH(", column, "), ");
                        AppendInlineInteger(ref builder, 1, context);
                        AppendStructural(ref builder, context, ") AS " + type + ")");
                        break;
                    case Governance.MaskDateTruncateUnit.Year:
                        Put(ref builder, "CAST(DATEFROMPARTS(YEAR(", column, "), ");
                        AppendInlineInteger(ref builder, 1, context);
                        builder.Append(", ");
                        AppendInlineInteger(ref builder, 1, context);
                        AppendStructural(ref builder, context, ") AS " + type + ")");
                        break;
                    default:
                        throw UnsupportedConstruct($"column mask {mask.Kind}", TargetDialect);
                }

                break;
            }

            case Governance.MaskKind.BucketNumber:
            {
                string width = context.BindPolicy(args.BucketWidth ?? throw MissingArgument(mask, "BucketWidth"));
                string calc = type.StartsWith("float", StringComparison.Ordinal) || type.StartsWith("real", StringComparison.Ordinal)
                    ? "float"
                    : "decimal(38, 10)";
                Put(ref builder, "CAST(FLOOR(CAST(", column, " AS ");
                AppendStructural(ref builder, context, calc);
                Put(ref builder, ") / CAST(", width, " AS ");
                AppendStructural(ref builder, context, calc);
                Put(ref builder, ")) * CAST(", width, " AS ");
                AppendStructural(ref builder, context, calc);
                AppendStructural(ref builder, context, ") AS " + type + ")");
                break;
            }

            case Governance.MaskKind.RoundNumber:
            {
                string digits = context.BindPolicy(args.RoundDigits ?? throw MissingArgument(mask, "RoundDigits"));
                Put(ref builder, "CAST(ROUND(", column, ", CAST(", digits, " AS int))");
                AppendStructural(ref builder, context, " AS " + type + ")");
                break;
            }

            case Governance.MaskKind.EmailDomain:
            {
                string text = "CAST(" + column + " AS NVARCHAR(MAX))";
                Put(ref builder, "CASE WHEN ", column, " IS NULL THEN NULL WHEN CHARINDEX(");
                AppendConstantFragment(ref builder, context, "'@'");
                Put(ref builder, ", ", text, ") > ");
                AppendInlineInteger(ref builder, 1, context);
                builder.Append(" AND CHARINDEX(");
                AppendConstantFragment(ref builder, context, "'@'");
                Put(ref builder, ", ", text, ") < LEN(", text, ") THEN CONCAT(");
                AppendConstantFragment(ref builder, context, "'***@'");
                Put(ref builder, ", SUBSTRING(", text, ", CHARINDEX(");
                AppendConstantFragment(ref builder, context, "'@'");
                Put(ref builder, ", ", text, ") + ");
                AppendInlineInteger(ref builder, 1, context);
                Put(ref builder, ", LEN(", text, ") + ");
                AppendInlineInteger(ref builder, 1, context);
                builder.Append(")) ELSE ");
                AppendConstantFragment(ref builder, context, "'***@***'");
                builder.Append(" END");
                break;
            }

            case Governance.MaskKind.Tokenize:
            {
                string domain = context.BindPolicy(args.TokenDomain ?? throw MissingArgument(mask, "TokenDomain"));
                string inner = context.BindPolicy(args.HmacKey ?? throw MissingArgument(mask, "HmacKey"));
                string outer = context.BindPolicy(args.HmacKeyOuter ?? throw MissingArgument(mask, "HmacKeyOuter"));
                Put(ref builder, "CASE WHEN ", column, " IS NULL THEN NULL ELSE CONCAT(");
                AppendConstantFragment(ref builder, context, "'TOK_'");
                Put(ref builder, ", CAST(", domain, " AS NVARCHAR(MAX)), ");
                AppendConstantFragment(ref builder, context, "'_'");
                AppendConstantFragment(ref builder, context, ", LEFT(LOWER(CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ");
                builder.Append(outer);
                AppendConstantFragment(ref builder, context, " + HASHBYTES('SHA2_256', ");
                builder.Append(inner);
                AppendConstantFragment(ref builder, context, " + CAST(CAST(");
                builder.Append(column);
                AppendConstantFragment(ref builder, context, " AS NVARCHAR(MAX)) AS VARBINARY(MAX)))), 2)), 8)) END");
                break;
            }

            default:
                throw UnsupportedConstruct($"column mask {mask.Kind}", TargetDialect);
        }
    }

    private static void Put(ref ValueStringBuilder builder, params ReadOnlySpan<string> parts)
    {
        foreach (var part in parts) builder.Append(part);
    }

    private static System.Security.SecurityException MissingArgument(MaskExpression mask, string argument) =>
        new($"The {mask.Kind} mask requires the {argument} argument.");

    protected override string GetBinaryOperatorString(BinaryOperator op)
    {
        if (op == BinaryOperator.Concat) return "+";
        return base.GetBinaryOperatorString(op);
    }

    // SQLE-05: Concat is emitted as '+', so it has the precedence of Add (the base ranks '||' below it).
    protected override int GetPrecedence(BinaryOperator op) => op == BinaryOperator.Concat ? 5 : base.GetPrecedence(op);

    public override void GenerateExpression(Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        // T-SQL has no array type: ARRAY[...] and x[i] would be emitted as bracketed identifiers.
        if (expression is SubscriptExpression or ArrayConstructorExpression)
        {
            throw NoBoundForm("array constructors and subscripts", TargetDialect);
        }

        if (context.InProjectionContext && IsPredicateExpression(expression))
        {
            builder.Append("CASE WHEN ");
            bool prevProj = context.InProjectionContext;
            bool prevPred = context.InPredicateContext;
            context.InProjectionContext = false;
            context.InPredicateContext = true;
            GenerateJsonOrBase(expression, ref builder, context);
            context.InProjectionContext = prevProj;
            context.InPredicateContext = prevPred;
            AppendStructural(ref builder, context, " THEN 1 ELSE 0 END");
            return;
        }

        GenerateJsonOrBase(expression, ref builder, context);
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
    /// #1966: lax <c>JSON_VALUE</c> returns NULL for a missing item and for an object or array; a RETURNING type is a <c>TRY_CAST</c> of the text,
    /// so a value that does not convert is NULL (Trino: NULL ON ERROR).
    /// </summary>
    private void FormatJsonValue(ref ValueStringBuilder builder, JsonValueExpression json, SqlEmitterContext context)
    {
        if (json.ReturningType is not null) builder.Append("TRY_CAST(");
        builder.Append("JSON_VALUE(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path, nationalLiteral: true));
        builder.Append(')');
        if (json.ReturningType is null) return;
        builder.Append(" AS ");
        AppendStructural(ref builder, context, FormatTypeName(ParseTypeName(json.ReturningType)));
        builder.Append(')');
    }

    /// <summary>
    /// #1966: <c>JSON_PATH_EXISTS</c> exists from SQL Server 2022; an older (or unknown, the 2017 default) version has no form of the same
    /// meaning and is refused.
    /// </summary>
    private void FormatJsonExists(ref ValueStringBuilder builder, JsonExistsExpression json, SqlEmitterContext context)
    {
        if (!_jsonPathExists)
        {
            throw UnsupportedConstruct("JSON_EXISTS before SQL Server 2022", TargetDialect, TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.JsonExists);
        }

        builder.Append("(JSON_PATH_EXISTS(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path, nationalLiteral: true));
        builder.Append(") = ");
        AppendInlineInteger(ref builder, 1, context);
        builder.Append(')');
    }

    /// <summary>
    /// Issue #277: SQL Server recurses up to 100 levels by default and silently unbounded with 0. A recursive statement therefore ends with
    /// <c>OPTION (MAXRECURSION n)</c>, with n the validated request value (never SQL text): error 530 then bounds a runaway.
    /// </summary>
    public override void GenerateSql(SqlStatement statement, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        base.GenerateSql(statement, ref builder, context);
        if (!context.RecursiveWithEmitted)
        {
            return;
        }

        if (statement is not SelectStatement)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "WITH RECURSIVE", TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.WithRecursive);
        }

        if (context.MaxRecursionDepth is < 1 or > CompileLimits.MaxRecursionDepthLimit)
        {
            throw new SqlCompileConfigurationException("The governed SQL compiler requires a valid recursion depth bound.");
        }

        int start = builder.Length;
        builder.Append(EmittedSqlInvariantChecker.MaxRecursionTailPrefix);
        builder.Append(context.MaxRecursionDepth.ToString(System.Globalization.CultureInfo.InvariantCulture));
        builder.Append(')');
        context.RegisterRecursionOptionTail(start, builder.Length - start);
    }

    protected override void GenerateWithClause(WithClause with, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        builder.Append("WITH ");
        // T-SQL does not support the RECURSIVE keyword on CTE definitions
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

    protected override void GenerateOrderBy(OrderByClause orderBy, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        builder.Append("ORDER BY ");
        for (int i = 0; i < orderBy.Elements.Count; i++)
        {
            if (i > 0) builder.Append(", ");
            var el = orderBy.Elements[i];

            if (el.NullOrder == NullOrdering.First && el.Direction == SortDirection.Descending)
            {
                builder.Append("CASE WHEN ");
                GenerateExpression(el.Expression, ref builder, context);
                AppendStructural(ref builder, context, " IS NULL THEN 0 ELSE 1 END, ");
            }
            else if (el.NullOrder == NullOrdering.Last && el.Direction == SortDirection.Ascending)
            {
                builder.Append("CASE WHEN ");
                GenerateExpression(el.Expression, ref builder, context);
                AppendStructural(ref builder, context, " IS NULL THEN 1 ELSE 0 END, ");
            }

            GenerateStructuralInteger(el.Expression, ref builder, context);
            builder.Append(el.Direction == SortDirection.Descending ? " DESC" : " ASC");
        }
    }

    protected override void GeneratePagination(PaginationClause pagination, OrderByClause? orderBy, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (pagination.WithTies && orderBy == null)
        {
            throw new TrinoSqlEngine.Ast.Builder.AstBuildException("FETCH … WITH TIES requires an ORDER BY clause.");
        }

        if (orderBy == null)
        {
            builder.Append("ORDER BY (SELECT NULL) ");
        }

        builder.Append("OFFSET ");
        if (pagination.Offset != null)
        {
            GenerateStructuralInteger(pagination.Offset, ref builder, context);
        }
        else
        {
            AppendInlineInteger(ref builder, 0, context);
        }
        builder.Append(" ROWS");

        if (pagination.Limit != null)
        {
            builder.Append(" FETCH NEXT ");
            GenerateStructuralInteger(pagination.Limit, ref builder, context);
            builder.Append(pagination.WithTies ? " ROWS WITH TIES" : " ROWS ONLY");
        }
    }

    /// <summary>
    /// Issue #1334: T-SQL expresses correlated lateral joins via <c>CROSS APPLY</c> / <c>OUTER APPLY</c>, which take no <c>ON</c>
    /// clause. <c>CROSS JOIN LATERAL</c> and <c>INNER JOIN LATERAL ... ON true</c> map to <c>CROSS APPLY</c>;
    /// <c>LEFT [OUTER] JOIN LATERAL ... ON true</c> maps to <c>OUTER APPLY</c>. Any non-trivial <c>ON</c> predicate, unsupported
    /// join kind (<c>RIGHT</c>/<c>FULL</c>/<c>NATURAL</c>/<c>USING</c>), or standalone <c>LATERAL</c> fails closed.
    /// </summary>
    protected override void GenerateTableSource(TableSource source, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (source is JoinedTableSource { Right: LateralTableSource lateral } joined)
        {
            GenerateLateralApply(joined, lateral, ref builder, context);
            return;
        }

        if (source is LateralTableSource)
        {
            throw UnsupportedLateral("LATERAL without a preceding table source on SQL Server");
        }

        base.GenerateTableSource(source, ref builder, context);
    }

    private void GenerateLateralApply(JoinedTableSource joined, LateralTableSource lateral, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        ExecutionStackGuard.Ensure();
        string applyKeyword = joined.Type switch
        {
            JoinType.Cross when joined.Condition is null => " CROSS APPLY ",
            JoinType.Inner when IsTrivialTrueCondition(joined.Condition) => " CROSS APPLY ",
            JoinType.LeftOuter when IsTrivialTrueCondition(joined.Condition) => " OUTER APPLY ",
            _ => throw UnsupportedLateral($"LATERAL {joined.Type} join on SQL Server")
        };

        GenerateTableSource(joined.Left, ref builder, context);
        builder.Append(applyKeyword);
        builder.Append('(');
        GenerateApplySelect(lateral.Subquery, ref builder, context);
        builder.Append(')');
        builder.Append(TableAliasKeyword);
        FormatIdentifier(ref builder, lateral.Alias, context);
        AppendColumnAliasList(ref builder, lateral.ColumnAliases, context);
    }

    private void GenerateApplySelect(SelectStatement statement, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        ExecutionStackGuard.Ensure();
        if (statement.With != null)
        {
            throw UnsupportedLateral("LATERAL subquery with WITH clause on SQL Server");
        }

        if (statement.Body is QuerySpecification spec && statement.Pagination is { Limit: not null, Offset: null } pagination)
        {
            if (pagination.WithTies && statement.OrderBy == null)
            {
                throw new TrinoSqlEngine.Ast.Builder.AstBuildException("FETCH … WITH TIES requires an ORDER BY clause.");
            }

            builder.Append("SELECT ");
            if (spec.Distinct)
            {
                builder.Append("DISTINCT ");
            }

            builder.Append("TOP (");
            GenerateStructuralInteger(pagination.Limit, ref builder, context);
            builder.Append(pagination.WithTies ? ") WITH TIES " : ") ");
            GenerateQuerySpecificationRemainder(spec, ref builder, context);

            if (statement.OrderBy != null)
            {
                builder.Append(' ');
                GenerateOrderBy(statement.OrderBy, ref builder, context);
            }

            return;
        }

        GenerateSelect(statement, ref builder, context);

        if (statement.OrderBy != null && statement.Pagination == null)
        {
            builder.Append(" OFFSET ");
            AppendInlineInteger(ref builder, 0, context);
            builder.Append(" ROWS");
        }
    }

    private static bool IsTrivialTrueCondition(JoinCondition? condition)
    {
        if (condition is not OnJoinCondition on) return false;
        var expr = on.Predicate;
        while (expr is ParenthesizedExpression paren)
        {
            expr = paren.Expression;
        }

        if (expr is LiteralExpression { Type: LiteralType.Boolean, Value: true })
        {
            return true;
        }

        return expr is BinaryExpression
        {
            Operator: BinaryOperator.Equal,
            Left: LiteralExpression { Type: LiteralType.Integer, Value: not null } left,
            Right: LiteralExpression { Type: LiteralType.Integer, Value: not null } right
        } && Convert.ToInt64(left.Value, CultureInfo.InvariantCulture) == 1
          && Convert.ToInt64(right.Value, CultureInfo.InvariantCulture) == 1;
    }

    private static SqlCompileNotSupportedException UnsupportedLateral(string detail) =>
        new(SqlCompileNotSupportedReason.Construct, detail, TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.Lateral);

    /// <summary>
    /// Issue #132: Emits physical three-part table names [database].[schema].[table]
    /// when <see cref="SqlEmitterContext.EmitThreePartNames"/> is true and the table has 3 parts.
    /// Otherwise retains standard two-part qualification [schema].[table].
    /// </summary>
    public override void FormatTableName(ref ValueStringBuilder builder, SqlQualifiedName name, SqlEmitterContext context)
    {
        if (context.EmitThreePartNames && name.Parts.Count == 3)
        {
            for (int i = 0; i < name.Parts.Count; i++)
            {
                if (i > 0) builder.Append('.');
                FormatIdentifier(ref builder, name.Parts[i], context);
            }
            return;
        }

        base.FormatTableName(ref builder, name, context);
    }
}
