using System.Text;
using System.Text.RegularExpressions;

namespace Autheris.Infrastructure.Persistence.Migrations;

/// <summary>
/// Lint of a governance migration step (issue #388, I388-SC-07, plan D-2 c). The SQL is normalised first (comments removed, string
/// literals emptied, quoted, bracketed and schema-qualified names reduced to the bare lower-case name), so quoting, comments and
/// qualification cannot hide a forbidden statement. Dynamic SQL is forbidden as a whole, so the lint cannot be bypassed.
/// A violation fails the step load, and with it startup (fail closed).
/// Two reviewed exceptions exist. An online index step (header <c>-- online-index: name</c>) runs without a transaction and holds exactly one
/// <c>CREATE INDEX</c> of that name: on PostgreSQL <c>CONCURRENTLY IF NOT EXISTS</c> (the only place <c>CONCURRENTLY</c> is accepted), on
/// SQL Server with a <c>-- guard:</c> and optionally <c>WITH (ONLINE = ON)</c>. With a <c>-- phase3:</c> marker, index DDL on
/// <c>AUDIT_LOG_ENTRIES</c> and the definition of the audit routines (PostgreSQL function <c>autheris_audit_*</c>, SQL Server procedure
/// <c>autheris_audit_*</c> or trigger <c>trg_audit*</c> on the audit table) are accepted; a routine body is still checked against the
/// forbidden list. With the marker <c>I1851-STEP0004</c> (and only with it) the single-domain conversion may drop the <c>tenant_id</c>
/// column of <c>AUDIT_LOG_ENTRIES</c>.
/// </summary>
internal static class StepSqlLint
{
    private static readonly (string Rule, Regex Pattern)[] Forbidden =
    [
        ("CONCURRENTLY", Re(@"\bconcurrently\b")),
        ("DISABLE TRIGGER", Re(@"\bdisable\s+trigger\b")),
        ("DROP TRIGGER", Re(@"\bdrop\s+trigger\b")),
        ("TRUNCATE", Re(@"\btruncate\b")),
        ("GRANT", Re(@"\bgrant\b")),
        ("REVOKE", Re(@"\brevoke\b")),
        ("CREATE/ALTER/DROP ROLE|USER|LOGIN", Re(@"\b(create|alter|drop)\s+(role|user|login)\b")),
        ("OWNER TO", Re(@"\bowner\s+to\b")),
        ("SET ROLE", Re(@"\bset\s+role\b")),
        ("CREATE EXTENSION", Re(@"\bcreate\s+extension\b")),
        ("COPY", Re(@"\bcopy\b")),
        ("xp_cmdshell", Re(@"\bxp_cmdshell\b")),
        ("ATTACH", Re(@"\battach\b")),
        ("PRAGMA writable_schema", Re(@"\bpragma\s+writable_schema\b")),
        ("history table access", Re(@"\bautheris_schema_migrations\b")),
        ("dynamic SQL (EXEC/EXECUTE)", Re(@"\bexec(ute)?\b")),
        ("dynamic SQL (sp_executesql)", Re(@"\bsp_executesql\b")),
        ("dynamic SQL (PREPARE)", Re(@"\bprepare\b")),
        ("dynamic SQL (DO)", Re(@"(^|;)\s*do\b")),
        ("transaction control", Re(@"(^|;)\s*(begin(\s+(transaction|tran|work|deferred|immediate|exclusive))?|commit|rollback|savepoint|release|end\s+transaction|start\s+transaction|set\s+transaction|set\s+implicit_transactions)\s*(;|$)"))
    ];

    private static readonly Regex AuditObject = Re(@"\b(audit_\w+|trg_audit\w*|autheris_audit\w*|fk_audit\w*)\b");
    private static readonly Regex AuditTable = Re(@"\baudit_log_entries\b");

    // The single-domain conversion (#1851) drops the tenant column of the audit table; this one form is accepted only with its own marker.
    private const string TenantRemovalMarker = "I1851-STEP0004";
    private static readonly Regex AuditTenantColumnDrop = Re(@"^alter\s+table\s+audit_log_entries\s+drop\s+column\s+(if\s+exists\s+)?tenant_id$");

    // The only forms allowed on the audit table (with a phase3 marker): DROP DEFAULT, an additive ADD COLUMN, and creating or dropping an index.
    private static readonly Regex AuditTableAllowed = Re(
        @"^(alter\s+table\s+(if\s+exists\s+)?audit_log_entries\s+(alter\s+column\s+\w+\s+drop\s+default|drop\s+constraint\s+df_\w+|add\s+(?!constraint\b|foreign\b|primary\b|check\b|unique\b|index\b)[^;]+)" +
        @"|create\s+(unique\s+)?(nonclustered\s+)?index\s+(concurrently\s+)?(if\s+not\s+exists\s+)?\w+\s+on\s+(only\s+)?audit_log_entries\s*(using\s+\w+\s*)?\([^;]+" +
        @"|drop\s+index\s+(concurrently\s+)?(if\s+exists\s+)?\w+\s+on\s+audit_log_entries)$");

    // Online index steps: exactly one CREATE INDEX of the declared name. PostgreSQL builds it CONCURRENTLY IF NOT EXISTS, SQL Server optionally ONLINE.
    private static readonly Regex OnlineIndexPostgreSql = Re(
        @"^create\s+(unique\s+)?index\s+concurrently\s+if\s+not\s+exists\s+(?<name>\w+)\s+on\s+(only\s+)?\w+\s*(using\s+\w+\s*)?\([^;]+$");
    private static readonly Regex OnlineIndexSqlServer = Re(
        @"^create\s+(unique\s+)?(nonclustered\s+)?index\s+(?<name>\w+)\s+on\s+\w+\s*\([^;]+$");

    // Audit routine definitions (phase3 only). PostgreSQL: a dollar-quoted function body; SQL Server: a procedure or trigger that fills its batch.
    private static readonly Regex PostgreSqlRoutine = new(
        @"\bcreate\s+(or\s+replace\s+)?function\s+(?<name>(?:""?\w+""?\.)?""?\w+""?)\s*\((?<args>[^)]*)\)(?<head>[^;$]*?)\bas\s+(?<tag>\$[A-Za-z_]*\$)(?<body>.*?)\k<tag>(?<tail>[^;]*);",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
    private static readonly Regex SqlServerRoutineHeader = Re(
        @"^\s*create\s+or\s+alter\s+(?<kind>procedure|proc|trigger)\s+(?<name>(?:\[?\w+\]?\.)?\[?\w+\]?)(?<rest>.*)$");
    private static readonly Regex AuditRoutineName = Re(@"^(autheris_audit_\w+)$");
    private static readonly Regex AuditTriggerName = Re(@"^(trg_audit\w*)$");
    private static readonly Regex OnAuditTable = Re(@"^\s*on\s+(?:\[?dbo\]?\.)?\[?audit_log_entries\]?\b");
    private const string RoutinePlaceholder = "CREATE FUNCTION autheris_audit_routine_definition;";
    private static readonly Regex BatchMarkerLine = Re(@"(?m)^[ \t]*--[ \t]*batch[ \t]*$");

    private static readonly Regex RoutineStaticCalls = Re(@"\bwith\s+execute\s+as\s+(owner|self|caller)\b|\bexec(ute)?\s+sp_set_session_context\b");

    private static readonly Regex SensitiveDml = Re(@"^(insert(\s+or\s+\w+)?\s+into|update|delete\s+from|merge\s+into|replace\s+into)\s+(audit_\w+|consent\w*)\b");
    // The one allowed dynamic form (SQL Server): the baseline default constraints are unnamed, so a step looks the generated name up and drops it with
    //   DECLARE @sql NVARCHAR(MAX) = N'ALTER TABLE <t> DROP CONSTRAINT ' + QUOTENAME(@name); [IF @name IS NOT NULL] EXEC(@sql);
    // (EXEC cannot take a function call inside its argument, so the statement text is built in a variable first). The two statements are rewritten to the
    // equivalent static statement before linting, so the audit table rules (phase3 marker, DROP CONSTRAINT df_* only) still apply. Any other EXEC stays forbidden.
    private static readonly Regex DynamicDropConstraint = Re(
        @"\bdeclare\s+(?<sql>@\w+)\s+nvarchar\s*\(\s*max\s*\)\s*=\s*N'alter\s+table\s+(?:dbo\.)?(?<t>[A-Za-z_][A-Za-z0-9_]*)\s+drop\s+constraint\s+'\s*\+\s*quotename\s*\(\s*(?<v>@\w+)\s*\)\s*;\s*(?:if\s+\k<v>\s+is\s+not\s+null\s+)?exec\s*\(\s*\k<sql>\s*\)");
    // The variable of the dynamic form must be declared from a sys.default_constraints or sys.key_constraints lookup in the same step; any other variable is refused.
    private static readonly Regex DeclaredFromDefaultConstraintLookup = Re(
        @"\bdeclare\s+(@\w+)\s+\w+(?:\s*\(\s*\w+\s*\))?\s*=\s*\(\s*select\s+(?:\w+\.)?name\s+from\s+(?:sys\.)?default_constraints\b");
    private static readonly Regex DeclaredFromKeyConstraintLookup = Re(
        @"\bdeclare\s+(@\w+)\s+\w+(?:\s*\(\s*\w+\s*\))?\s*=\s*\(\s*select\s+(?:\w+\.)?name\s+from\s+(?:sys\.)?key_constraints\b");
    private static readonly Regex Qualifier = new(@"\b[a-z_][a-z0-9_$]*\.(?=[a-z_])", RegexOptions.CultureInvariant);
    private static readonly Regex Blanks = new(@"\s+", RegexOptions.CultureInvariant);
    private static readonly Regex MarkerId = new(@"^[A-Z0-9][A-Z0-9-]{2,40}$", RegexOptions.CultureInvariant);

    /// <summary>
    /// Validates the step text and returns the violations (empty when the step is acceptable). <paramref name="onlineIndex"/> is the index
    /// name of an online index step (header <c>-- online-index:</c>) and <paramref name="engine"/> its engine (<c>postgresql</c> or <c>sqlserver</c>).
    /// </summary>
    public static IReadOnlyList<string> Validate(string normalizedSql, string? guardSql, string? phase3Marker, string? onlineIndex = null, string? engine = null)
    {
        ArgumentNullException.ThrowIfNull(normalizedSql);
        var violations = new List<string>();
        var hasMarker = phase3Marker is not null;
        if (hasMarker && !MarkerId.IsMatch(phase3Marker!))
        {
            violations.Add("the phase3 marker id is malformed");
        }

        var postgreSqlOnlineIndex = onlineIndex is not null && string.Equals(engine, "postgresql", StringComparison.Ordinal);
        if (onlineIndex is not null && engine is not ("postgresql" or "sqlserver"))
        {
            violations.Add("an online index step needs a known engine");
        }

        var strippedSql = StripComments(ReplaceAuditRoutines(normalizedSql, violations));
        var normalizedJoined = string.Join(";", Normalize(strippedSql));
        var defaultLookupVariables = DeclaredFromDefaultConstraintLookup.Matches(normalizedJoined)
            .Select(m => m.Groups[1].Value.ToLowerInvariant())
            .ToHashSet(StringComparer.Ordinal);
        var keyLookupVariables = DeclaredFromKeyConstraintLookup.Matches(normalizedJoined)
            .Select(m => m.Groups[1].Value.ToLowerInvariant())
            .ToHashSet(StringComparer.Ordinal);
        var statements = Normalize(DynamicDropConstraint.Replace(strippedSql, m =>
        {
            var varName = m.Groups["v"].Value.ToLowerInvariant();
            if (defaultLookupVariables.Contains(varName))
            {
                return "ALTER TABLE " + m.Groups["t"].Value + " DROP CONSTRAINT df_dynamic";
            }

            if (keyLookupVariables.Contains(varName))
            {
                return "ALTER TABLE " + m.Groups["t"].Value + " DROP CONSTRAINT pk_dynamic";
            }

            violations.Add("the dynamic DROP CONSTRAINT variable is not declared from a sys.default_constraints lookup in the same step");
            return "ALTER TABLE " + m.Groups["t"].Value + " DROP CONSTRAINT df_dynamic";
        }));
        if (statements.Count == 0)
        {
            violations.Add("the step contains no statement");
        }

        var whole = string.Join(";", statements);
        foreach (var (rule, pattern) in Forbidden)
        {
            if (pattern.IsMatch(whole) && !(postgreSqlOnlineIndex && rule == "CONCURRENTLY"))
            {
                violations.Add("forbidden: " + rule);
            }
        }

        if (onlineIndex is not null)
        {
            ValidateOnlineIndex(statements, onlineIndex, postgreSqlOnlineIndex, guardSql, violations);
        }

        foreach (var statement in statements)
        {
            if (AuditObject.IsMatch(statement))
            {
                if (!hasMarker)
                {
                    violations.Add("a statement names an audit object without a '-- phase3:' marker");
                }

                if (AuditTable.IsMatch(statement) && !AuditTableAllowed.IsMatch(statement) &&
                    !(string.Equals(phase3Marker, TenantRemovalMarker, StringComparison.Ordinal) && AuditTenantColumnDrop.IsMatch(statement)))
                {
                    violations.Add("only DROP DEFAULT and an additive ADD COLUMN are allowed on AUDIT_LOG_ENTRIES");
                }
            }
            else if (SensitiveDml.IsMatch(statement) && !hasMarker)
            {
                violations.Add("INSERT/UPDATE/DELETE on consent tables needs a '-- phase3:' marker");
            }
        }

        if (guardSql is not null)
        {
            var guard = Normalize(guardSql);
            if (guard.Count != 1 || !guard[0].StartsWith("select ", StringComparison.Ordinal))
            {
                violations.Add("the '-- guard:' must be a single SELECT");
            }
            else
            {
                foreach (var (rule, pattern) in Forbidden)
                {
                    if (pattern.IsMatch(guard[0]))
                    {
                        violations.Add("guard forbidden: " + rule);
                    }
                }
            }
        }

        return violations.Distinct().ToArray();
    }

    /// <summary>The reason is stored with the step (NVARCHAR(512) on SQL Server).</summary>
    private const int MaxCompatibilityReasonLength = 500;

    private static readonly Regex CompatibilityHeader = new(@"^(?<version>\d{4})\s+\((?<reason>[^()]*\w[^()]*)\)$", RegexOptions.CultureInvariant);

    /// <summary>
    /// The header <c>-- min-compatible-version: NNNN (reason)</c>. Whether an older build misses a rule cannot be read from the SQL (a step that only
    /// adds a table can bring one), so every new step has to state it with its reason instead of only the ones that look risky.
    /// </summary>
    internal static IReadOnlyList<string> ValidateCompatibility(int version, string? header, bool required, ref (int Version, string Reason)? stated)
    {
        if (header is null)
        {
            return required ? ["the step needs a '-- min-compatible-version: NNNN (reason)' header that names the oldest version whose build may keep serving: the step itself " +
                "when it brings a rule or changes something older builds use, otherwise the value of the step before it"] : [];
        }

        var match = CompatibilityHeader.Match(header);
        if (!match.Success)
        {
            return ["the '-- min-compatible-version:' header must read NNNN (reason)"];
        }

        if (match.Groups["reason"].Length > MaxCompatibilityReasonLength)
        {
            return [$"the reason in the '-- min-compatible-version:' header has at most {MaxCompatibilityReasonLength} characters"];
        }

        var oldest = int.Parse(match.Groups["version"].Value, System.Globalization.CultureInfo.InvariantCulture);
        if (oldest < 1 || oldest > version)
        {
            return ["the '-- min-compatible-version:' header must name a step from 0001 up to the step itself"];
        }

        stated = (oldest, match.Groups["reason"].Value.Trim());
        return [];
    }

    private static void ValidateOnlineIndex(IReadOnlyList<string> statements, string onlineIndex, bool postgreSql, string? guardSql, List<string> violations)
    {
        if (statements.Count != 1)
        {
            violations.Add("an online index step must contain exactly one CREATE INDEX statement");
            return;
        }

        var match = (postgreSql ? OnlineIndexPostgreSql : OnlineIndexSqlServer).Match(statements[0]);
        if (!match.Success)
        {
            violations.Add(postgreSql
                ? "an online index step on PostgreSQL must be CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS"
                : "an online index step on SQL Server must be CREATE [UNIQUE] [NONCLUSTERED] INDEX");
        }
        else if (!string.Equals(match.Groups["name"].Value, onlineIndex.Trim().ToLowerInvariant(), StringComparison.Ordinal))
        {
            violations.Add("the online index step creates another index than its '-- online-index:' header names");
        }

        if (!postgreSql && guardSql is null)
        {
            violations.Add("an online index step on SQL Server needs a '-- guard:' (CREATE INDEX has no IF NOT EXISTS)");
        }
    }

    /// <summary>
    /// Replaces each audit routine definition with a placeholder statement that names an audit object (so the phase3 marker stays
    /// mandatory) after checking the routine text against the forbidden list. Other routines are left to the regular lint.
    /// </summary>
    private static string ReplaceAuditRoutines(string sql, List<string> violations)
    {
        var replaced = PostgreSqlRoutine.Replace(sql, m =>
        {
            if (!AuditRoutineName.IsMatch(BareName(m.Groups["name"].Value)))
            {
                return m.Value;
            }

            CheckRoutineText(m.Groups["head"].Value + " " + m.Groups["body"].Value + " " + m.Groups["tail"].Value, violations);
            return RoutinePlaceholder;
        });

        // A SQL Server routine extends to the end of its batch, so the batch is the unit.
        var batches = BatchMarkerLine.Split(replaced);
        if (batches.Length == 1 && !SqlServerRoutineHeader.IsMatch(FirstStatementLine(replaced)))
        {
            return replaced;
        }

        var result = new StringBuilder(replaced.Length);
        for (var i = 0; i < batches.Length; i++)
        {
            var batch = batches[i];
            var header = SqlServerRoutineHeader.Match(FirstStatementLine(batch));
            var name = header.Success ? BareName(header.Groups["name"].Value) : string.Empty;
            var isProcedure = header.Success && header.Groups["kind"].Value.StartsWith("proc", StringComparison.OrdinalIgnoreCase);
            var auditRoutine = header.Success && (isProcedure
                ? AuditRoutineName.IsMatch(name)
                : AuditTriggerName.IsMatch(name) && OnAuditTable.IsMatch(header.Groups["rest"].Value + "\n" + BodyAfterFirstLine(batch)));
            if (auditRoutine)
            {
                CheckRoutineText(BodyAfterFirstLine(batch), violations);
                batch = "\n" + RoutinePlaceholder + "\n";
            }

            if (i > 0)
            {
                result.Append("\n-- batch\n");
            }

            result.Append(batch);
        }

        return result.ToString();
    }

    private static void CheckRoutineText(string text, List<string> violations)
    {
        // Two static forms a definer-rights audit routine needs are not dynamic SQL: the SQL Server EXECUTE AS clause and the call that sets
        // the purge flag in the session context. Every other EXEC/EXECUTE stays forbidden.
        var body = RoutineStaticCalls.Replace(string.Join(";", Normalize(StripComments(text))), " routine_static_call ");
        foreach (var (rule, pattern) in Forbidden)
        {
            if (pattern.IsMatch(body))
            {
                violations.Add("forbidden in an audit routine: " + rule);
            }
        }

        // Inside a routine a transaction statement follows BEGIN or IF without a separator, so it is looked for anywhere.
        if (RoutineTransactionControl.IsMatch(body))
        {
            violations.Add("forbidden in an audit routine: transaction control");
        }
    }

    private static readonly Regex RoutineTransactionControl = Re(@"\b(commit|rollback|savepoint|begin\s+(tran|transaction)|save\s+(tran|transaction))\b");

    private static string BareName(string name)
    {
        var bare = name.Replace("\"", string.Empty, StringComparison.Ordinal).Replace("[", string.Empty, StringComparison.Ordinal).Replace("]", string.Empty, StringComparison.Ordinal);
        var dot = bare.LastIndexOf('.', StringComparison.Ordinal);
        return (dot >= 0 ? bare[(dot + 1)..] : bare).ToLowerInvariant();
    }

    private static string FirstStatementLine(string batch)
    {
        foreach (var line in batch.Split('\n'))
        {
            var t = line.Trim();
            if (t.Length > 0 && !t.StartsWith("--", StringComparison.Ordinal))
            {
                return line;
            }
        }

        return string.Empty;
    }

    private static string BodyAfterFirstLine(string batch)
    {
        var first = FirstStatementLine(batch);
        var at = first.Length == 0 ? -1 : batch.IndexOf(first, StringComparison.Ordinal);
        return at < 0 ? string.Empty : batch[(at + first.Length)..];
    }

    /// <summary>Normalises SQL to lower-case statements without comments, literal contents, quoting or schema qualifiers. A line <c>-- batch</c> ends a statement.</summary>
    internal static IReadOnlyList<string> Normalize(string sql)
    {
        var sb = new StringBuilder(sql.Length);
        var i = 0;
        while (i < sql.Length)
        {
            var c = sql[i];
            if (c == '-' && i + 1 < sql.Length && sql[i + 1] == '-')
            {
                var end = sql.IndexOf('\n', i, StringComparison.Ordinal);
                end = end < 0 ? sql.Length : end;
                sb.Append(sql.AsSpan(i + 2, end - i - 2).Trim().Equals("batch", StringComparison.OrdinalIgnoreCase) ? ';' : ' ');
                i = end;
            }
            else if (c == '/' && i + 1 < sql.Length && sql[i + 1] == '*')
            {
                var end = sql.IndexOf("*/", i + 2, StringComparison.Ordinal);
                sb.Append(' ');
                i = end < 0 ? sql.Length : end + 2;
            }
            else if (c == '\'')
            {
                i = SkipQuoted(sql, i, '\'');
                sb.Append("''");
            }
            else if (c is '"' or '`')
            {
                var close = c;
                var start = i + 1;
                i = SkipQuoted(sql, i, close);
                sb.Append(sql.AsSpan(start, Math.Max(0, i - start - 1)));
            }
            else if (c == '[')
            {
                var end = sql.IndexOf(']', i + 1, StringComparison.Ordinal);
                end = end < 0 ? sql.Length - 1 : end;
                sb.Append(sql.AsSpan(i + 1, end - i - 1));
                i = end + 1;
            }
            else
            {
                sb.Append(c);
                i++;
            }
        }

        var text = Qualifier.Replace(Blanks.Replace(sb.ToString().ToLowerInvariant(), " "), string.Empty);
        return text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToArray();
    }

    private static int SkipQuoted(string sql, int start, char quote)
    {
        var i = start + 1;
        while (i < sql.Length)
        {
            if (sql[i] == quote)
            {
                if (i + 1 < sql.Length && sql[i + 1] == quote)
                {
                    i += 2;
                    continue;
                }

                return i + 1;
            }

            i++;
        }

        return sql.Length;
    }

    private static string StripComments(string sql)
    {
        var sb = new System.Text.StringBuilder(sql.Length);
        var i = 0;
        while (i < sql.Length)
        {
            var c = sql[i];
            if (c == '-' && i + 1 < sql.Length && sql[i + 1] == '-')
            {
                var end = sql.IndexOf('\n', i + 2, StringComparison.Ordinal);
                i = end < 0 ? sql.Length : end + 1;
                sb.Append(' ');
            }
            else if (c == '/' && i + 1 < sql.Length && sql[i + 1] == '*')
            {
                var end = sql.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? sql.Length : end + 2;
                sb.Append(' ');
            }
            else if (c == '\'')
            {
                var end = SkipQuoted(sql, i, '\'');
                sb.Append(sql.AsSpan(i, end - i));
                i = end;
            }
            else
            {
                sb.Append(c);
                i++;
            }
        }
        return sb.ToString();
    }

    private static Regex Re(string pattern) => new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
}
