using System.Text.RegularExpressions;

namespace Autheris.Tests.Architecture;

/// <summary>A table of the governance DDL as declared in the source scripts: spelled name, columns, referenced tables.</summary>
internal sealed record GovernanceDdlTable(string Name, List<string> Columns, HashSet<string> References)
{
    public string Key => Name.ToUpperInvariant();

    public bool HasColumn(string column) => Columns.Contains(column, StringComparer.OrdinalIgnoreCase);
}

/// <summary>An index or a named constraint of the governance DDL as declared in the source scripts.</summary>
internal sealed record GovernanceDdlObject(string Kind, string Name, bool Unique);

/// <summary>
/// Text scan of the governance schema sources (the v3 base and every forward step, per engine). It reads names as they are spelled in the
/// DDL, which the shape snapshots do not keep (PostgreSQL folds them to lower case, the SQL Server snapshot to upper case).
/// </summary>
internal static partial class GovernanceDdlScan
{
    public static readonly string[] Engines = ["postgresql", "sqlserver"];

    private const string Migrations = "src/Autheris.Infrastructure/Persistence/Migrations/";

    private static readonly HashSet<string> TableItemKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "INDEX", "PERIOD",
    };

    private static readonly Lazy<(Dictionary<string, GovernanceDdlTable> Tables, List<GovernanceDdlObject> Objects)> PostgreSql = new(() => Load("postgresql"));
    private static readonly Lazy<(Dictionary<string, GovernanceDdlTable> Tables, List<GovernanceDdlObject> Objects)> SqlServer = new(() => Load("sqlserver"));

    /// <summary>The base script followed by every forward step of the engine, comments removed.</summary>
    public static IReadOnlyList<string> Scripts(string engine)
    {
        var scripts = new List<string> { RepositoryScan.ReadText($"{Migrations}Base/governance-base-v3.{engine}.sql") };
        var stepDir = Path.Combine(RepositoryScan.RepoRoot, $"{Migrations}Steps/{engine}");
        if (Directory.Exists(stepDir))
        {
            scripts.AddRange(Directory.GetFiles(stepDir, "*.sql").Order(StringComparer.Ordinal).Select(File.ReadAllText));
        }

        return scripts.Select(s => LineComment().Replace(s, string.Empty)).ToList();
    }

    /// <summary>Tables of the engine keyed by upper-cased name.</summary>
    public static IReadOnlyDictionary<string, GovernanceDdlTable> Tables(string engine) => Of(engine).Tables;

    /// <summary>Indexes and named constraints of the engine.</summary>
    public static IReadOnlyList<GovernanceDdlObject> Objects(string engine) => Of(engine).Objects;

    private static (Dictionary<string, GovernanceDdlTable> Tables, List<GovernanceDdlObject> Objects) Of(string engine) => engine switch
    {
        "postgresql" => PostgreSql.Value,
        "sqlserver" => SqlServer.Value,
        _ => throw new ArgumentOutOfRangeException(nameof(engine), engine, "Unknown engine."),
    };

    private static (Dictionary<string, GovernanceDdlTable> Tables, List<GovernanceDdlObject> Objects) Load(string engine)
    {
        var tables = new Dictionary<string, GovernanceDdlTable>(StringComparer.OrdinalIgnoreCase);
        var objects = new List<GovernanceDdlObject>();
        foreach (var sql in Scripts(engine))
        {
            foreach (Match m in CreateTable().Matches(sql))
            {
                var body = Balanced(sql, m.Index + m.Length - 1);
                var table = new GovernanceDdlTable(m.Groups["name"].Value, [], new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                foreach (var item in SplitTopLevel(body))
                {
                    var first = Unquote(item.Split((char[])[' ', '\t', '\n', '\r', '('], 2, StringSplitOptions.RemoveEmptyEntries)[0]);
                    if (!TableItemKeywords.Contains(first))
                    {
                        table.Columns.Add(first);
                    }
                }

                foreach (Match r in References().Matches(body))
                {
                    table.References.Add(r.Groups["name"].Value);
                }

                tables[table.Key] = table;
            }

            foreach (Match m in AlterAddColumn().Matches(sql))
            {
                if (tables.TryGetValue(m.Groups["table"].Value, out var table) && !TableItemKeywords.Contains(m.Groups["column"].Value))
                {
                    table.Columns.Add(Unquote(m.Groups["column"].Value));
                }
            }

            foreach (Match m in DropTable().Matches(sql))
            {
                tables.Remove(m.Groups["name"].Value);
            }

            objects.AddRange(CreateIndex().Matches(sql).Select(m => new GovernanceDdlObject("index", m.Groups["name"].Value, m.Groups["unique"].Success)));
            objects.AddRange(NamedConstraint().Matches(sql).Select(m => new GovernanceDdlObject("constraint", Unquote(m.Groups["name"].Value), false)));
        }

        return (tables, objects);
    }

    /// <summary>The text between the opening parenthesis at <paramref name="open"/> and its matching closing parenthesis.</summary>
    private static string Balanced(string sql, int open)
    {
        var depth = 0;
        var inString = false;
        for (var i = open; i < sql.Length; i++)
        {
            var c = sql[i];
            if (c == '\'')
            {
                inString = !inString;
            }
            else if (!inString && c == '(')
            {
                depth++;
            }
            else if (!inString && c == ')' && --depth == 0)
            {
                return sql[(open + 1)..i];
            }
        }

        throw new InvalidOperationException("Unbalanced parenthesis in CREATE TABLE.");
    }

    private static IEnumerable<string> SplitTopLevel(string body)
    {
        var depth = 0;
        var inString = false;
        var start = 0;
        for (var i = 0; i < body.Length; i++)
        {
            var c = body[i];
            if (c == '\'')
            {
                inString = !inString;
            }
            else if (!inString && c == '(')
            {
                depth++;
            }
            else if (!inString && c == ')')
            {
                depth--;
            }
            else if (!inString && depth == 0 && c == ',')
            {
                yield return body[start..i].Trim();
                start = i + 1;
            }
        }

        var last = body[start..].Trim();
        if (last.Length > 0)
        {
            yield return last;
        }
    }

    private static string Unquote(string name) => name.Trim('[', ']', '"');

    [GeneratedRegex(@"--[^\n]*")]
    private static partial Regex LineComment();

    [GeneratedRegex(@"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:dbo\.)?""?(?<name>\w+)""?\s*\(", RegexOptions.IgnoreCase)]
    private static partial Regex CreateTable();

    [GeneratedRegex(@"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:dbo\.)?""?(?<name>\w+)", RegexOptions.IgnoreCase)]
    private static partial Regex DropTable();

    [GeneratedRegex(@"\bALTER\s+TABLE\s+(?:dbo\.)?(?<table>\w+)\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?<column>\[?\w+\]?)", RegexOptions.IgnoreCase)]
    private static partial Regex AlterAddColumn();

    [GeneratedRegex(@"\bREFERENCES\s+(?:dbo\.)?(?<name>\w+)", RegexOptions.IgnoreCase)]
    private static partial Regex References();

    [GeneratedRegex(@"\bCREATE\s+(?<unique>UNIQUE\s+)?(?:(?:NON)?CLUSTERED\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?<name>\w+)", RegexOptions.IgnoreCase)]
    private static partial Regex CreateIndex();

    // A DROP CONSTRAINT names an existing object (possibly an engine-generated name such as <c>t_pkey</c>), not a new one.
    [GeneratedRegex(@"(?<!\bDROP\s+)\bCONSTRAINT\s+(?<name>\[?\w+\]?)", RegexOptions.IgnoreCase)]
    private static partial Regex NamedConstraint();
}
