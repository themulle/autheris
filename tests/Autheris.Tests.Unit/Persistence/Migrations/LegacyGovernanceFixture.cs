using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;

namespace Autheris.Tests.Unit.Persistence.Migrations;

/// <summary>The frozen legacy governance steps 0002 to 0060 and the legacy v0001 shape, embedded as test resources (<c>legacy-governance.*</c>).</summary>
internal static class LegacyGovernanceFixture
{
    internal const string Prefix = "legacy-governance.";

    private static Assembly Assembly => typeof(LegacyGovernanceFixture).Assembly;

    internal static string ReadResource(string name)
    {
        using var stream = Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"The legacy governance fixture '{name}' is missing.");
        using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    private static IReadOnlyDictionary<string, string> StepResources(string engine)
    {
        var folder = Prefix + engine + "/";
        return Assembly.GetManifestResourceNames()
            .Select(n => (Manifest: n, Normalized: n.Replace('\\', '/')))
            .Where(x => x.Normalized.StartsWith(folder, StringComparison.Ordinal) && !x.Normalized.EndsWith(".v0001.json", StringComparison.Ordinal))
            .ToDictionary(x => x.Normalized[folder.Length..], x => x.Manifest, StringComparer.Ordinal);
    }

    /// <summary>The legacy steps 0002 to 0060 of an engine, parsed and linted with the step loader.</summary>
    internal static IReadOnlyList<SqlMigrationStep> LoadSteps(string engine)
    {
        var resources = StepResources(engine);
        return SqlMigrationStep.Load(engine, resources.Keys.ToArray(), file => ReadResource(resources[file]), requireCompatibility: false);
    }

    /// <summary>The legacy v0001 shape (the shape of the retired base before any step).</summary>
    internal static GovernanceSchemaShape LoadLegacyV0001(string engine)
    {
        var name = Prefix + engine + "/" + GovernanceSchemaShapeLoader.ResourceName(engine);
        var manifest = Assembly.GetManifestResourceNames().Single(n => n.Replace('\\', '/') == name);
        using var stream = Assembly.GetManifestResourceStream(manifest)!;
        return GovernanceSchemaShapeLoader.Parse(stream, engine, manifest);
    }

    /// <summary>The legacy v0001 shape folded with every legacy step delta.</summary>
    internal static GovernanceSchemaShape FoldAll(string engine) =>
        LoadSteps(engine).Aggregate(LoadLegacyV0001(engine), (shape, step) => GovernanceSchemaShapeFolder.Fold(shape, step.ShapeDelta));

    internal static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Autheris.sln not found above the test output directory.");
    }
}

/// <summary>A small parser for the <c>CREATE TABLE</c> blocks of the governance base SQL.</summary>
internal static partial class BaseSqlParser
{
    internal sealed record Column(string Name, bool Nullable);

    internal sealed record Table(string Name, IReadOnlyList<Column> Columns);

    [GeneratedRegex(@"^CREATE TABLE\s+(?:dbo\.)?(\w+)\s*\(\s*$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex CreateTable();

    [GeneratedRegex(@"^\w+\s+AS\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Computed();

    /// <summary>Removes <c>--</c> line comments.</summary>
    internal static string StripComments(string sql) =>
        string.Join('\n', sql.Split('\n').Select(l => l.IndexOf("--", StringComparison.Ordinal) is var i and >= 0 ? l[..i] : l));

    internal static IReadOnlyList<Table> ParseTables(string normalizedSql)
    {
        var sql = StripComments(normalizedSql);
        var tables = new List<Table>();
        foreach (Match m in CreateTable().Matches(sql))
        {
            var start = m.Index + m.Length;
            var depth = 1;
            var end = start;
            while (depth > 0)
            {
                depth += sql[end] == '(' ? 1 : sql[end] == ')' ? -1 : 0;
                end++;
            }

            var columns = new List<Column>();
            foreach (var item in SplitTopLevel(sql[start..(end - 1)]))
            {
                var t = item.Trim();
                if (t.Length == 0 || Regex.IsMatch(t, @"^(CONSTRAINT|PRIMARY\s+KEY|FOREIGN\s+KEY|UNIQUE|CHECK)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                {
                    continue;
                }

                var name = Regex.Match(t, @"^(?:""(?<q>[^""]+)""|\[(?<q>[^\]]+)\]|(?<q>\w+))").Groups["q"].Value;
                // A computed column is nullable unless it is declared PERSISTED NOT NULL.
                var nullable = Computed().IsMatch(t)
                    ? !t.Contains("PERSISTED NOT NULL", StringComparison.OrdinalIgnoreCase)
                    : !(t.Contains("NOT NULL", StringComparison.OrdinalIgnoreCase) || t.Contains("PRIMARY KEY", StringComparison.OrdinalIgnoreCase));
                columns.Add(new Column(name, nullable));
            }

            tables.Add(new Table(m.Groups[1].Value, columns));
        }

        return tables;
    }

    private static IEnumerable<string> SplitTopLevel(string body)
    {
        var depth = 0;
        var last = 0;
        for (var i = 0; i < body.Length; i++)
        {
            switch (body[i])
            {
                case '(':
                    depth++;
                    break;
                case ')':
                    depth--;
                    break;
                case ',' when depth == 0:
                    yield return body[last..i];
                    last = i + 1;
                    break;
            }
        }

        yield return body[last..];
    }
}
