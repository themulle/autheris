using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// DB-11 (#1792): governance instants are typed columns bound in UTC, and the few text timestamps that remain (hash and signature inputs)
/// are formatted by one helper (<c>UtcTimestamp</c>). A hand-written ISO format in a store could again write a non-UTC string that sorts
/// wrongly against the stored values, and a new TEXT instant column would bring back lexicographic time comparisons.
/// </summary>
public sealed class PersistenceTimestampArchitectureTests
{
    private const string HelperFile = "Autheris.Infrastructure/Persistence/UtcTimestamp.cs";

    /// <summary>Source folders whose code talks to the governance database.</summary>
    private static readonly string[] GovernanceDbFolders =
    [
        "Autheris.Infrastructure/Persistence/",
        "Autheris.Infrastructure/Usage/"
    ];

    /// <summary>
    /// Text instants that are part of a hash or signature input and therefore stay text (written through <c>UtcTimestamp.ToText</c>).
    /// </summary>
    private static readonly HashSet<string> HashedTextInstants = new(StringComparer.OrdinalIgnoreCase)
    {
        "AUDIT_LOG_ENTRIES.occurred_at",
        "AUDIT_PURGE_CHECKPOINTS.purged_through_utc",
        "AUDIT_PURGE_CHECKPOINTS.created_at"
    };

    private static readonly Regex CreateTable = new(
        @"CREATE\s+TABLE\s+(?:dbo\.)?(?<table>\w+)\s*\((?<body>.*?)\n\);",
        RegexOptions.Singleline | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromSeconds(2));

    private static readonly Regex ColumnLine = new(
        @"^\s*\[?(?<name>[A-Za-z_][A-Za-z0-9_]*)\]?\s+(?<type>[A-Za-z]+)",
        RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromSeconds(2));

    private static readonly Regex InstantName = new(
        @"(_at|_utc|^valid_from|^valid_to|^valid_until|^requested_valid_to|^day)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromSeconds(2));

    private static readonly HashSet<string> TextTypes = new(StringComparer.OrdinalIgnoreCase) { "TEXT", "VARCHAR", "NVARCHAR", "CHAR", "NCHAR" };

    [Fact]
    [Trait("Category", "Security")]
    public void Governance_stores_format_instants_only_through_UtcTimestamp()
    {
        var srcDir = Path.Combine(FindRepositoryRoot(), "src");
        var violations = new List<string>();

        foreach (var file in Directory.EnumerateFiles(srcDir, "*.cs", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(srcDir, file).Replace('\\', '/');
            if (rel.Contains("/obj/", StringComparison.Ordinal) || rel.Contains("/bin/", StringComparison.Ordinal)
                || !GovernanceDbFolders.Any(folder => rel.StartsWith(folder, StringComparison.Ordinal))
                || string.Equals(rel, HelperFile, StringComparison.Ordinal))
            {
                continue;
            }

            var root = CSharpSyntaxTree.ParseText(File.ReadAllText(file)).GetRoot();
            foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
            {
                if (invocation.Expression is MemberAccessExpressionSyntax { Name.Identifier.ValueText: "ToString" }
                    && invocation.ArgumentList.Arguments.FirstOrDefault()?.Expression is LiteralExpressionSyntax literal
                    && IsRoundTripFormat(literal.Token.ValueText))
                {
                    violations.Add($"{rel}:{Line(invocation)} formats an instant with ToString(\"{literal.Token.ValueText}\").");
                }
            }

            foreach (var format in root.DescendantNodes().OfType<InterpolationFormatClauseSyntax>())
            {
                if (IsRoundTripFormat(format.FormatStringToken.ValueText))
                {
                    violations.Add($"{rel}:{Line(format)} formats an instant with the interpolation format \":{format.FormatStringToken.ValueText}\".");
                }
            }
        }

        violations.ShouldBeEmpty("Bind instants with UtcTimestamp.ToDb (typed columns) or format them with UtcTimestamp.ToText (hashed text columns).");
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    [Trait("Category", "Security")]
    public void Governance_base_declares_instants_as_typed_columns(string engine)
    {
        var path = Path.Combine(FindRepositoryRoot(), "src", "Autheris.Infrastructure", "Persistence", "Migrations", "Base", $"governance-base-v3.{engine}.sql");
        var script = File.ReadAllText(path).Replace("\r\n", "\n", StringComparison.Ordinal);
        var violations = new List<string>();
        var instantColumns = 0;

        foreach (Match table in CreateTable.Matches(script))
        {
            var tableName = table.Groups["table"].Value;
            foreach (var line in table.Groups["body"].Value.Split('\n'))
            {
                var column = ColumnLine.Match(line);
                if (!column.Success || !InstantName.IsMatch(column.Groups["name"].Value) || IsConstraint(column.Groups["name"].Value))
                {
                    continue;
                }

                instantColumns++;
                var qualified = $"{tableName}.{column.Groups["name"].Value}";
                if (TextTypes.Contains(column.Groups["type"].Value) && !HashedTextInstants.Contains(qualified))
                {
                    violations.Add($"{qualified} is declared {column.Groups["type"].Value}.");
                }
            }
        }

        instantColumns.ShouldBeGreaterThan(50, "the parser must see the instant columns of the base script");
        violations.ShouldBeEmpty($"Instants are TIMESTAMPTZ/DATETIMEOFFSET and days DATE in governance_base_v3 ({engine}); only hashed audit text stays text.");
    }

    [Fact]
    public void Hashed_text_instants_still_exist_as_text_in_both_engines()
    {
        // Guards the allowlist above against drift: every entry must still name a text column, otherwise it should be removed.
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var script = File.ReadAllText(Path.Combine(FindRepositoryRoot(), "src", "Autheris.Infrastructure", "Persistence", "Migrations", "Base", $"governance-base-v3.{engine}.sql"))
                .Replace("\r\n", "\n", StringComparison.Ordinal);
            var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Match table in CreateTable.Matches(script))
            {
                foreach (var line in table.Groups["body"].Value.Split('\n'))
                {
                    var column = ColumnLine.Match(line);
                    if (column.Success && TextTypes.Contains(column.Groups["type"].Value))
                    {
                        found.Add($"{table.Groups["table"].Value}.{column.Groups["name"].Value}");
                    }
                }
            }

            foreach (var entry in HashedTextInstants)
            {
                found.ShouldContain(entry, $"{entry} ({engine})");
            }
        }
    }

    private static bool IsRoundTripFormat(string format) => format is "O" or "o";

    private static bool IsConstraint(string name) =>
        name.Equals("CONSTRAINT", StringComparison.OrdinalIgnoreCase) || name.Equals("PRIMARY", StringComparison.OrdinalIgnoreCase)
        || name.Equals("UNIQUE", StringComparison.OrdinalIgnoreCase) || name.Equals("CHECK", StringComparison.OrdinalIgnoreCase)
        || name.Equals("FOREIGN", StringComparison.OrdinalIgnoreCase);

    private static int Line(SyntaxNode node) => node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;

    private static string FindRepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        dir.ShouldNotBeNull("Autheris.sln was not found above the test output directory.");
        return dir.FullName;
    }
}
