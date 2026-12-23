using System.Reflection;
using System.Text.RegularExpressions;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The tables and columns that the SQL constants of the stores of the contract, metadata, product lifecycle and product stores name exist in the
/// governance DDL (base and steps) of both engines. A column that a migration renamed or never created is found here, without a database.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class StoreSqlColumnsMatchStepsTests
{
    private static readonly HashSet<string> Words = new(StringComparer.OrdinalIgnoreCase)
    {
        "select", "from", "where", "and", "or", "insert", "into", "values", "update", "set", "delete", "order", "by", "desc", "asc", "limit", "top",
        "is", "null", "not", "exists", "in", "on", "as", "count", "distinct", "dbo", "like", "between", "join", "max", "min", "sum", "case", "when", "then", "else", "end", "group", "coalesce",
    };

    private static IEnumerable<Type> Stores()
    {
        var assembly = typeof(GovernanceRepository).Assembly;
        yield return typeof(DataContractStore);
        yield return typeof(MetadataProposalStore);
        yield return typeof(Autheris.Infrastructure.Persistence.Products.ProductLifecycleStore);
        yield return typeof(Autheris.Infrastructure.Persistence.Products.ProductLoadRunStore);
        yield return typeof(Autheris.Infrastructure.Persistence.Products.ProductRefreshQueueStore);
        yield return typeof(Autheris.Infrastructure.Persistence.Products.OnDemandProductStore);
        yield return assembly.GetType("Autheris.Infrastructure.Persistence.Products.DataProductStoreSql")!;
    }

    private static IEnumerable<(string Owner, string Sql)> Statements() =>
        Stores().SelectMany(t => t
            .GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string))
            .Select(f => (Owner: t.Name + "." + f.Name, Sql: (string)f.GetRawConstantValue()!))
            .Where(x => Statement().IsMatch(x.Sql)));

    [Fact]
    public void The_scan_finds_the_statements_of_the_stores()
    {
        Statements().Count().ShouldBeGreaterThan(40);
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void Every_table_and_column_named_by_the_store_sql_exists_in_the_governance_ddl(string engine)
    {
        var tables = GovernanceDdlScan.Tables(engine);
        var problems = new List<string>();
        foreach (var (owner, sql) in Statements())
        {
            var table = Target().Match(sql);
            if (!table.Success)
            {
                problems.Add($"{owner}: no target table found");
                continue;
            }

            var name = table.Groups["table"].Value;
            if (!tables.TryGetValue(name.ToUpperInvariant(), out var ddl))
            {
                problems.Add($"{owner}: table {name} is not in the {engine} DDL");
                continue;
            }

            var text = Literal().Replace(sql, "''");
            foreach (Match token in Identifier().Matches(text))
            {
                var word = token.Value;
                if (!Words.Contains(word) && !string.Equals(word, name, StringComparison.OrdinalIgnoreCase) && !ddl.HasColumn(word))
                {
                    problems.Add($"{owner}: {name}.{word} is not a column in the {engine} DDL");
                }
            }
        }

        problems.Distinct().Order(StringComparer.Ordinal).ShouldBeEmpty("A store names a column that no migration creates: " + string.Join("; ", problems.Distinct()));
    }

    [GeneratedRegex(@"^\s*(SELECT|INSERT|UPDATE|DELETE)\b", RegexOptions.IgnoreCase)]
    private static partial Regex Statement();

    [GeneratedRegex(@"\b(?:FROM|INTO|UPDATE)\s+(?:dbo\.)?(?<table>\w+)", RegexOptions.IgnoreCase)]
    private static partial Regex Target();

    [GeneratedRegex("'[^']*'")]
    private static partial Regex Literal();

    [GeneratedRegex(@"(?<![@\w.])[A-Za-z_][A-Za-z0-9_]*(?![\w(])")]
    private static partial Regex Identifier();
}
