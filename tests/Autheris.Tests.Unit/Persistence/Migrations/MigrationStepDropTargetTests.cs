namespace Autheris.Tests.Unit.Persistence.Migrations;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

/// <summary>
/// Every <c>DROP CONSTRAINT</c> and <c>DROP INDEX</c> of a governance migration step names an object of that kind that the base or an
/// earlier statement created and that is still present. A unique index dropped as a constraint (or the other way round) fails the whole
/// step on a real database (SQLSTATE 42704) and with it every fresh install; this check finds it without a database.
/// </summary>
public sealed partial class MigrationStepDropTargetTests
{
    [GeneratedRegex(@"\bCONSTRAINT\s+\[?(\w+)\]?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ConstraintDefinition();

    [GeneratedRegex(@"\bCREATE\s+(?:UNIQUE\s+)?(?:NONCLUSTERED\s+|CLUSTERED\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?\[?(\w+)\]?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IndexDefinition();

    [GeneratedRegex(@"\b(?:CREATE\s+TABLE|ALTER\s+TABLE)\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:\w+\.)?\[?(\w+)\]?[^;]*?\bPRIMARY\s+KEY", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex TableWithPrimaryKey();

    [GeneratedRegex(@"\bDROP\s+(CONSTRAINT|INDEX)\s+(IF\s+EXISTS\s+)?\[?(\w+)\]?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DropStatement();

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void Every_dropped_constraint_or_index_exists_with_that_kind(string engine)
    {
        var constraints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var indexes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Apply(GovernanceBaseStep.Batches(SqlMigrationStep.Normalize(GovernanceBaseStep.ReadSql(engine))), constraints, indexes, step: null).ShouldBeEmpty();

        var problems = new List<string>();
        foreach (var step in SqlMigrationStep.LoadEmbedded(engine).OrderBy(s => s.Version))
        {
            problems.AddRange(Apply(step.Batches, constraints, indexes, step.Version));
        }

        problems.ShouldBeEmpty();
    }

    private static List<string> Apply(IEnumerable<string> batches, HashSet<string> constraints, HashSet<string> indexes, int? step)
    {
        var problems = new List<string>();
        foreach (var statement in batches.SelectMany(b => b.Split(';')))
        {
            var text = string.Join('\n', statement.Split('\n').Where(l => !l.TrimStart().StartsWith("--", StringComparison.Ordinal)));
            foreach (Match drop in DropStatement().Matches(text))
            {
                var name = drop.Groups[3].Value;
                var kind = drop.Groups[1].Value.ToUpperInvariant();
                var set = kind == "INDEX" ? indexes : constraints;
                if (!set.Remove(name) && !drop.Groups[2].Success)
                {
                    var other = kind == "INDEX" ? constraints : indexes;
                    problems.Add($"step {step:D4}: DROP {kind} {name} ({(other.Contains(name) ? "it is " + (kind == "INDEX" ? "a constraint" : "an index") : "not defined")})");
                }
            }

            var withoutDrops = DropStatement().Replace(text, string.Empty);
            foreach (Match index in IndexDefinition().Matches(withoutDrops))
            {
                indexes.Add(index.Groups[1].Value);
            }

            foreach (Match constraint in ConstraintDefinition().Matches(withoutDrops))
            {
                constraints.Add(constraint.Groups[1].Value);
            }

            // PostgreSQL names an unnamed primary key <table>_pkey.
            foreach (Match table in TableWithPrimaryKey().Matches(withoutDrops))
            {
                constraints.Add(table.Groups[1].Value + "_pkey");
            }
        }

        return problems;
    }
}
