using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1794: <c>docs/reference/governance-pii-register.md</c> stays in sync with the governance schema. Every registered column exists on
/// both engines, and every column whose name marks a personal identifier is registered.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class GovernancePiiRegisterTests
{
    private const string Register = "docs/reference/governance-pii-register.md";

    private static HashSet<string> RegisteredColumns()
    {
        var registered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match row in RegisterRow().Matches(RepositoryScan.ReadText(Register)))
        {
            foreach (Match column in Backticked().Matches(row.Groups["columns"].Value))
            {
                registered.Add($"{row.Groups["table"].Value}.{column.Groups[1].Value}");
            }
        }

        return registered;
    }

    [Fact]
    public void Every_registered_column_exists_on_both_engines()
    {
        var registered = RegisteredColumns();
        registered.Count.ShouldBeGreaterThan(50, "the register must parse (negative control)");
        foreach (var engine in GovernanceDdlScan.Engines)
        {
            var tables = GovernanceDdlScan.Tables(engine);
            var missing = registered
                .Where(entry => entry.Split('.') is [var table, var column] && !(tables.TryGetValue(table, out var t) && t.HasColumn(column)))
                .Order(StringComparer.Ordinal)
                .ToList();
            missing.ShouldBeEmpty($"{Register} lists columns that do not exist on {engine}: " + string.Join(", ", missing));
        }
    }

    [Fact]
    public void Every_personal_identifier_column_is_registered()
    {
        var registered = RegisteredColumns();
        foreach (var engine in GovernanceDdlScan.Engines)
        {
            var unregistered = GovernanceDdlScan.Tables(engine).Values
                .SelectMany(t => t.Columns.Where(c => PersonalIdentifier().IsMatch(c)).Select(c => $"{t.Key}.{c}"))
                .Where(entry => !registered.Contains(entry))
                .Order(StringComparer.Ordinal)
                .ToList();
            unregistered.ShouldBeEmpty($"Personal identifier columns on {engine} missing from {Register}: " + string.Join(", ", unregistered));
        }
    }

    [GeneratedRegex(@"^\| `(?<table>\w+)` \| (?<columns>[^|]+) \|", RegexOptions.Multiline)]
    private static partial Regex RegisterRow();

    [GeneratedRegex(@"`(\w+)`")]
    private static partial Regex Backticked();

    [GeneratedRegex(@"(_sid|_sid_norm|_by|_by_sid|^email|_email|^upn|^user_key|^user_name|identifiers_json|justification)$", RegexOptions.IgnoreCase)]
    private static partial Regex PersonalIdentifier();
}
