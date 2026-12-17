namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

/// <summary>
/// #1860 (WP2): a missing dialect argument must not silently produce SQL of another engine. No production parameter of type
/// <c>DatabaseDialect</c> may carry a default value (a nullable <c>DatabaseDialect?</c> defaulting to <c>null</c>, which the callee must
/// handle explicitly, is not a default dialect). The remaining identifier-parsing defaults are listed in
/// <c>Baselines/dialect-default-parameters.txt</c>; their counts may only fall.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class DialectDefaultParameterRatchetTests
{
    private const string Baseline = "dialect-default-parameters.txt";

    [GeneratedRegex(@"[(,]\s*(?:\[[^\]]*\]\s*)?(?:this\s+)?(?:[\w.]+\.)?DatabaseDialect\s+\w+\s*=\s*(?:[\w.]+\.)?(?:DatabaseDialect\.\w+|default)\b", RegexOptions.CultureInvariant)]
    private static partial Regex DialectDefault();

    internal static int Count(string text) => DialectDefault().Count(text);

    [Fact]
    public void Dialect_parameters_with_a_default_value_do_not_grow()
    {
        var measured = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            var count = Count(file.Text);
            if (count > 0)
            {
                measured[file.RelativePath] = count;
            }
        }

        var baseline = RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(Baseline));
        var problems = measured
            .Where(m => !baseline.TryGetValue(m.Key, out var ceiling) || m.Value > ceiling)
            .Select(m => $"{m.Key}: {m.Value}")
            .ToList();
        var stale = baseline.Keys.Where(k => !measured.TryGetValue(k, out var n) || n < baseline[k]).ToList();

        problems.ShouldBeEmpty("Make the dialect argument required; a default dialect silently yields SQL of another engine:" + Environment.NewLine + string.Join(Environment.NewLine, problems));
        stale.ShouldBeEmpty("Lower or remove these baseline entries (the ratchet only falls): " + string.Join(", ", stale));
    }

    [Theory]
    [InlineData("string F(ConsentRowFilter filter, DatabaseDialect dialect = DatabaseDialect.SqlServer, bool isDeny = false)", 1)]
    [InlineData("void F(\n    int a,\n    Autheris.Domain.Common.DatabaseDialect dialect = Autheris.Domain.Common.DatabaseDialect.SqlServer,\n    int b = 0)", 1)]
    [InlineData("void F(int a, DatabaseDialect dialect = default)", 1)]
    [InlineData("void F(int a, DatabaseDialect? dialect = null)", 0)]
    [InlineData("void F(int a, DatabaseDialect dialect)", 0)]
    [InlineData("DatabaseDialect dialect = DatabaseDialect.PostgreSql;", 0)]
    public void The_scanner_finds_default_dialect_parameters(string code, int expected) =>
        Count(code).ShouldBe(expected);

    [Fact]
    public void The_sql_server_defaults_of_the_row_filter_pipeline_are_gone()
    {
        foreach (var path in new[]
                 {
                     "src/Autheris.Application/Services/RowFilterSqlBuilder.cs",
                     "src/Autheris.Application/Services/RlsFilterGenerator.cs",
                     "src/Autheris.Application/Services/AdvancedRlsFilterGenerator.cs",
                     "src/Autheris.Application/Services/ConsentResolutionService.cs",
                     "src/Autheris.Application/Common/Interfaces/IRowFilterSqlBuilder.cs",
                     "src/Autheris.Application/Common/Interfaces/IRlsFilterGenerator.cs",
                     "src/Autheris.Domain/Interfaces/IConsentResolutionService.cs",
                     "src/Autheris.Domain/Interfaces/IParameterBudgetProvider.cs",
                     "src/Autheris.Infrastructure/Persistence/DatabaseParameterBudgetProvider.cs",
                 })
        {
            Count(RepositoryScan.ReadText(path)).ShouldBe(0, path);
        }
    }
}
