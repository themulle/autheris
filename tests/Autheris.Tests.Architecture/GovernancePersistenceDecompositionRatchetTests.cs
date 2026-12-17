using System.Text.RegularExpressions;
using Autheris.Application.Common.Interfaces;
using Autheris.Infrastructure.Persistence;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Shrink-only ratchets for the decomposition of the <see cref="GovernanceRepository"/> god object and the SQL dialect leak in the
/// governance persistence (#1856). Every ceiling below may only go down: lower it in the same change that removes an occurrence.
/// </summary>
public sealed class GovernancePersistenceDecompositionRatchetTests
{
    // #1856: GovernanceRepository partial files (src/Autheris.Infrastructure/Persistence/GovernanceRepository*.cs).
    internal const int MaxGovernanceRepositoryPartials = 51;

    // #1856: interfaces implemented by GovernanceRepository (transitively, as reported by reflection).
    internal const int MaxGovernanceRepositoryInterfaces = 42;

    // #1856: places in src/Autheris.Api that resolve the concrete repository (GetRequiredService<TRepository>/<GovernanceRepository>).
    internal const int MaxConcreteRepositoryResolutionsInApi = 39;

    // #1856: Infrastructure parameters typed as the concrete GovernanceRepository outside its own partials.
    internal const int MaxConcreteRepositoryParametersInInfrastructure = 48;

    // #1856: engine type checks and private per-store dialect enum branches outside Persistence/Dialects.
    internal const int MaxEngineTypeChecksOutsideDialects = 260;

    // #1856: interface members anywhere in src whose default body throws NotSupportedException.
    internal const int MaxThrowingInterfaceDefaults = 13;

    // Shrink-only: inherited through ITableMetadataRepository from the catalog write scope; the write scope factory and its many fakes pass the
    // table repository as the flusher, so splitting it off is a separate work package of #1856.
    private static readonly HashSet<string> KnownThrowingGovernanceDefaults = new(StringComparer.Ordinal)
    {
        "ICatalogVersionFlusher.FlushCatalogVersionAsync",
    };

    private const string InfrastructureDirectory = "src/Autheris.Infrastructure";
    private const string DialectDirectory = "src/Autheris.Infrastructure/Persistence/Dialects/";

    private static readonly Regex EngineTypeCheck = new(
        @"\bis\s+(?:not\s+)?(?:[\w.]+\.)?(?:PostgreSqlGovernanceDialect|SqlServerGovernanceDialect|NpgsqlConnection|SqlConnection)\b"
        + @"|\b(?:IsPostgreSql|IsPostgres|IsSqlServer)\b"
        + @"|\b(?:AccessProfileDialect|IdentityStoreDialect|RightsAndPoliciesDialect|ConsumerAggregationDialect|SqlDialect)\.(?:PostgreSql|SqlServer)\b",
        RegexOptions.Compiled);

    private static readonly Regex ConcreteResolution = new(
        @"GetRequiredService<(?:TRepository|(?:[\w.]+\.)?GovernanceRepository)>\(\)",
        RegexOptions.Compiled);

    private static readonly Regex ConcreteParameter = new(
        @"[(,]\s*(?:[\w.]+\.)?GovernanceRepository\s+\w+\s*[,)=]",
        RegexOptions.Compiled);

    [Fact]
    [Trait("Category", "Architecture")]
    public void Governance_repository_interfaces_have_no_default_members_that_throw()
    {
        var owned = typeof(IGovernanceRepository).GetInterfaces()
            .Append(typeof(IGovernanceRepository))
            .Append(typeof(IDatasetSettingsRepository))
            .Where(t => t.Assembly == typeof(IGovernanceRepository).Assembly)
            .Select(t => t.Name)
            .ToHashSet(StringComparer.Ordinal);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var violations = new List<string>();
        foreach (var (file, iface, member) in ThrowingInterfaceDefaults(seen))
        {
            if (owned.Contains(iface) && !KnownThrowingGovernanceDefaults.Contains($"{iface}.{member}"))
            {
                violations.Add($"{file}: {iface}.{member}");
            }
        }

        seen.IsSupersetOf(owned).ShouldBeTrue(
            "the scan must see every governance repository interface (fail closed); missing: " + string.Join(", ", owned.Except(seen)));
        violations.ShouldBeEmpty(
            "A governance repository interface member must not default to throwing NotSupportedException: implement it in every store "
            + "or move it to the narrow interface that owns it, so a missing implementation is a compile error.");
    }

    [Fact]
    [Trait("Category", "Architecture")]
    public void Throwing_interface_default_members_do_not_grow()
    {
        var all = ThrowingInterfaceDefaults(new HashSet<string>(StringComparer.Ordinal)).ToList();
        all.Count.ShouldBeLessThanOrEqualTo(
            MaxThrowingInterfaceDefaults,
            "Interface members whose default body throws NotSupportedException may only decrease:\n"
            + string.Join("\n", all.Select(v => $"{v.File}: {v.Interface}.{v.Member}")));
    }

    [Fact]
    [Trait("Category", "Architecture")]
    public void Engine_type_checks_outside_the_dialect_classes_do_not_grow()
    {
        var hits = new List<string>();
        foreach (var path in RepositoryScan.EnumerateFiles(InfrastructureDirectory, "*.cs"))
        {
            if (path.StartsWith(DialectDirectory, StringComparison.Ordinal))
            {
                continue;
            }

            var lines = File.ReadAllLines(Path.Combine(RepositoryScan.RepoRoot, path));
            for (var i = 0; i < lines.Length; i++)
            {
                if (RepositoryScan.IsCommentLine(lines[i].TrimStart()))
                {
                    continue;
                }

                foreach (Match match in EngineTypeCheck.Matches(lines[i]))
                {
                    hits.Add($"{path}:{i + 1}: {match.Value}");
                }
            }
        }

        hits.Count.ShouldBeGreaterThan(0, "the scan found no engine type checks at all; refusing to pass vacuously");
        hits.Count.ShouldBeLessThanOrEqualTo(
            MaxEngineTypeChecksOutsideDialects,
            "Engine type checks (is PostgreSqlGovernanceDialect, IsPostgreSql, per-store dialect enums, ...) outside Persistence/Dialects may only "
            + "decrease: put engine-specific SQL behind IGovernanceSqlDialect instead. Found " + hits.Count + ":\n" + string.Join("\n", hits));
    }

    [Fact]
    [Trait("Category", "Architecture")]
    public void Governance_repository_partials_and_interfaces_do_not_grow()
    {
        var partials = RepositoryScan.EnumerateFiles("src/Autheris.Infrastructure/Persistence", "GovernanceRepository*.cs");
        partials.Count.ShouldBeLessThanOrEqualTo(
            MaxGovernanceRepositoryPartials,
            "New governance areas belong in a standalone store over IGovernanceDbSession, not in another GovernanceRepository partial.");

        var interfaces = typeof(GovernanceRepository).GetInterfaces();
        interfaces.Length.ShouldBeLessThanOrEqualTo(
            MaxGovernanceRepositoryInterfaces,
            "GovernanceRepository implements more interfaces than the ratchet allows: register a standalone store on the new interface instead. "
            + "Current: " + string.Join(", ", interfaces.Select(i => i.Name).OrderBy(n => n, StringComparer.Ordinal)));
    }

    [Fact]
    [Trait("Category", "Architecture")]
    public void Concrete_repository_dependencies_do_not_grow()
    {
        var resolutions = CountMatches("src/Autheris.Api", ConcreteResolution, _ => true);
        resolutions.ShouldBeLessThanOrEqualTo(
            MaxConcreteRepositoryResolutionsInApi,
            "Resolve the narrow interface (or IGovernanceDbSession) instead of the concrete GovernanceRepository.");

        var parameters = CountMatches(
            InfrastructureDirectory,
            ConcreteParameter,
            path => !Path.GetFileName(path).StartsWith("GovernanceRepository", StringComparison.Ordinal));
        parameters.ShouldBeLessThanOrEqualTo(
            MaxConcreteRepositoryParametersInInfrastructure,
            "Infrastructure helpers take IGovernanceDbSession (or a narrow interface), not the concrete GovernanceRepository.");
    }

    private static int CountMatches(string directory, Regex regex, Func<string, bool> include)
    {
        var count = 0;
        foreach (var path in RepositoryScan.EnumerateFiles(directory, "*.cs"))
        {
            if (include(path))
            {
                count += regex.Count(File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, path)));
            }
        }

        return count;
    }

    private static IEnumerable<(string File, string Interface, string Member)> ThrowingInterfaceDefaults(HashSet<string> seenInterfaces)
    {
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            if (!file.Text.Contains("interface ", StringComparison.Ordinal))
            {
                continue;
            }

            var root = CSharpSyntaxTree.ParseText(file.Text).GetRoot();
            foreach (var iface in root.DescendantNodes().OfType<InterfaceDeclarationSyntax>())
            {
                seenInterfaces.Add(iface.Identifier.ValueText);
                foreach (var member in iface.Members)
                {
                    if (member is BaseTypeDeclarationSyntax || !ThrowsNotSupported(member))
                    {
                        continue;
                    }

                    yield return (file.RelativePath, iface.Identifier.ValueText, MemberName(member));
                }
            }
        }
    }

    private static bool ThrowsNotSupported(MemberDeclarationSyntax member) =>
        member.DescendantNodes().Any(n => n switch
        {
            ThrowExpressionSyntax t => IsNotSupported(t.Expression),
            ThrowStatementSyntax s => s.Expression is not null && IsNotSupported(s.Expression),
            _ => false,
        });

    private static bool IsNotSupported(ExpressionSyntax expression) =>
        expression is ObjectCreationExpressionSyntax { Type: var type }
        && type.ToString() is "NotSupportedException" or "System.NotSupportedException";

    private static string MemberName(MemberDeclarationSyntax member) => member switch
    {
        MethodDeclarationSyntax m => m.Identifier.ValueText,
        PropertyDeclarationSyntax p => p.Identifier.ValueText,
        _ => member.Kind().ToString(),
    };
}
