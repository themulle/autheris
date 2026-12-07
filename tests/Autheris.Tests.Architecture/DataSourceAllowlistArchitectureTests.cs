using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// <c>DataSources:Allowlist</c> is read by one class (<c>DataSourceEnablement</c>). Every channel decision, the SQL path, the guard and the
/// startup validation go through it; nothing keeps a private comparison against the list.
/// </summary>
[Trait("Category", "Security")]
public sealed class DataSourceAllowlistArchitectureTests
{
    private const string EnablementFile = "Autheris.Application/DataSources/DataSourceEnablement.cs";
    private const string SettingsFile = "Autheris.Application/DataSources/DataSourceEnablementSettings.cs";
    private const string OptionsFile = "Autheris.Domain/Options/Storage/DatabaseOptions.cs";

    /// <summary>A read of the list property (<c>DataSources.Allowlist</c>, <c>DataSources?.Allowlist</c>).</summary>
    private static readonly Regex Reader = new(@"DataSources\s*\??\s*!?\s*\.\s*Allowlist\b",
        RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static string Src()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above the test output directory.");
        return Path.Combine(dir.FullName, "src");
    }

    [Fact]
    public void NoReaderOfAllowlistOutsideEnablement()
    {
        var src = Src();
        var offenders = Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories)
            .Select(f => (File: f, Rel: Path.GetRelativePath(src, f).Replace('\\', '/')))
            .Where(x => !x.Rel.Contains("/obj/", StringComparison.Ordinal) && !x.Rel.Contains("/bin/", StringComparison.Ordinal))
            .Where(x => x.Rel != EnablementFile && x.Rel != SettingsFile && x.Rel != OptionsFile)
            .Where(x => Reader.IsMatch(File.ReadAllText(x.File)))
            .Select(x => x.Rel)
            .ToList();

        offenders.ShouldBeEmpty("Only DataSourceEnablement may read DataSources:Allowlist; call DataSourceEnablement.TryResolveEnabled or IsEnabled instead.");
    }

    [Theory]
    [InlineData("options.DataSources.Allowlist.Contains(name)")]
    [InlineData("options.DataSources?.Allowlist")]
    [InlineData("gateway.DataSources!.Allowlist")]
    public void Pattern_RecognisesTheReaderForms(string sample)
    {
        // guards the pattern: a renamed property or a broken regex would turn the test above into a test that can never fail
        Reader.IsMatch(sample).ShouldBeTrue();
    }
}
