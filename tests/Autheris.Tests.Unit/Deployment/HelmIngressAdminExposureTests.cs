using System.Diagnostics;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Deployment;

/// <summary>
/// SEC-281-6 (conditions C1..C6): the Helm ingress denies the <c>/api/v1/admin</c> trusted-documents, tokens and tenant-registry prefixes by default (<c>ingress.exposeAdmin: false</c>), adds
/// nginx <c>use-regex</c> so the deny is case-insensitive, and never emits snippet annotations. Chart sources are checked as text;
/// when <c>helm</c> is installed the rendered manifests are verified as well (CI job <c>helm-render</c> runs
/// <c>deploy/scripts/verify-hardening.sh</c> with the same assertions).
/// </summary>
[Trait("Category", "Security")]
public sealed class HelmIngressAdminExposureTests
{
    private const string BaseSet = " --set gateway.allowedHosts[0]=gw.example";

    private static readonly string[] DeniedPaths =
    [
        "/api/v1/admin/trusted-documents", "/api/v1/admin/tokens", "/api/v1/admin/tenant-registry",
    ];

    private static void AssertAllDenyPaths(string output)
    {
        foreach (var path in DeniedPaths)
        {
            output.ShouldContain("path: " + path + "\n", Case.Sensitive, path);
        }
    }

    private static void AssertNoDenyPath(string output)
    {
        foreach (var path in DeniedPaths)
        {
            output.ShouldNotContain(path, Case.Sensitive, path);
        }
    }

    private static string RepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current != null)
        {
            if (File.Exists(Path.Combine(current.FullName, "Autheris.sln")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException("Repository root not found.");
    }

    private static string Chart() => Path.Combine(RepoRoot(), "deploy", "helm", "autheris");

    private static string Read(string relative) => File.ReadAllText(Path.Combine(Chart(), relative));

    private static string Render(string extra = "") => RunHelm("template rel " + Chart() + BaseSet + " " + extra);

    [Fact]
    public void Values_ExposeAdmin_DefaultsToFalse_AndBlockAdminPathIsGone()
    {
        var values = Read("values.yaml");

        values.ShouldContain("exposeAdmin: false");
        values.ShouldContain("nginxCaseInsensitiveAdminDeny: true");
        values.ShouldContain("use-regex");
        foreach (var file in Directory.EnumerateFiles(Chart(), "*", SearchOption.AllDirectories))
        {
            File.ReadAllText(file).ShouldNotContain("blockAdminPath", Case.Sensitive, Path.GetFileName(file));
        }

        File.ReadAllText(Path.Combine(RepoRoot(), "deploy", "scripts", "verify-hardening.sh")).ShouldNotContain("blockAdminPath");
    }

    [Fact]
    public void Template_DeniesUnlessExposeAdminIsBooleanTrue_AndNeverUsesSnippets()
    {
        var ingress = Read("templates/ingress-traefik.yaml");
        var helpers = Read("templates/_helpers.tpl");

        // SEC-281-6-C3: only a real boolean true opens the path; any other value (e.g. the string "false" or "true") denies.
        helpers.ShouldContain("kindIs \"bool\" .Values.ingress.exposeAdmin");
        ingress.ShouldContain("autheris.exposeAdmin");
        ingress.ShouldContain("-admin-blocked");
        ingress.ShouldContain("nginx.ingress.kubernetes.io/use-regex");
        ingress.ShouldContain("nginxCaseInsensitiveAdminDeny");
        Read("templates/service-admin-blocked.yaml").ShouldContain("autheris.exposeAdmin");
        Read("templates/service-admin-blocked.yaml").ShouldNotContain("selector");

        // SEC-281-6-C2
        foreach (var file in Directory.EnumerateFiles(Chart(), "*.yaml", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            if (!text.Contains("annotation", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            text.ShouldNotContain("-snippet", Case.Insensitive, Path.GetFileName(file));
        }

        ingress.ShouldNotContain("snippet", Case.Insensitive);
    }

    [Fact]
    public void VerifyHardeningScript_AssertsTheIngressRenders()
    {
        // SEC-281-6-C6: the CI helm-render job runs this script, so the render assertions cannot pass vacuously in CI.
        var script = File.ReadAllText(Path.Combine(RepoRoot(), "deploy", "scripts", "verify-hardening.sh"));

        script.ShouldContain("ingress.exposeAdmin=true");
        script.ShouldContain("ingress.className=nginx");
        script.ShouldContain("use-regex");
        script.ShouldContain("snippet");
        script.ShouldContain("nginxCaseInsensitiveAdminDeny=false");
        File.ReadAllText(Path.Combine(RepoRoot(), ".github", "workflows", "ci.yml")).ShouldContain("verify-hardening.sh");
    }

    [Fact]
    public void Helm_DefaultIngress_DoesNotRoute_MovedAdminPrefixes()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var ingress = IngressDocument(Render());

        AssertAllDenyPaths(ingress);
        foreach (var path in DeniedPaths)
        {
            var denyBlock = ingress[ingress.IndexOf("path: " + path, StringComparison.Ordinal)..];
            denyBlock = denyBlock[..denyBlock.IndexOf("- path:", 10, StringComparison.Ordinal)];
            denyBlock.ShouldContain("-admin-blocked");
            denyBlock.ShouldNotContain("name: rel-autheris\n");
        }

        Render().ShouldContain("-admin-blocked");
    }

    [Fact]
    public void Helm_ExposeAdminTrue_OmitsDenyRule()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render("--set ingress.exposeAdmin=true");

        AssertNoDenyPath(output);
        output.ShouldNotContain("-admin-blocked");
    }

    [Theory]
    [InlineData("--set-string ingress.exposeAdmin=true")]
    [InlineData("--set-string ingress.exposeAdmin=false")]
    [InlineData("--set ingress.exposeAdmin=null")]
    public void Helm_ExposeAdminNonBoolean_StillDenies(string setting)
    {
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render(setting);

        AssertAllDenyPaths(output);
        output.ShouldContain("-admin-blocked");
    }

    [Fact]
    public void Helm_NginxClass_RendersUseRegex_AndNoSnippet()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render("--set ingress.className=nginx");

        output.ShouldContain("nginx.ingress.kubernetes.io/use-regex: \"true\"");
        AssertAllDenyPaths(output);
        output.ShouldNotContain("snippet", Case.Insensitive);
    }

    [Fact]
    public void Helm_TraefikClass_DeniesWithoutNginxAnnotations()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render();

        AssertAllDenyPaths(output);
        output.ShouldNotContain("nginx.ingress.kubernetes.io");
    }

    [Fact]
    public void Helm_NginxOptOut_StillRendersDenyRule()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render("--set ingress.className=nginx --set ingress.nginxCaseInsensitiveAdminDeny=false");

        AssertAllDenyPaths(output);
        output.ShouldContain("-admin-blocked");
        output.ShouldNotContain("use-regex");
    }

    [Fact]
    public void Helm_UserAnnotations_CannotDisableUseRegex()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render("--set ingress.className=nginx --set-string ingress.annotations.nginx\\.ingress\\.kubernetes\\.io/use-regex=false");

        output.ShouldContain("nginx.ingress.kubernetes.io/use-regex: \"true\"");
        output.ShouldNotContain("use-regex: \"false\"");
    }

    [Fact]
    public void Helm_AnyRender_ContainsNoSnippetAnnotation()
    {
        if (!HelmAvailable())
        {
            return;
        }

        foreach (var extra in new[] { "", "--set ingress.className=nginx", "--set ingress.exposeAdmin=true", "--set ingress.className=nginx --set ingress.exposeAdmin=true" })
        {
            Render(extra).ShouldNotContain("snippet", Case.Insensitive, extra);
        }
    }

    [Fact]
    public void Helm_NginxRegexMode_FailsForRegexMetacharacterPath()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var (exit, error) = TryHelm("template rel " + Chart() + BaseSet + " --set ingress.className=nginx --set ingress.hosts[0].host=gw.example --set ingress.hosts[0].paths[0].path=/v1.*");

        exit.ShouldNotBe(0);
        error.ShouldContain("regex");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Default_DeniesThreeV1AdminPrefixes()
    {
        // SEC-1624-04: one Prefix deny rule per moved admin area, rendered from the template list; no blanket deny of /api/v1/admin.
        var ingress = Read("templates/ingress-traefik.yaml");
        foreach (var path in DeniedPaths)
        {
            ingress.ShouldContain("\"" + path + "\"");
        }

        ingress.ShouldNotContain("\"/api/v1/admin\"");
        if (!HelmAvailable())
        {
            return;
        }

        var rendered = IngressDocument(Render());
        AssertAllDenyPaths(rendered);
        rendered.ShouldNotContain("path: /api/v1/admin\n");
        rendered.Split("-admin-blocked").Length.ShouldBe(DeniedPaths.Length + 1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ExposeAdminTrue_RemovesRules()
    {
        // SEC-1624-04
        Read("templates/ingress-traefik.yaml").ShouldContain("if $denyAdmin");
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render("--set ingress.exposeAdmin=true");
        AssertNoDenyPath(output);
        output.ShouldNotContain("-admin-blocked");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void StringExposeAdmin_KeepsRules()
    {
        // SEC-1624-04: only the boolean true opens the paths.
        Read("templates/_helpers.tpl").ShouldContain("kindIs \"bool\" .Values.ingress.exposeAdmin");
        if (!HelmAvailable())
        {
            return;
        }

        AssertAllDenyPaths(Render("--set-string ingress.exposeAdmin=true"));
        AssertAllDenyPaths(Render("--set-string ingress.exposeAdmin=false"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void NginxRegex_CoversThreePrefixes()
    {
        // SEC-1624-04: nginx use-regex makes the deny case-insensitive for every deny path.
        Read("templates/ingress-traefik.yaml").ShouldContain("nginx.ingress.kubernetes.io/use-regex");
        if (!HelmAvailable())
        {
            return;
        }

        var output = Render("--set ingress.className=nginx");
        output.ShouldContain("nginx.ingress.kubernetes.io/use-regex: \"true\"");
        AssertAllDenyPaths(output);
    }

    private static string IngressDocument(string rendered) =>
        rendered.Split("\n---", StringSplitOptions.RemoveEmptyEntries).Single(d => d.Contains("kind: Ingress", StringComparison.Ordinal));

    private static bool HelmAvailable()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("helm", "version --short") { RedirectStandardOutput = true, RedirectStandardError = true });
            process!.WaitForExit(10_000);
            return process.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static (int Exit, string Error) TryHelm(string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("helm", arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        process.StandardOutput.ReadToEnd();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit(60_000);
        return (process.ExitCode, error);
    }

    private static string RunHelm(string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("helm", arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var output = process.StandardOutput.ReadToEnd();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit(60_000);
        process.ExitCode.ShouldBe(0, error);
        return output;
    }
}
