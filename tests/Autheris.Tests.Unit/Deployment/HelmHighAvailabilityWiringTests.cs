using System.Diagnostics;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Deployment;

/// <summary>
/// ARCH-MNT-06-FU-04 (WAVE3-STARTUP-SC-03/04): the chart renders the four <c>Gateway__HighAvailability__*</c> env vars from values and fails
/// the render when an NF-HA-01 inequality is violated or a value is unset, non-numeric or not positive. Sources and values are checked as
/// text; when <c>helm</c> is installed the rendered manifests are verified as well (CI job <c>helm-render</c> runs verify-hardening.sh).
/// </summary>
[Trait("Category", "Security")]
public sealed class HelmHighAvailabilityWiringTests
{
    private static readonly string[] EnvKeys = ["DrainDelaySeconds", "ShutdownTimeoutSeconds", "QueryTimeoutSeconds", "TerminationGracePeriodSeconds"];
    private const string BaseSet = " --set gateway.allowedHosts[0]=gw.example";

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

    private static int Number(string values, string key) =>
        int.Parse(Regex.Match(values, @"^\s*" + Regex.Escape(key) + @":\s*(\d+)\s*$", RegexOptions.Multiline).Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);

    [Fact]
    public void Deployment_RendersHighAvailabilityEnv()
    {
        var helpers = Read("templates/_helpers.tpl");
        var deployment = Read("templates/deployment.yaml");

        deployment.ShouldContain("include \"autheris.highAvailabilityEnv\" .");
        foreach (var key in EnvKeys)
        {
            helpers.ShouldContain("name: Gateway__HighAvailability__" + key);
        }

        // WAVE3-STARTUP-SC-04: values only, no free-text sources
        helpers.ShouldContain(".Values.gateway.queryTimeoutSeconds");
        helpers.ShouldContain(".Values.terminationGracePeriodSeconds");

        if (!HelmAvailable())
        {
            return;
        }

        var rendered = RunHelm("template rel " + Chart() + BaseSet);
        foreach (var key in EnvKeys)
        {
            rendered.ShouldContain("name: Gateway__HighAvailability__" + key);
        }

        rendered.ShouldContain("value: \"" + Number(Read("values.yaml"), "queryTimeoutSeconds") + "\"");
    }

    [Fact]
    public void Template_FailsClosed_OnBothInequalitiesAndInvalidNumbers()
    {
        var helpers = Read("templates/_helpers.tpl");

        helpers.ShouldContain("NF-HA-01a");
        helpers.ShouldContain("NF-HA-01b");
        helpers.ShouldContain("lt $shutdown (add $query 10)");
        helpers.ShouldContain("lt $grace (add (mul 2 $drain) $shutdown 10)");
        helpers.ShouldContain("le $f 0.0");
        // no silent default to a passing value
        Read("templates/deployment.yaml").ShouldNotContain("| default 5");
        Read("templates/deployment.yaml").ShouldNotContain("| default 60");
    }

    [Theory]
    [InlineData("values.yaml")]
    [InlineData("values.production.yaml")]
    public void Values_SatisfyNfHa01(string file)
    {
        var (drain, shutdown, query, grace) = Resolve(file);

        shutdown.ShouldBeGreaterThanOrEqualTo(query + 10);
        grace.ShouldBeGreaterThanOrEqualTo((2 * drain) + shutdown + 10);
        // application ranges (DegradedModeOptions)
        drain.ShouldBeInRange(1, 30);
        query.ShouldBeInRange(5, 120);
        shutdown.ShouldBeInRange(10, 180);
        grace.ShouldBeInRange(20, 300);
    }

    [Fact]
    public void Render_GraceTooShort_Fails() => AssertRenderFails("--set terminationGracePeriodSeconds=30", "NF-HA-01b");

    [Fact]
    public void Render_ShutdownBelowQueryPlus10_Fails() => AssertRenderFails("--set gateway.queryTimeoutSeconds=25", "NF-HA-01a");

    [Fact]
    public void Render_NonPositiveDrain_Fails() => AssertRenderFails("--set gateway.drainDelaySeconds=0", "gateway.drainDelaySeconds must be a positive");

    [Fact]
    public void Render_NonNumericShutdown_Fails() => AssertRenderFails("--set-string gateway.shutdownTimeoutSeconds=abc", "gateway.shutdownTimeoutSeconds must be a positive");

    [Theory]
    [InlineData("gateway.drainDelaySeconds=31", "gateway.drainDelaySeconds must be between 1 and 30")]
    [InlineData("gateway.queryTimeoutSeconds=121", "gateway.queryTimeoutSeconds must be between 5 and 120")]
    [InlineData("gateway.shutdownTimeoutSeconds=181", "gateway.shutdownTimeoutSeconds must be between 10 and 180")]
    [InlineData("terminationGracePeriodSeconds=301", "terminationGracePeriodSeconds must be between 20 and 300")]
    public void Render_ValueAboveApplicationRange_Fails(string set, string expected) => AssertRenderFails("--set " + set, expected);

    [Fact]
    public void Template_DeclaresApplicationRanges_MatchingHighAvailabilityOptions()
    {
        // HighAvailabilityOptions [Range] attributes: drain 1..30, query 5..120, shutdown 10..180, grace 20..300
        var wiring = Read("templates/_helpers.tpl") + Read("templates/deployment.yaml");

        wiring.ShouldContain("\"value\" .Values.gateway.drainDelaySeconds \"min\" 1 \"max\" 30");
        wiring.ShouldContain("\"value\" .Values.gateway.queryTimeoutSeconds \"min\" 5 \"max\" 120");
        wiring.ShouldContain("\"value\" .Values.gateway.shutdownTimeoutSeconds \"min\" 10 \"max\" 180");
        wiring.ShouldContain("\"value\" .Values.terminationGracePeriodSeconds \"min\" 20 \"max\" 300");
    }

    [Fact]
    public void VerifyHardeningScript_AssertsHaWiring()
    {
        // the CI helm-render job runs this script, so the render assertions cannot pass vacuously in CI
        var script = File.ReadAllText(Path.Combine(RepoRoot(), "deploy", "scripts", "verify-hardening.sh"));

        foreach (var key in EnvKeys)
        {
            script.ShouldContain("Gateway__HighAvailability__${ha_key}");
            script.ShouldContain(key);
        }

        script.ShouldContain("--set terminationGracePeriodSeconds=30");
        script.ShouldContain("NF-HA-01a");
        script.ShouldContain("NF-HA-01b");
    }

    [Fact]
    public void Chart_WiresSharedDataProtectionKeyRing()
    {
        var helpers = Read("templates/_helpers.tpl");
        var deployment = Read("templates/deployment.yaml");
        var values = Read("values.yaml");

        helpers.ShouldContain("name: Gateway__DataProtection__KeyDirectory");
        helpers.ShouldContain("name: Gateway__HighAvailability__Replicas");
        helpers.ShouldContain("gateway.dataProtection.existingClaim (ReadWriteMany) is required when replicaCount is above 1 or autoscaling.enabled is true");
        helpers.ShouldContain("\"gateway__dataprotection__\"");
        deployment.ShouldContain("claimName: {{ $dpClaim }}");
        deployment.ShouldContain("name: data-protection-keys");

        // the default values (2 replicas, autoscaling) name a claim, so the default render is valid
        Regex.IsMatch(values, @"^\s*dataProtection:\s*\n\s*existingClaim:\s*""[^""\s]+""", RegexOptions.Multiline).ShouldBeTrue();
        Regex.IsMatch(values, @"^\s*keyDirectory:\s*""/var/lib/autheris/dataprotection""", RegexOptions.Multiline).ShouldBeTrue();
    }

    [Fact]
    public void Chart_EncryptsTheSharedKeyRingWithACertificate()
    {
        var helpers = Read("templates/_helpers.tpl");
        var deployment = Read("templates/deployment.yaml");
        var values = Read("values.yaml");

        helpers.ShouldContain("name: Gateway__DataProtection__Certificate__Path");
        helpers.ShouldContain("name: Gateway__DataProtection__Certificate__KeyPath");
        helpers.ShouldContain("name: Gateway__DataProtection__DecryptionCertificates__{{ $index }}__Path");
        deployment.ShouldContain("name: data-protection-certificate");
        deployment.ShouldContain("mountPath: /etc/autheris/dataprotection/current");

        // the default values name a placeholder certificate Secret next to the placeholder claim, so the default render stays valid
        Regex.IsMatch(values, @"^\s*certificate:\s*\n\s*existingSecret:\s*""[^""\s]+""", RegexOptions.Multiline).ShouldBeTrue();
        Regex.IsMatch(values, @"^\s*previousCertificates:\s*\[\]", RegexOptions.Multiline).ShouldBeTrue();
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("--set gateway.dataProtection.certificate.existingSecret=", "gateway.dataProtection.certificate.existingSecret (kubernetes.io/tls Secret with an RSA key) is required")]
    [InlineData("--set-string gateway.dataProtection.certificate.existingSecret=\"   \"", "gateway.dataProtection.certificate.existingSecret (kubernetes.io/tls Secret with an RSA key) is required")]
    [InlineData("--set gateway.dataProtection.previousCertificates[0]=", "gateway.dataProtection.previousCertificates entries must be non-empty")]
    [InlineData("--set gateway.dataProtection.keyDirectory=/etc/autheris/dataprotection/keys", "Data Protection certificate mount path")]
    public void Render_KeyRingClaimWithoutCertificate_Fails(string extra, string expected) => AssertRenderFails(extra, expected);

    [Fact]
    public void Render_MultiReplicaWithoutDataProtectionClaim_Fails() =>
        AssertRenderFails("--set gateway.dataProtection.existingClaim=", "gateway.dataProtection.existingClaim (ReadWriteMany) is required");

    [Theory]
    [InlineData("--set replicaCount=2 --set autoscaling.enabled=false --set-string gateway.dataProtection.existingClaim=\"   \"", "gateway.dataProtection.existingClaim (ReadWriteMany) is required")]
    [InlineData("--set gateway.dataProtection.keyDirectory=/tmp", "gateway.dataProtection.keyDirectory must not equal, contain or lie inside /app")]
    [InlineData("--set gateway.dataProtection.keyDirectory=relative", "gateway.dataProtection.keyDirectory must be an absolute directory")]
    public void Render_DataProtectionGuards_FailClosed(string extra, string expected) => AssertRenderFails(extra, expected);

    [Fact]
    public void Render_AutoscalingMinReplicasOne_RendersTwoReplicasForTheApplication()
    {
        if (!HelmAvailable())
        {
            return;
        }

        var rendered = RunHelm("template rel " + Chart() + BaseSet + " --set autoscaling.minReplicas=1");

        rendered.ShouldContain("name: Gateway__HighAvailability__Replicas");
        Regex.IsMatch(rendered, @"name: Gateway__HighAvailability__Replicas\s+value: ""2""").ShouldBeTrue();
    }

    [Fact]
    public void VerifyHardeningScript_AssertsDataProtectionGuard()
    {
        var script = File.ReadAllText(Path.Combine(RepoRoot(), "deploy", "scripts", "verify-hardening.sh"));

        script.ShouldContain("autoscaling without Data Protection claim");
        script.ShouldContain("replicas 2 without Data Protection claim");
        script.ShouldContain("extraEnv replica count is reserved");
        script.ShouldContain("Gateway__DataProtection__KeyDirectory");
        script.ShouldContain("Data Protection claim without key encryption certificate");
        script.ShouldContain("Gateway__DataProtection__Certificate__Path");
    }

    private static (int Drain, int Shutdown, int Query, int Grace) Resolve(string file)
    {
        // values.production.yaml overrides values.yaml; keys it does not set fall back to the base file
        var baseValues = Read("values.yaml");
        var values = Read(file);
        int Get(string key) => Regex.IsMatch(values, @"^\s*" + key + @":\s*\d+\s*$", RegexOptions.Multiline) ? Number(values, key) : Number(baseValues, key);
        return (Get("drainDelaySeconds"), Get("shutdownTimeoutSeconds"), Get("queryTimeoutSeconds"), Get("terminationGracePeriodSeconds"));
    }

    private static void AssertRenderFails(string extra, string expected)
    {
        if (!HelmAvailable())
        {
            return;
        }

        var (exit, error) = TryHelm("template rel " + Chart() + BaseSet + " " + extra);
        exit.ShouldNotBe(0);
        error.ShouldContain(expected);
    }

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
