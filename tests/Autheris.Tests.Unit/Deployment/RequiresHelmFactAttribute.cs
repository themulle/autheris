using System.Diagnostics;
using Xunit;

namespace Autheris.Tests.Unit.Deployment;

/// <summary>
/// CR-TEST-04: Helm render tests must not silently report PASS when the <c>helm</c> CLI is missing.
/// When <c>AUTHERIS_REQUIRE_HELM</c> is truthy (<c>"true"</c> or <c>"1"</c>), a missing CLI never skips
/// so the test fails loudly; otherwise it emits an explicit xUnit Skip.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class RequiresHelmFactAttribute : FactAttribute
{
    public const string MissingHelmSkipReason = "Skipped: helm CLI is not installed on PATH";

    private static readonly Lazy<bool> HelmProbe = new(ProbeHelm);

    public RequiresHelmFactAttribute()
    {
        Skip = ResolveSkipReason();
    }

    public static string? ResolveSkipReason(
        Func<string, string?>? getEnvironmentVariable = null,
        Func<bool>? isHelmAvailable = null)
    {
        var env = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        if (IsTruthy(env("AUTHERIS_REQUIRE_HELM")))
        {
            return null;
        }

        var probe = isHelmAvailable ?? (() => HelmProbe.Value);
        return probe() ? null : MissingHelmSkipReason;
    }

    private static bool IsTruthy(string? value) =>
        string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(value, "1", StringComparison.Ordinal);

    private static bool ProbeHelm()
    {
        try
        {
            var info = new ProcessStartInfo("helm")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            info.ArgumentList.Add("version");
            info.ArgumentList.Add("--short");
            using var process = Process.Start(info);
            if (process is null)
            {
                return false;
            }

            if (!process.WaitForExit(10_000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return false;
            }

            return process.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// CR-TEST-04: Theory counterpart of <see cref="RequiresHelmFactAttribute"/>.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class RequiresHelmTheoryAttribute : TheoryAttribute
{
    public RequiresHelmTheoryAttribute()
    {
        Skip = RequiresHelmFactAttribute.ResolveSkipReason();
    }
}
