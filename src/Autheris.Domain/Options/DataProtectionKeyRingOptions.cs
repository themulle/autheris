namespace Autheris.Domain.Options;

/// <summary>
/// Location of the ASP.NET Core Data Protection key ring (<c>Gateway:DataProtection</c>). The key ring protects the opaque product list
/// cursors, the stored notification webhook URLs, the TOTP secrets at rest and the BasicAuth session cookie.
/// </summary>
public sealed class DataProtectionKeyRingOptions
{
    public const string SectionName = "Gateway:DataProtection";

    /// <summary>
    /// Directory of the persisted Data Protection key ring, independent of BasicAuth. Every replica must use the same shared directory, so that
    /// protected values survive a restart and are readable on every replica. When unset, the keys are per process and a startup warning is logged
    /// outside Development; with HighAvailability:Replicas above 1 or MultiNodeClusterMode the start fails instead. The older
    /// Authentication:BasicAuth:Session:KeyDirectory is still honoured; when both are set they must name the same
    /// directory, otherwise the start is aborted.
    /// </summary>
    public string? KeyDirectory { get; init; }
}
