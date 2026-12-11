using System.Text;
using Autheris.Domain.Common;
using Autheris.Domain.Security;

namespace Autheris.Domain.Model;

public enum CatalogVisibilityMode { Open = 0, OnRequest = 1 }

public static class CatalogVisibilityModeExtensions
{
    public static bool TryParse(string? value, out CatalogVisibilityMode result)
    {
        var span = value is null ? default : value.AsSpan().Trim();
        if (Ascii.EqualsIgnoreCase(span, "OPEN")) { result = CatalogVisibilityMode.Open; return true; }
        if (Ascii.EqualsIgnoreCase(span, "ON_REQUEST") || Ascii.EqualsIgnoreCase(span, "ONREQUEST")) { result = CatalogVisibilityMode.OnRequest; return true; }

        result = CatalogVisibilityMode.OnRequest;
        return false;
    }

    public static CatalogVisibilityMode ParseOrOnRequest(string? value) =>
        TryParse(value, out var parsed) ? parsed : CatalogVisibilityMode.OnRequest;

    /// <summary>
    /// Exact read of a stored visibility (its canonical name, ordinal; the persisted vocabulary). Any other text fails closed to
    /// <see cref="CatalogVisibilityMode.OnRequest"/>. Input parsing uses the lenient <see cref="TryParse"/>.
    /// </summary>
    public static CatalogVisibilityMode ParseStoredOrOnRequest(string? stored) =>
        string.Equals(stored, "OPEN", StringComparison.Ordinal) ? CatalogVisibilityMode.Open : CatalogVisibilityMode.OnRequest;

    public static CatalogVisibilityMode NormalizeOrOnRequest(this CatalogVisibilityMode value) =>
        value is CatalogVisibilityMode.Open or CatalogVisibilityMode.OnRequest ? value : CatalogVisibilityMode.OnRequest;

    public static string ToCanonicalName(this CatalogVisibilityMode value) =>
        NormalizeOrOnRequest(value) switch
        {
            CatalogVisibilityMode.Open => "OPEN",
            _ => "ON_REQUEST"
        };

    /// <summary>
    /// Parses semantic/product visibility strings (e.g. <c>public</c>/<c>all</c>/<c>open</c>, <c>on_request</c>/<c>restricted</c>,
    /// <c>owner_only</c>/<c>internal</c>, <c>hidden</c>). Fails closed (<c>false</c>) on unrecognized or empty values.
    /// </summary>
    public static bool TryParseProductVisibility(string? value, out CatalogVisibilityMode mode, out bool discoveryHidden)
    {
        if (TryParse(value, out mode))
        {
            discoveryHidden = false;
            return true;
        }

        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized))
        {
            mode = CatalogVisibilityMode.OnRequest;
            discoveryHidden = false;
            return false;
        }

        switch (normalized.ToLowerInvariant().Replace('-', '_').Replace(" ", string.Empty, StringComparison.Ordinal))
        {
            case "public":
            case "all":
                mode = CatalogVisibilityMode.Open;
                discoveryHidden = false;
                return true;
            case "on_request":
            case "onrequest":
            case "restricted":
            case "owner_only":
            case "owneronly":
            case "internal":
                mode = CatalogVisibilityMode.OnRequest;
                discoveryHidden = false;
                return true;
            case "hidden":
                mode = CatalogVisibilityMode.OnRequest;
                discoveryHidden = true;
                return true;
            default:
                mode = CatalogVisibilityMode.OnRequest;
                discoveryHidden = true;
                return false;
        }
    }
}

public enum ContainerKind { Domain = 0, DataProduct = 1 }

public readonly record struct ContainerRef(ContainerKind Kind, Guid Id);

public sealed record ContainerDefaults(
    ContainerRef Container,
    Sid? OwnerGroupSid,
    ProtectionClass? DefaultClass,
    CatalogVisibilityMode Visibility,
    bool IsValid = true)
{
    public static ContainerDefaults Unassigned =>
        new(new ContainerRef(ContainerKind.Domain, Guid.Empty), null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, IsValid: false);
}

public sealed record GovernanceDomain(
    Guid Id,
    TenantId Tenant,
    string Name,
    string? Description,
    string? Contact,
    Sid? OwnerGroupSid,
    ProtectionClass? DefaultClass,
    CatalogVisibilityMode Visibility,
    bool IsSystemUnassigned,
    int Version,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public sealed record ObjectProtection(ProtectionClass? Class, string? MaskCategory = null, string? Source = null);

public sealed record ColumnProtection(ProtectionClass EffectiveClass, string? EffectiveMaskCategory);

public sealed record EffectiveProtection(
    ContainerRef Container,
    Sid? OwnerGroupSid,
    ProtectionClass TableClass,
    ProtectionClass DeclaredTableClass,
    string? TableMaskCategory,
    IReadOnlyDictionary<string, ColumnProtection> Columns,
    CatalogVisibilityMode Visibility,
    ContainerRef? AssignedDomain = null);
