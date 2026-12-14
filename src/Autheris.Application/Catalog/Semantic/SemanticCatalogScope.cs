namespace Autheris.Application.Catalog.Semantic;

using System.Security.Claims;
using Autheris.Application.Catalog.Services;

/// <summary>
/// Standing rules of the persisted semantic catalog (#112 A1-3). The catalog has one partition (the governance domain); a caller without
/// catalog standing (no SID) sees no manifest.
/// </summary>
public sealed class SemanticCatalogScope
{
    public static readonly SemanticCatalogScope Instance = new();

    /// <summary>True when the caller may use the semantic catalog (an authenticated principal with a SID).</summary>
    public static bool HasStanding(ClaimsPrincipal? principal) => CallerScopeResolver.Resolve(principal) != CallerScope.None;
}
