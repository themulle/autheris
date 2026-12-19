namespace Autheris.Domain.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;

/// <summary>
/// Issue #1990: reads the Microsoft Entra Agent ID facts of a validated token. <c>xms_act_fct</c> and <c>xms_sub_fct</c> are space-separated
/// lists of odd integers in any order (<c>11</c> = agent identity, <c>13</c> = agent user account); <c>xms_par_app_azp</c> is the application
/// id of the parent agent identity blueprint. A JSON array arrives as one claim per element, so every claim of a type is read.
/// </summary>
public static class AgentIdentityClaims
{
    public const string ActorFactsClaimType = "xms_act_fct";
    public const string SubjectFactsClaimType = "xms_sub_fct";
    public const string ParentAppClaimType = "xms_par_app_azp";

    /// <summary>The facet value of an agent identity.</summary>
    public const string AgentIdentityFacet = "11";

    /// <summary>The facet value of an agent user account.</summary>
    public const string AgentUserFacet = "13";

    /// <summary>Outcome of parsing one facet claim type.</summary>
    public enum FacetState
    {
        Absent,
        Malformed,
        Present
    }

    /// <summary>
    /// True for an app-only token that describes an autonomous agent identity: some <c>idtyp</c> is <c>app</c> and none is another value,
    /// some <c>xms_act_fct</c> value lists <c>11</c>, and no <c>xms_sub_fct</c> value lists <c>13</c>. Lenient about the rest of the format on
    /// purpose: this predicate only ever adds restrictions and audit labels; admission parses the facets strictly with <see cref="ReadFacets"/>.
    /// </summary>
    public static bool IsAgentIdentity(IEnumerable<Claim>? claims)
    {
        if (claims is null)
        {
            return false;
        }

        var app = false;
        var actor = false;
        var agentUser = false;
        foreach (var claim in claims)
        {
            if (string.Equals(claim.Type, "idtyp", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.Equals(claim.Value?.Trim(), "app", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                app = true;
            }
            else if (string.Equals(claim.Type, ActorFactsClaimType, StringComparison.OrdinalIgnoreCase))
            {
                actor |= ListsFacet(claim.Value, AgentIdentityFacet);
            }
            else if (string.Equals(claim.Type, SubjectFactsClaimType, StringComparison.OrdinalIgnoreCase))
            {
                agentUser |= ListsFacet(claim.Value, AgentUserFacet);
            }
        }

        return app && actor && !agentUser;
    }

    /// <summary>
    /// The normalized (lowercase <c>D</c> format) blueprint application id when every <c>xms_par_app_azp</c> claim carries the same GUID;
    /// otherwise null.
    /// </summary>
    public static string? ReadBlueprintAppId(IEnumerable<Claim>? claims)
    {
        if (claims is null)
        {
            return null;
        }

        Guid? found = null;
        foreach (var claim in claims)
        {
            if (!string.Equals(claim.Type, ParentAppClaimType, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!Guid.TryParseExact(claim.Value?.Trim(), "D", out var id) || id == Guid.Empty || (found is { } prior && prior != id))
            {
                return null;
            }

            found = id;
        }

        return found?.ToString("D");
    }

    /// <summary>
    /// Strict parse of one facet claim type: <see cref="FacetState.Absent"/> without a claim, <see cref="FacetState.Malformed"/> when any
    /// element is not a positive odd integer, otherwise <see cref="FacetState.Present"/> with the parsed values.
    /// </summary>
    public static FacetState ReadFacets(ClaimsPrincipal principal, string claimType, out IReadOnlySet<int> values)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var set = new HashSet<int>();
        values = set;
        var any = false;
        foreach (var claim in principal.FindAll(claimType))
        {
            any = true;
            var parts = (claim.Value ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length == 0)
            {
                return FacetState.Malformed;
            }

            foreach (var part in parts)
            {
                if (part.Length > 9
                    || !int.TryParse(part, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var value)
                    || value <= 0
                    || value % 2 == 0)
                {
                    return FacetState.Malformed;
                }

                set.Add(value);
            }
        }

        return any ? FacetState.Present : FacetState.Absent;
    }

    private static bool ListsFacet(string? value, string facet)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (var part in value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (string.Equals(part, facet, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
