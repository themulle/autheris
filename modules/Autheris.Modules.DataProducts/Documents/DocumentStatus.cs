namespace Autheris.Modules.DataProducts.Documents;

using System;

/// <summary>The lifecycle words both standards use for <c>status</c>. The standards leave the field free text; only these are accepted.</summary>
public enum DocumentStatus
{
    /// <summary><c>proposed</c> or <c>draft</c>.</summary>
    Draft,

    /// <summary><c>active</c>.</summary>
    Active,

    /// <summary><c>deprecated</c>.</summary>
    Deprecated,

    /// <summary><c>retired</c>.</summary>
    Retired,
}

internal static class DocumentStatuses
{
    public static bool TryParse(string value, out DocumentStatus status)
    {
        status = DocumentStatus.Draft;
        if (value.Equals("proposed", StringComparison.OrdinalIgnoreCase) || value.Equals("draft", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (value.Equals("active", StringComparison.OrdinalIgnoreCase))
        {
            status = DocumentStatus.Active;
            return true;
        }

        if (value.Equals("deprecated", StringComparison.OrdinalIgnoreCase))
        {
            status = DocumentStatus.Deprecated;
            return true;
        }

        if (value.Equals("retired", StringComparison.OrdinalIgnoreCase))
        {
            status = DocumentStatus.Retired;
            return true;
        }

        return false;
    }
}
