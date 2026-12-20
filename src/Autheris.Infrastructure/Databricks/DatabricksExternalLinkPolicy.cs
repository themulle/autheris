namespace Autheris.Infrastructure.Databricks;

using System.ComponentModel.DataAnnotations;
using Autheris.Domain.Options;

/// <summary>
/// Rules for the opt-in <see cref="DatabricksResultDisposition.ExternalLinks"/> result transfer (#2006): which storage hosts a
/// pre-signed link may point to and the start-up validation of the data source settings. An allowlist entry is either one exact
/// DNS name or a suffix with a leading dot that has at least two labels (<c>.dfs.core.windows.net</c>, never <c>.net</c>).
/// </summary>
public static class DatabricksExternalLinkPolicy
{
    /// <summary>
    /// True when <paramref name="uri"/> is an absolute HTTPS URL on the default port without user info whose host matches an entry
    /// of <paramref name="allowedHosts"/>. Everything else is refused.
    /// </summary>
    public static bool IsAllowed(Uri? uri, IReadOnlyList<string>? allowedHosts)
    {
        if (uri is null || !uri.IsAbsoluteUri || allowedHosts is not { Count: > 0 } ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal) ||
            !uri.IsDefaultPort || !string.IsNullOrEmpty(uri.UserInfo) || uri.HostNameType != UriHostNameType.Dns)
        {
            return false;
        }

        var host = uri.IdnHost;
        foreach (var entry in allowedHosts)
        {
            if (IsValidEntry(entry) && Matches(host, entry))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>True for one exact DNS name or a leading-dot suffix of at least two labels.</summary>
    public static bool IsValidEntry(string? entry)
    {
        if (string.IsNullOrEmpty(entry))
        {
            return false;
        }

        if (entry[0] != '.')
        {
            return DatabricksHostPolicy.IsValidHost(entry);
        }

        var suffix = entry[1..];
        return suffix.Contains('.', StringComparison.Ordinal) && DatabricksHostPolicy.IsValidHost(suffix);
    }

    /// <summary>
    /// Start-up validation of one Databricks data source: <c>ExternalLinks</c> needs a non-empty allowlist of valid entries;
    /// invalid entries are refused for every disposition so a typo never waits for the switch.
    /// </summary>
    public static void Validate(string name, DatabricksDataSourceOptions db)
    {
        ArgumentNullException.ThrowIfNull(db);
        var hosts = db.ExternalLinkAllowedHosts ?? [];
        foreach (var entry in hosts)
        {
            if (!IsValidEntry(entry))
            {
                throw new ValidationException($"Databricks data source '{name}': every ExternalLinkAllowedHosts entry must be one exact DNS name or a suffix with a leading dot and at least two labels.");
            }
        }

        if (!Enum.IsDefined(db.ResultDisposition))
        {
            throw new ValidationException($"Databricks data source '{name}': ResultDisposition must be Inline or ExternalLinks.");
        }

        if (db.ResultDisposition != DatabricksResultDisposition.ExternalLinks)
        {
            return;
        }

        if (hosts.Count == 0)
        {
            throw new ValidationException($"Databricks data source '{name}': ResultDisposition ExternalLinks requires at least one ExternalLinkAllowedHosts entry.");
        }

        if (db.MaxStreamedBytes < 1024 || db.MaxStreamedRows < 1)
        {
            throw new ValidationException($"Databricks data source '{name}': MaxStreamedBytes must be at least 1024 and MaxStreamedRows at least 1.");
        }
    }

    private static bool Matches(string host, string entry) =>
        entry[0] == '.'
            ? host.Length > entry.Length && host.EndsWith(entry, StringComparison.OrdinalIgnoreCase)
            : string.Equals(host, entry, StringComparison.OrdinalIgnoreCase);
}
