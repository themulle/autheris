namespace Autheris.Application.Governance.Paging;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// opaque keyset cursor. It only encodes a position (a chain sequence or an id) and carries no authority: every page query
/// still applies the caller's filters, so a forged or replayed cursor can never widen what a caller may read.
/// </summary>
public static class PageCursor
{
    private const string Prefix = "c1.";

    public static string Encode(string position)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(position);
        return Prefix + Convert.ToBase64String(Encoding.UTF8.GetBytes(position)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static string Encode(long position) => Encode(position.ToString(CultureInfo.InvariantCulture));

    /// <summary>Returns false for a missing, malformed or foreign cursor (callers answer 400, never fall back to the first page silently).</summary>
    public static bool TryDecode(string? cursor, out string position) =>
        TryDecode(cursor, 256, out position);

    /// <summary>Returns false for a missing, oversized, malformed or foreign cursor.</summary>
    public static bool TryDecode(string? cursor, int maxLength, out string position)
    {
        position = string.Empty;
        if (string.IsNullOrEmpty(cursor) || cursor.Length > maxLength || !cursor.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var b64 = cursor[Prefix.Length..].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        try
        {
            position = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
            return position.Length > 0;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static bool TryDecodeLong(string? cursor, out long position)
    {
        position = 0;
        return TryDecode(cursor, out var raw) &&
               long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out position) &&
               position > 0;
    }
}

/// <summary>Keyset page request over the audit chain, newest first. <see cref="BeforeSequence"/> is exclusive.</summary>
/// <param name="EventTypes">When set, only rows of these event types (exact match). An empty set matches nothing.</param>
/// <param name="TargetTables">When set, only rows of exactly these objects (ignoring case). An empty set matches nothing.</param>
public sealed record AuditLogPageQuery(
    string? TargetTable = null,
    Sid? Actor = null,
    DateTimeOffset? Since = null,
    long? BeforeSequence = null,
    int PageSize = AuditLogPageQuery.DefaultPageSize,
    IReadOnlyCollection<string>? EventTypes = null,
    IReadOnlyCollection<string>? TargetTables = null)
{
    public const int DefaultPageSize = 100;
    public const int MaxPageSize = 500;

    /// <summary>Upper bound of values in one <see cref="EventTypes"/> or <see cref="TargetTables"/> filter (bound parameters per statement).</summary>
    public const int MaxFilterValues = 1000;

    public int EffectivePageSize => Math.Clamp(PageSize, 1, MaxPageSize);
}

/// <param name="NextBeforeSequence">Null when this is the last page.</param>
public sealed record AuditLogPage(IReadOnlyList<AuditLogEntry> Items, long? NextBeforeSequence);

/// <summary>Keyset page request over the consents, ordered by id. <see cref="AfterId"/> is exclusive.</summary>
/// <param name="DomainId">When set, only grants on tables assigned to this governance domain (joined in the query, never truncated).</param>
/// <param name="IncludePatternGrants">When true, grants on an object pattern (no single table) are returned too, with an empty table identifier; the table, domain and kind filters still apply to them as to any grant.</param>
/// <param name="Grantees">When non-empty, matches consents whose normalized grantee SID is in this set (capped at <see cref="MaxGranteeFilterCount"/>; takes precedence over <see cref="Grantee"/>).</param>
public sealed record ConsentPageQuery(
    TableIdentifier? Table = null,
    GranteeType? GranteeType = null,
    string? Grantee = null,
    bool IncludeInactive = false,
    Guid? AfterId = null,
    int PageSize = ConsentPageQuery.DefaultPageSize,
    Autheris.Domain.Model.PermissionGrantKind? GrantKind = Autheris.Domain.Model.PermissionGrantKind.Data,
    Guid? DomainId = null,
    IReadOnlyList<string>? Grantees = null,
    bool IncludePatternGrants = false)
{
    public const int DefaultPageSize = 100;
    public const int MaxPageSize = 500;
    public const int MaxGranteeFilterCount = 256;

    public int EffectivePageSize => Math.Clamp(PageSize, 1, MaxPageSize);
}

/// <param name="NextAfterId">Null when this is the last page.</param>
public sealed record ConsentPage(IReadOnlyList<Consent> Items, Guid? NextAfterId);
