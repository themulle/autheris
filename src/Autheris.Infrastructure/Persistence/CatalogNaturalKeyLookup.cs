namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Natural-key lookups of catalog objects (source, schema, name compared case-insensitively). The schema enforces the key as unique, so
/// at most one row may match; a second match means the key is not enforced (drift) and the lookup fails closed instead of taking an
/// arbitrary row.
/// </summary>
internal static class CatalogNaturalKeyLookup
{
    /// <summary>Executes <paramref name="cmd"/> and returns the first column of the only row, or null when no row matches.</summary>
    /// <exception cref="CatalogIdentityConflictException">More than one row matches.</exception>
    internal static async Task<object?> ReadSingleValueAsync(DbCommand cmd, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(cmd);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await ReadSingleValueAsync(reader, ct).ConfigureAwait(false);
    }

    /// <summary>Returns the first column of the only row of <paramref name="reader"/>, or null when it has no row.</summary>
    /// <exception cref="CatalogIdentityConflictException">The reader has more than one row.</exception>
    internal static async Task<object?> ReadSingleValueAsync(DbDataReader reader, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(reader);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        var value = reader.IsDBNull(0) ? null : reader.GetValue(0);
        if (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            throw new CatalogIdentityConflictException();
        }

        return value;
    }
}

/// <summary>More than one catalog object matches a natural key case-insensitively; the operation fails closed.</summary>
public sealed class CatalogIdentityConflictException : InvalidOperationException
{
    public CatalogIdentityConflictException()
        : base("More than one catalog object matches the identifier case-insensitively; the lookup fails closed.")
    {
    }
}
