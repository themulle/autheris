namespace Autheris.Infrastructure.Persistence.Dialects;

/// <summary>How an upsert treats one column.</summary>
public enum GovernanceUpsertRole
{
    /// <summary>Part of the conflict key: inserted, matched on, never updated.</summary>
    Key,

    /// <summary>Inserted, and overwritten with the bound value when the key already exists.</summary>
    Update,

    /// <summary>Inserted only; an existing row keeps its stored value (for example <c>created_at</c>).</summary>
    InsertOnly,
}

/// <summary>
/// One column of <see cref="IGovernanceSqlDialect.UpsertBound"/>: the column name and the name of the bound parameter (with its <c>@</c>
/// prefix) that carries its value. Both are validated identifiers; no value is ever inlined.
/// </summary>
public readonly record struct GovernanceUpsertColumn(string Name, string Parameter, GovernanceUpsertRole Role = GovernanceUpsertRole.Update)
{
    public static GovernanceUpsertColumn Key(string name, string parameter) => new(name, parameter, GovernanceUpsertRole.Key);

    public static GovernanceUpsertColumn InsertOnly(string name, string parameter) => new(name, parameter, GovernanceUpsertRole.InsertOnly);
}

/// <summary>Validation and rendering shared by the engine dialects for <see cref="IGovernanceSqlDialect.UpsertBound"/>.</summary>
internal static class GovernanceUpsertSql
{
    public static void Validate(ReadOnlySpan<GovernanceUpsertColumn> columns)
    {
        var keys = 0;
        foreach (var column in columns)
        {
            GovernanceSqlInput.Identifier(column.Name, nameof(columns));
            var parameter = column.Parameter;
            if (parameter is null || parameter.Length < 2 || parameter[0] != '@')
            {
                throw new ArgumentException("An upsert parameter must be an '@'-prefixed identifier.", nameof(columns));
            }

            GovernanceSqlInput.Identifier(parameter[1..], nameof(columns));
            if (!Enum.IsDefined(column.Role))
            {
                throw new ArgumentOutOfRangeException(nameof(columns), "Unknown upsert column role.");
            }

            keys += column.Role == GovernanceUpsertRole.Key ? 1 : 0;
        }

        if (keys == 0)
        {
            throw new ArgumentException("Key columns cannot be empty for upsert.", nameof(columns));
        }
    }

    /// <summary>Appends the selected part of each column whose role passes <paramref name="include"/>, joined by <paramref name="separator"/>.</summary>
    public static void AppendJoined(
        System.Text.StringBuilder sb,
        ReadOnlySpan<GovernanceUpsertColumn> columns,
        Func<GovernanceUpsertRole, bool> include,
        Func<GovernanceUpsertColumn, string> render,
        string separator)
    {
        var first = true;
        foreach (var column in columns)
        {
            if (!include(column.Role))
            {
                continue;
            }

            if (!first)
            {
                sb.Append(separator);
            }

            sb.Append(render(column));
            first = false;
        }
    }

    public static bool HasUpdates(ReadOnlySpan<GovernanceUpsertColumn> columns)
    {
        foreach (var column in columns)
        {
            if (column.Role == GovernanceUpsertRole.Update)
            {
                return true;
            }
        }

        return false;
    }
}
