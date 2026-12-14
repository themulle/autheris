using System.Collections.Frozen;
using Microsoft.Data.SqlClient;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Separates SQL Server login failures that concern the credentials from failures that say nothing about them. Only a credential error may
/// open the login circuit breaker; a server that is shutting down, starting, failing over, throttling or unreachable must not block the
/// data source after it is back.
/// </summary>
internal static class SqlServerLoginErrorClassifier
{
    /// <summary>
    /// The server rejected the identity: 18456 (login failed: bad password, unknown or disabled login, no CONNECT permission) and 18452
    /// (untrusted domain / Extended Protection). Repeating them can drive the Active Directory bad-password counter.
    /// </summary>
    public static readonly FrozenSet<int> CredentialNumbers = new[] { 18456, 18452 }.ToFrozenSet();

    /// <summary>
    /// Server, database or transport states. 4060 ("Cannot open database requested by the login") is raised after authentication
    /// succeeded (database missing, offline, restoring, failing over, or the login has no user in it), so it never counts as a bad password.
    /// 18451 ("Only administrators may connect at this time") is raised while the server starts, shuts down or runs single-user.
    /// </summary>
    public static readonly FrozenSet<int> NonCredentialNumbers = new[]
    {
        // shutdown, startup, single-user
        6005, 6006, 18451,
        // database unavailable, Azure SQL failover, throttling and firewall
        4060, 40613, 40197, 40501, 40540, 40143, 40615, 49918, 49919, 49920, 10928, 10929, 1205,
        // transport and network: timeout, broken session, no process on the other end, unreachable host
        -2, -1, 2, 53, 64, 121, 233, 10051, 10053, 10054, 10060, 10061, 10065, 11001
    }.ToFrozenSet();

    /// <summary>Errors of this severity class or higher break the connection; they are server or transport faults, never a credential verdict.</summary>
    public const int FatalSeverityClass = 20;

    /// <summary>
    /// True when any SQL error of <paramref name="failure"/> or its inner exceptions is a server, database or transport state
    /// (<see cref="NonCredentialNumbers"/> or severity class 20 and higher). Every error of a <see cref="SqlException"/> is checked, so a
    /// shutdown error that is accompanied by a "Login failed" entry still counts as non-credential.
    /// </summary>
    public static bool IsNonCredential(Exception? failure)
    {
        for (var current = failure; current is not null; current = current.InnerException)
        {
            switch (current)
            {
                case SqlException sql:
                    if (IsNonCredential(sql.Number, sql.Class))
                    {
                        return true;
                    }

                    foreach (SqlError error in sql.Errors)
                    {
                        if (IsNonCredential(error.Number, error.Class))
                        {
                            return true;
                        }
                    }

                    break;
                case SqlServerWindowsAuthException { SqlNumber: { } number } auth when IsNonCredential(number, auth.SqlClass):
                    return true;
                default:
                    if (ReadProviderError(current) is { } provider && IsNonCredential(provider.Number, provider.Class))
                    {
                        return true;
                    }

                    break;
            }
        }

        return false;
    }

    /// <summary>True for <see cref="NonCredentialNumbers"/> and for severity class 20 and higher.</summary>
    public static bool IsNonCredential(int number, int? errorClass) =>
        NonCredentialNumbers.Contains(number) || errorClass >= FatalSeverityClass;

    /// <summary>
    /// Number, state, class and message of the first SQL error in the inner-exception chain: the first entry of a <see cref="SqlException"/>,
    /// or a provider exception (test double, wrapper) that exposes an <c>int Number</c>. Null when there is none.
    /// </summary>
    public static (int? Number, int? State, int? Class, string Message)? FirstError(Exception ex)
    {
        for (var current = ex; current is not null; current = current.InnerException)
        {
            if (current is SqlException sql)
            {
                if (sql.Errors.Count > 0 && sql.Errors[0] is { } first)
                {
                    return (first.Number, first.State, first.Class, sql.Message);
                }

                return (sql.Number, sql.State, sql.Class, sql.Message);
            }

            if (ReadProviderError(current) is { } error)
            {
                return (error.Number, error.State, error.Class, current.Message);
            }
        }

        return null;
    }

    /// <summary>Duck typing for provider exceptions other than <see cref="SqlException"/>: an <c>int Number</c>, optional byte/int State and Class.</summary>
    private static (int Number, int? State, int? Class)? ReadProviderError(Exception current)
    {
        var type = current.GetType();
        var numProp = type.GetProperty("Number");
        if (numProp is null || numProp.PropertyType != typeof(int))
        {
            return null;
        }

        return ((int)numProp.GetValue(current)!, AsInt(type.GetProperty("State")?.GetValue(current)), AsInt(type.GetProperty("Class")?.GetValue(current)));
    }

    private static int? AsInt(object? value) => value switch
    {
        int i => i,
        byte b => b,
        _ => null
    };
}
