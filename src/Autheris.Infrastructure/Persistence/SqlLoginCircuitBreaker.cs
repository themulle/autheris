using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Lockout protection for SQL Server data sources. A credential failure (error 18456/18452, a rejected login or a credential-type managed NTLM
/// failure) opens the breaker for <see cref="DataSourceConnectionOptions.LoginFailureCooldownSeconds"/>; while it is open the factory fails
/// closed with <see cref="SqlSourceLoginBlockedException"/> without contacting the server, so neither the catalog build, query execution nor the
/// connectivity probe can drive the Active Directory bad-password counter. The breaker is keyed by a fingerprint of the credential identity
/// (connection string and WindowsAuth settings, never a resolved secret), so a corrected configuration lifts it. Network, timeout and server
/// state failures (shutdown, startup, failover, database unavailable, severity 20+; <see cref="SqlServerLoginErrorClassifier"/>) never open it. State is per process: every replica has its own breaker.
/// </summary>
internal sealed class SqlLoginCircuitBreaker
{
    private static readonly HashSet<string> CredentialStatuses = new(StringComparer.Ordinal)
    {
        "InvalidCredentials", "UnknownCredentials", "CredentialsExpired"
    };

    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;
    private readonly ILogger? _logger;
    private readonly Func<string, DateTime?> _credentialStamp;

    /// <param name="credentialStamp">
    /// Last-write time of a credential file (Kerberos credential cache, keytab, NTLM user file); null when it does not exist. Test seam.
    /// </param>
    public SqlLoginCircuitBreaker(TimeProvider? time = null, ILogger? logger = null, Func<string, DateTime?>? credentialStamp = null)
    {
        _time = time ?? TimeProvider.System;
        _logger = logger;
        _credentialStamp = credentialStamp ?? FileStamp;
    }

    /// <summary>Throws <see cref="SqlSourceLoginBlockedException"/> while the breaker of this credential identity is open.</summary>
    public void ThrowIfOpen(DataSourceConnectionOptions options)
    {
        if (options.LoginFailureCooldownSeconds <= 0 || _entries.IsEmpty)
        {
            return;
        }

        string key = Fingerprint(options);
        if (!_entries.TryGetValue(key, out var entry))
        {
            // same configuration, changed credential material (renewed Kerberos ticket, rotated keytab or NTLM file): the block is lifted
            string prefix = IdentityPrefix(key);
            foreach (var stale in _entries.Keys)
            {
                if (stale.StartsWith(prefix, StringComparison.Ordinal) && _entries.TryRemove(stale, out _))
                {
                    _logger?.LogInformation("SQL Server login block lifted: the credential files of the data source changed since the failed login.");
                }
            }

            return;
        }

        var remaining = entry.OpenUntil - _time.GetUtcNow();
        if (remaining <= TimeSpan.Zero)
        {
            _entries.TryRemove(key, out _);
            return;
        }

        throw new SqlSourceLoginBlockedException(remaining, entry.Reason);
    }

    /// <summary>Clears the breaker after a successful open.</summary>
    public void RecordSuccess(DataSourceConnectionOptions options)
    {
        if (!_entries.IsEmpty)
        {
            string prefix = IdentityPrefix(Fingerprint(options));
            foreach (var key in _entries.Keys)
            {
                if (key.StartsWith(prefix, StringComparison.Ordinal))
                {
                    _entries.TryRemove(key, out _);
                }
            }
        }
    }

    /// <summary>Opens the breaker when <paramref name="failure"/> is a login failure; returns whether it did.</summary>
    public bool RecordFailure(DataSourceConnectionOptions options, Exception failure)
    {
        if (options.LoginFailureCooldownSeconds <= 0 || !IsLoginFailure(failure, out string reason))
        {
            return false;
        }

        var cooldown = TimeSpan.FromSeconds(options.LoginFailureCooldownSeconds);
        _entries[Fingerprint(options)] = new Entry(_time.GetUtcNow() + cooldown, reason);
        _logger?.LogWarning(
            "SQL Server login failed ({Reason}); further connections of this data source are blocked for {CooldownSeconds} s to protect the account from lockout (this replica only).",
            reason, options.LoginFailureCooldownSeconds);
        return true;
    }

    /// <summary>
    /// True for credential errors only: a credential-type NTLM status, 18456/18452 and <see cref="SqlServerWindowsAuthFailureCategory.LoginRejected"/>.
    /// Server, database and transport states (<see cref="SqlServerLoginErrorClassifier.IsNonCredential(Exception?)"/>: shutdown, failover,
    /// severity 20+, network) never count, even when wrapped in a rejected login.
    /// </summary>
    internal static bool IsLoginFailure(Exception failure, out string reason)
    {
        // the client itself found the credentials invalid: no server state can make that a transient error
        for (var current = failure; current is not null; current = current.InnerException)
        {
            if (current is SqlServerWindowsAuthException { Category: SqlServerWindowsAuthFailureCategory.NtlmNegotiation, NtlmStatus: { } status }
                && CredentialStatuses.Contains(status))
            {
                reason = $"NtlmNegotiation, NtlmStatus={status}";
                return true;
            }
        }

        if (SqlServerLoginErrorClassifier.IsNonCredential(failure))
        {
            reason = string.Empty;
            return false;
        }

        for (var current = failure; current is not null; current = current.InnerException)
        {
            switch (current)
            {
                case SqlServerWindowsAuthException { Category: SqlServerWindowsAuthFailureCategory.LoginRejected } auth:
                    reason = auth.SqlNumber is { } n ? $"LoginRejected, SqlNumber={n}" : "LoginRejected";
                    return true;
                case SqlException sql when SqlServerLoginErrorClassifier.CredentialNumbers.Contains(sql.Number):
                    reason = $"SqlNumber={sql.Number}";
                    return true;
            }
        }

        reason = string.Empty;
        return false;
    }

    /// <summary>
    /// The breaker key: <c>identity:stamp</c>. The identity is a hash of the configuration (connection string and WindowsAuth settings, never
    /// a resolved secret); the stamp is a hash of the last-write times of the credential files, so a renewed ticket or rotated keytab lifts
    /// the block while repeated failures with unchanged credentials keep it. A missing or unreadable file always yields the same stamp.
    /// </summary>
    internal string Fingerprint(DataSourceConnectionOptions options)
    {
        var w = options.WindowsAuth;
        string text = string.Join('\u001f',
            options.Provider, options.ConnectionString, options.PasswordKeyVaultRef,
            w?.Mode, w?.Domain, w?.Username, w?.PasswordRef, w?.NtlmUserFilePath, w?.ServicePrincipalName,
            w?.KerberosConfigPath, w?.KerberosKeytabPath, w?.KerberosCachePath, w?.UseManagedNtlm);
        string identity = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
        if (w is null)
        {
            return identity + ":";
        }

        string cache = w.KerberosCachePath ?? CachePathFromEnvironment() ?? string.Empty;
        string stamps = string.Join('\u001f', Stamp(cache), Stamp(w.KerberosKeytabPath), Stamp(w.NtlmUserFilePath));
        return identity + ":" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(stamps)))[..16];
    }

    private static string IdentityPrefix(string key) => key[..(key.IndexOf(':', StringComparison.Ordinal) + 1)];

    private string Stamp(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        try
        {
            return _credentialStamp(Path.GetFullPath(path))?.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "-";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return "-";
        }
    }

    /// <summary>A file credential cache from <c>KRB5CCNAME</c> (<c>FILE:/path</c> or a plain path); other cache types have no file stamp.</summary>
    private static string? CachePathFromEnvironment()
    {
        var value = Environment.GetEnvironmentVariable("KRB5CCNAME");
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (value.StartsWith("FILE:", StringComparison.Ordinal))
        {
            return value[5..];
        }

        return value.Contains(':', StringComparison.Ordinal) ? null : value;
    }

    private static DateTime? FileStamp(string path) => File.Exists(path) ? File.GetLastWriteTimeUtc(path) : null;

    private sealed record Entry(DateTimeOffset OpenUntil, string Reason);
}
