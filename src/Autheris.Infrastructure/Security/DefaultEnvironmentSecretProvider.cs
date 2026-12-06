using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Security;

public sealed partial class DefaultEnvironmentSecretProvider : IKeyVaultSecretProvider
{
    private readonly IConfiguration? _configuration;
    private readonly IHostEnvironment? _environment;
    private readonly Microsoft.Extensions.Logging.ILogger<DefaultEnvironmentSecretProvider>? _logger;

    private readonly string _secretsDirectory;
    private IDatasourceSecretStore? _datasourceStore;
    private readonly Func<IDatasourceSecretStore>? _datasourceStoreFactory;
    private readonly TimeProvider _timeProvider;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte[]> _inMemorySecrets = new(StringComparer.OrdinalIgnoreCase);

    public DefaultEnvironmentSecretProvider(
        IConfiguration? configuration = null,
        IHostEnvironment? environment = null,
        Microsoft.Extensions.Logging.ILogger<DefaultEnvironmentSecretProvider>? logger = null,
        string? secretsDirectory = null,
        IDatasourceSecretStore? datasourceStore = null,
        TimeProvider? timeProvider = null,
        Func<IDatasourceSecretStore>? datasourceStoreFactory = null)
    {
        _datasourceStore = datasourceStore;
        _datasourceStoreFactory = datasourceStoreFactory;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _configuration = configuration;
        _environment = environment;
        _logger = logger;
        _secretsDirectory = string.IsNullOrWhiteSpace(secretsDirectory) ? "/run/secrets" : Path.GetFullPath(secretsDirectory);
    }

    public void SetSecret(string secretRef, byte[] secretBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secretRef);
        ArgumentNullException.ThrowIfNull(secretBytes);

        // SR-H-03: runtime-written secrets are confined to the datasource namespace so they can never shadow
        // operator-configured secrets (forwardauth-secret, audit keys, ...), which are checked after this map on reads.
        if (!DatasourceSecretRefPolicy.IsInDatasourceNamespace(secretRef))
        {
            throw new ArgumentException("Secrets can only be set inside the 'datasource:' namespace.", nameof(secretRef));
        }

        SetDatasourceSecret(secretRef, secretBytes);
    }

    public byte[] GetSecretBytes(string secretRef)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secretRef);

        // INF-11: datasource: references resolve strictly from the server-managed store (encrypted rows in the governance database)
        // or, for the reserved Git-sync namespace, from operator-mounted files. They never fall back to URI, alias, config or env lookups.
        if (secretRef.StartsWith(DatasourceSecretRefPolicy.Namespace, StringComparison.OrdinalIgnoreCase))
        {
            return GetDatasourceSecret(secretRef);
        }

        if (_inMemorySecrets.TryGetValue(secretRef, out var nonDatasourceMemorySecret))
        {
            return nonDatasourceMemorySecret;
        }

        // SC-07: Support file: reference type for container secrets mounted under /run/secrets/
        if (secretRef.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            var filePath = secretRef["file:".Length..].Trim();
            if (string.IsNullOrWhiteSpace(filePath))
            {
                throw new InvalidOperationException($"Security error: Empty file path in secret reference ({DescribeReference(secretRef)}).");
            }

            var fullPath = Path.GetFullPath(filePath);
            var allowedDir = _secretsDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var fileBytes = ReadSecretFile(fullPath, allowedDir, secretRef, null);

            // An empty or whitespace-only secret is never valid: configuration and environment values are skipped the same way.
            if (fileBytes.Length == 0)
            {
                throw new InvalidOperationException($"Security error: Secret file ({DescribeReference(secretRef)}) does not exist.");
            }

            ValidateSecretLength(fileBytes, secretRef);
            return fileBytes;
        }

        var candidates = new List<string> { secretRef };

        // 1. If secretRef is an HTTPS Azure Key Vault URI (e.g. https://my-vault.vault.azure.net/secrets/audit-signing-key)
        if (Uri.TryCreate(secretRef, UriKind.Absolute, out var uri) &&
            string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
            IsValidVaultHost(uri.Host))
        {
            var segments = uri.Segments
                .Select(s => s.Trim('/'))
                .Where(s => !string.IsNullOrEmpty(s) && !string.Equals(s, "secrets", StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (segments.Count > 0)
            {
                var secretName = segments[0];
                candidates.Add(secretName);
                candidates.Add(secretName.Replace("-", "_", StringComparison.Ordinal));
                candidates.Add(secretName.Replace("-", ":", StringComparison.Ordinal));
            }
        }

        // 2. Namespaced aliases strictly derived from the requested secretRef
        var cleanRef = secretRef.Replace(":", "__", StringComparison.Ordinal).Replace("-", "_", StringComparison.Ordinal).ToUpperInvariant();
        candidates.Add(cleanRef);
        candidates.Add(secretRef.Replace("-", "_", StringComparison.Ordinal));
        candidates.Add(secretRef.Replace("-", ":", StringComparison.Ordinal));

        // 3. Strictly bounded well-known aliases (exact match only, preventing accidental cross-secret collisions)
        // R-DEP-1: well-known aliases apply to exact reference names only. A prefix match ("audit:tenant-x") would
        // silently resolve a missing, specific secret to the global one.
        if (string.Equals(secretRef, "hmac-masking-secret", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(secretRef, "HMAC_SECRET", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(secretRef, "HMAC_SECRET_KEY", StringComparison.OrdinalIgnoreCase))
        {
            candidates.Add("HMAC_SECRET");
            candidates.Add("HMAC_SECRET_KEY");
            candidates.Add("Gateway:DataMasking:HmacSecret");
            candidates.Add("Gateway__DataMasking__HmacSecret");
        }
        else if (string.Equals(secretRef, "audit-hmac-key", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(secretRef, "AUDIT_HMAC_KEY", StringComparison.OrdinalIgnoreCase))
        {
            candidates.Add("AUDIT_HMAC_KEY");
            candidates.Add("Gateway:GovernanceDb:AuditHmacKey");
            candidates.Add("Gateway__GovernanceDb__AuditHmacKey");
        }
        else if (string.Equals(secretRef, "forwardauth-secret", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(secretRef, "FORWARDAUTH_SHARED_SECRET", StringComparison.OrdinalIgnoreCase))
        {
            candidates.Add("FORWARDAUTH_SHARED_SECRET");
            candidates.Add("Gateway:Authentication:ForwardAuth:SharedSecret");
            candidates.Add("Gateway__Authentication__ForwardAuth__SharedSecret");
        }

        foreach (var key in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var secretVal = _configuration?[key];
            if (!string.IsNullOrWhiteSpace(secretVal))
            {
                _logger?.LogWarning("Secret reference '{SecretRef}' resolved from configuration key '{CandidateKey}'. In production, ensure sensitive secrets are stored securely in Azure Key Vault or environment variables rather than configuration files.", SanitizeForLog(DescribeReference(secretRef)), SanitizeForLog(key));
                var bytes = Encoding.UTF8.GetBytes(secretVal);
                ValidateSecretLength(bytes, secretRef);
                return bytes;
            }

            var envVal = Environment.GetEnvironmentVariable(key.Replace(":", "__", StringComparison.Ordinal).Replace("-", "_", StringComparison.Ordinal));
            if (!string.IsNullOrWhiteSpace(envVal))
            {
                _logger?.LogDebug("Resolved secret reference '{SecretRef}' using environment variable '{CandidateKey}'.", SanitizeForLog(DescribeReference(secretRef)), SanitizeForLog(key));
                var bytes = Encoding.UTF8.GetBytes(envVal);
                ValidateSecretLength(bytes, secretRef);
                return bytes;
            }

            envVal = Environment.GetEnvironmentVariable(key);
            if (!string.IsNullOrWhiteSpace(envVal))
            {
                _logger?.LogDebug("Resolved secret reference '{SecretRef}' using direct environment variable '{CandidateKey}'.", SanitizeForLog(DescribeReference(secretRef)), SanitizeForLog(key));
                var bytes = Encoding.UTF8.GetBytes(envVal);
                ValidateSecretLength(bytes, secretRef);
                return bytes;
            }
        }

        // In Development, allow using the secret reference itself as dev key
        if (_environment?.IsDevelopment() ?? false)
        {
            return Encoding.UTF8.GetBytes(secretRef);
        }

        // Fail-fast in non-development if secret cannot be resolved from Key Vault
        throw new InvalidOperationException($"Security error: The secret ({DescribeReference(secretRef)}) could not be resolved via Azure Key Vault / configuration or environment variables.");
    }

    /// <summary>
    /// Reads a mounted secret file after the allowlist and symlink checks. Every link on the path below the allowed directory must resolve
    /// inside it (this keeps the Kubernetes <c>..data</c> layout working). Trailing CR, LF and spaces are trimmed.
    /// </summary>
    private static byte[] ReadSecretFile(string fullPath, string allowedDir, string secretRef, int? maxBytes)
    {
        var prefix = allowedDir + Path.DirectorySeparatorChar;

        // Path-traversal and allowlist check
        if (!fullPath.StartsWith(prefix, StringComparison.Ordinal) && !string.Equals(fullPath, allowedDir, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Security error: Secret file reference ({DescribeReference(secretRef)}) is outside the allowed directory '{allowedDir}'.");
        }

        if (!File.Exists(fullPath))
        {
            throw new InvalidOperationException($"Security error: Secret file ({DescribeReference(secretRef)}) does not exist.");
        }

        // Symlink check: every link between the allowed directory and the file (including the file itself) must stay inside the allowlist.
        var current = allowedDir;
        foreach (var part in fullPath[Math.Min(fullPath.Length, prefix.Length)..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            FileSystemInfo info = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
            if (info.LinkTarget is null)
            {
                continue;
            }

            var target = info.ResolveLinkTarget(true);
            if (target is null || (!target.FullName.StartsWith(prefix, StringComparison.Ordinal) && !string.Equals(target.FullName, allowedDir, StringComparison.Ordinal)))
            {
                throw new InvalidOperationException($"Security error: Secret file reference ({DescribeReference(secretRef)}) is a symlink resolving outside the allowed directory.");
            }
        }

        // Intermediate directory links are not covered by the loop above, so the fully resolved path must also stay inside the resolved root.
        if (!TryGetRealPath(fullPath, out var realFile) ||
            !TryGetRealPath(allowedDir, out var realRoot) ||
            !realFile.StartsWith(realRoot.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Security error: Secret file reference ({DescribeReference(secretRef)}) is a symlink resolving outside the allowed directory.");
        }

        // Only non-empty regular files are opened: a FIFO, socket or device would block or stream forever. On Unix .NET exposes no file
        // type (special files report FileAttributes.Normal), so they are recognised by their zero length. Empty secrets are invalid anyway.
        if (!IsRegularFile(realFile, maxBytes ?? long.MaxValue))
        {
            throw new InvalidOperationException(maxBytes is null
                ? $"Security error: Secret file ({DescribeReference(secretRef)}) does not exist."
                : DatasourceSecretCipher.UnavailableMessage);
        }

        byte[] fileBytes;
        if (maxBytes is { } limit)
        {
            using var stream = new FileStream(realFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.SequentialScan);
            var buffer = new byte[limit + 1];
            var read = 0;
            int n;
            while (read < buffer.Length && (n = stream.Read(buffer, read, buffer.Length - read)) > 0)
            {
                read += n;
            }

            if (read > limit)
            {
                CryptographicOperations.ZeroMemory(buffer);
                throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
            }

            fileBytes = buffer[..read];
            CryptographicOperations.ZeroMemory(buffer);
        }
        else
        {
            fileBytes = File.ReadAllBytes(realFile);
        }

        // Trim trailing newlines (\r, \n) and trailing spaces
        var length = fileBytes.Length;
        while (length > 0 && (fileBytes[length - 1] == (byte)'\n' || fileBytes[length - 1] == (byte)'\r' || fileBytes[length - 1] == (byte)' '))
        {
            length--;
        }

        if (length == fileBytes.Length)
        {
            return fileBytes;
        }

        var trimmed = fileBytes[..length];
        if (maxBytes is not null)
        {
            CryptographicOperations.ZeroMemory(fileBytes);
        }

        return trimmed;
    }

    /// <summary>
    /// SEC EX-16: Exception messages never contain the secret reference itself – a misconfigured value may be a raw
    /// token and exception messages end up in logs. Only the length and a short SHA-256 prefix are reported so that
    /// operators can correlate the reference with their configuration.
    /// </summary>
    private static string DescribeReference(string secretRef)
    {
        var hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(secretRef));
        return $"Reference with length {secretRef.Length}, SHA-256 prefix {Convert.ToHexStringLower(hash)[..8]}";
    }

    private void ValidateSecretLength(byte[] bytes, string secretRef)
    {
        // DEP-6 / POL-14: Enforce minimum key length of 32 bytes outside Development for cryptographic keys
        if (!(_environment?.IsDevelopment() ?? false) && IsCryptographicKeyRequiringMinLength(secretRef) && bytes.Length < 32)
        {
            throw new InvalidOperationException(
                $"Security error: The cryptographic secret ({DescribeReference(secretRef)}) must be at least 32 bytes long outside the development environment (current length: {bytes.Length}).");
        }
    }

    private static bool IsCryptographicKeyRequiringMinLength(string secretRef)
    {
        return secretRef.StartsWith("hmac", StringComparison.OrdinalIgnoreCase) ||
               secretRef.Contains("hmac", StringComparison.OrdinalIgnoreCase) ||
               secretRef.StartsWith("audit", StringComparison.OrdinalIgnoreCase) ||
               secretRef.Contains("audit", StringComparison.OrdinalIgnoreCase) ||
               secretRef.StartsWith("forwardauth", StringComparison.OrdinalIgnoreCase) ||
               secretRef.Contains("forwardauth", StringComparison.OrdinalIgnoreCase) ||
               secretRef.Contains("forward-auth", StringComparison.OrdinalIgnoreCase);
    }
    private bool IsValidVaultHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var configuredSuffixes = _configuration?["Gateway:Secrets:VaultHostSuffixes"];
        if (!string.IsNullOrWhiteSpace(configuredSuffixes))
        {
            var suffixes = configuredSuffixes.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var suffix in suffixes)
            {
                var normalized = suffix.StartsWith('.', StringComparison.Ordinal) ? suffix : "." + suffix;
                if (host.EndsWith(normalized, StringComparison.OrdinalIgnoreCase) || string.Equals(host, suffix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        return host.EndsWith(".vault.azure.net", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(host, "vault.azure.net", StringComparison.OrdinalIgnoreCase);
    }

    private static string SanitizeForLog(string value) => LogSanitizer.Sanitize(value);
}
