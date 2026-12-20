using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security.Signing;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Security;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence;

public static class AuditChainAnchorStoreFactory
{
    /// <param name="primary">Local anchor store (file or in-memory) as before.</param>
    public static IAuditChainAnchorStore Create(
        AuditOptions? options,
        IAuditChainAnchorStore primary,
        IKeyVaultSecretProvider? secrets,
        IAuditAnchorSigner? signer = null,
        ILogger? logger = null)
    {
        signer ??= CreateSigner(options, secrets);
        Func<AuditChainAnchor, bool>? verify = signer == null
            ? null
            : a => SigningAuditChainAnchorStore.TryVerify(signer, a, out _, out _);
        Func<AuditPurgeCheckpoint, bool>? verifyPurge = signer == null
            ? null
            : cp => !string.IsNullOrEmpty(cp.ExternalSignature) && signer.Verify(SigningAuditChainAnchorStore.PurgePayload(cp), cp.ExternalSignature);
        var stores = new List<IAuditChainAnchorStore> { primary };
        if (options != null)
        {
            foreach (var mirror in options.ChainAnchorMirrorPaths.Where(p => !string.IsNullOrWhiteSpace(p)))
            {
                stores.Add(new FileAuditChainAnchorStore(mirror));
            }

            if (!string.IsNullOrWhiteSpace(options.ChainAnchorWormDirectory))
            {
                if (signer == null)
                {
                    throw new System.ComponentModel.DataAnnotations.ValidationException(
                        "Security violation: ChainAnchorWormDirectory is configured, but no external audit anchor signer is registered. " +
                        "WORM directory anchors require external cryptographic signatures to prevent unsigned file injection.");
                }
                stores.Add(new WormDirectoryAuditChainAnchorStore(options.ChainAnchorWormDirectory, verify, logger, verifyPurge));
            }
        }

        IAuditChainAnchorStore result = stores.Count == 1 ? primary : new CompositeAuditChainAnchorStore(stores);

        return signer == null
            ? result
            : new SigningAuditChainAnchorStore(
                result,
                signer,
                TimeProvider.System,
                logger,
                SigningAuditChainAnchorStore.DefaultSignInterval,
                SigningAuditChainAnchorStore.DefaultMaxUnsignedSequences);
    }

    internal static IAuditChainAnchorStore CreateForGovernance(
        Dialects.IGovernanceSqlDialect dialect,
        GatewayOptions options,
        Microsoft.Extensions.Hosting.IHostEnvironment environment,
        IKeyVaultSecretProvider secrets,
        IAuditAnchorSigner? signer,
        ILogger? logger,
        IGatewayStatePaths? statePaths = null)
    {
        ArgumentNullException.ThrowIfNull(dialect);
        var inner = CreateForGovernance(options, environment, secrets, signer, logger, statePaths);
        return new GovernanceAuditChainAnchorStore(dialect, inner);
    }

    /// <summary>
    /// The startup error raised outside Development/Test when no persistent anchor store is configured. A signer only signs the
    /// anchors of a store and never replaces one.
    /// </summary>
    public const string MissingPersistentStoreMessage =
        "CRITICAL AUDIT MISCONFIGURATION (AU-01/AU-03): In production environments, " +
        "a persistent audit anchor store (Audit:ChainAnchorPath on durable storage or Audit:ChainAnchorWormDirectory) " +
        "is mandatory. An anchor signer (Audit:ChainAnchorSignerKeyVaultRef or a registered IAuditAnchorSigner) only signs anchors " +
        "and is not a store. In-memory anchor stores are strictly prohibited outside Development/Test.";

    /// <summary>
    /// True when <paramref name="audit"/> names a store that survives a restart: the anchor file (<c>Audit:ChainAnchorPath</c>) or the
    /// WORM directory (<c>Audit:ChainAnchorWormDirectory</c>). Mirrors only copy the anchor file and a signer is never a store.
    /// </summary>
    public static bool HasPersistentStore(AuditOptions? audit) =>
        audit is not null &&
        (!string.IsNullOrWhiteSpace(audit.ChainAnchorPath) || !string.IsNullOrWhiteSpace(audit.ChainAnchorWormDirectory));

    /// <summary>
    /// True when every copy of the anchor that <paramref name="store"/> keeps lives only in process memory (looking through the
    /// governance, signing and composite wrappers), so the anchor is lost on restart.
    /// </summary>
    public static bool IsProcessLocalOnly(IAuditChainAnchorStore? store) => store switch
    {
        InMemoryAuditChainAnchorStore => true,
        GovernanceAuditChainAnchorStore g => IsProcessLocalOnly(g.Inner),
        SigningAuditChainAnchorStore s => IsProcessLocalOnly(s.Inner),
        CompositeAuditChainAnchorStore c => c.Stores.All(IsProcessLocalOnly),
        _ => false,
    };

    /// <summary>The signing decorator inside <paramref name="store"/> (looking through the governance wrapper), or null.</summary>
    internal static SigningAuditChainAnchorStore? FindSigningStore(IAuditChainAnchorStore? store) => store switch
    {
        SigningAuditChainAnchorStore signing => signing,
        GovernanceAuditChainAnchorStore governance => FindSigningStore(governance.Inner),
        _ => null,
    };

    /// <summary>
    /// Builds the anchor store of the governance repository for the configured provider (AU-01/AU-03, ARC-I-13). Outside
    /// Development/Test a persistent anchor store (file or WORM directory) is mandatory whether or not a signer is configured.
    /// Only PostgreSQL and SQL Server have an anchor store; every other provider throws.
    /// </summary>
    public static IAuditChainAnchorStore CreateForGovernance(
        GatewayOptions options,
        Microsoft.Extensions.Hosting.IHostEnvironment environment,
        IKeyVaultSecretProvider secrets,
        IAuditAnchorSigner? signer,
        ILogger? logger,
        IGatewayStatePaths? statePaths = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(secrets);

        var audit = options.Audit;
        var isDevOrTest = string.Equals(environment.EnvironmentName, "Development", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(environment.EnvironmentName, "Test", StringComparison.OrdinalIgnoreCase);

        // AU-01 & AU-03: fail closed outside Dev/Test without a persistent anchor store; a signer alone keeps the anchor in memory.
        if (!isDevOrTest && !HasPersistentStore(audit))
        {
            throw new InvalidOperationException(MissingPersistentStoreMessage);
        }

        // only PostgreSQL and SQL Server have an anchor store; no provider (null/empty/whitespace included) and no
        // other provider gets a default, file or in-memory fallback.
        var provider = options.GovernanceDb?.Provider;
        if (string.IsNullOrWhiteSpace(provider) ||
            !(DataSourceProvider.Is(provider, DatabaseDialect.PostgreSql) || DataSourceProvider.Is(provider, DatabaseDialect.SqlServer)))
        {
            throw new InvalidOperationException(
                "No audit chain anchor store exists for the configured governance provider. Supported providers are PostgreSql and SqlServer.");
        }

        IAuditChainAnchorStore primary = !string.IsNullOrWhiteSpace(audit?.ChainAnchorPath)
            ? new FileAuditChainAnchorStore(audit.ChainAnchorPath)
            : new InMemoryAuditChainAnchorStore();

        var store = Create(audit, primary, secrets, signer, logger);
        if (!isDevOrTest && IsProcessLocalOnly(store))
        {
            throw new InvalidOperationException(MissingPersistentStoreMessage);
        }

        return store;
    }

    internal static IAuditAnchorSigner? CreateSigner(AuditOptions? options, IKeyVaultSecretProvider? secrets, Func<string, IAsymmetricSigner>? keyVaultSignerFactory = null)
    {
        if (options == null || string.IsNullOrWhiteSpace(options.ChainAnchorSignerKeyVaultRef))
        {
            return null;
        }

        // A Key Vault key reference signs remotely (the private key never enters the process); the public key comes from the vault.
        if (AzureKeyVaultAsymmetricSigner.IsKeyReference(options.ChainAnchorSignerKeyVaultRef))
        {
            AzureKeyVaultAsymmetricSigner.ParseKeyReference(options.ChainAnchorSignerKeyVaultRef);
            var factory = keyVaultSignerFactory ?? (r => AzureKeyVaultAsymmetricSigner.Create(r));
            return new AsymmetricAuditAnchorSigner(factory(options.ChainAnchorSignerKeyVaultRef));
        }

        if (secrets == null)
        {
            throw new InvalidOperationException("Audit:ChainAnchorSignerKeyVaultRef is configured but no IKeyVaultSecretProvider is available.");
        }

        var priv = secrets.GetSecretBytes(options.ChainAnchorSignerKeyVaultRef);
        var pub = string.IsNullOrWhiteSpace(options.ChainAnchorVerifyKeyVaultRef)
            ? null
            : secrets.GetSecretBytes(options.ChainAnchorVerifyKeyVaultRef);
        return new AsymmetricAuditAnchorSigner(priv, pub);
    }
}
