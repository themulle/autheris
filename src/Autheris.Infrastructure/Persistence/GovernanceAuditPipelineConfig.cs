namespace Autheris.Infrastructure.Persistence;

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Channels;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

/// <summary>
/// Resolved audit pipeline configuration for <see cref="GovernanceRepository"/>: HMAC key ring,
/// derived anchor/purge verification keys, validated persistent anchor store, and bounded channel.
/// </summary>
internal sealed class GovernanceAuditPipelineConfig
{
    private static readonly byte[] ProcessEphemeralAuditHmacKey = RandomNumberGenerator.GetBytes(32);

    private GovernanceAuditPipelineConfig(
        Channel<AuditLogEntry> channel,
        byte[] hmacKey,
        AuditHmacKeyRing keyRing,
        byte[][] anchorVerificationKeys,
        byte[]?[] purgeVerificationKeys,
        byte[] anchorKey,
        IAuditChainAnchorStore? anchorStore,
        bool isDevOrTest,
        ICallerContextProvider? callerContextProvider)
    {
        Channel = channel;
        HmacKey = hmacKey;
        KeyRing = keyRing;
        AnchorVerificationKeys = anchorVerificationKeys;
        PurgeVerificationKeys = purgeVerificationKeys;
        AnchorKey = anchorKey;
        AnchorStore = anchorStore;
        IsDevOrTest = isDevOrTest;
        CallerContextProvider = callerContextProvider;
    }

    public Channel<AuditLogEntry> Channel { get; }

    public byte[] HmacKey { get; }

    public AuditHmacKeyRing KeyRing { get; }

    public byte[][] AnchorVerificationKeys { get; }

    public byte[]?[] PurgeVerificationKeys { get; }

    public byte[] AnchorKey { get; }

    public IAuditChainAnchorStore? AnchorStore { get; }

    public bool IsDevOrTest { get; }

    public ICallerContextProvider? CallerContextProvider { get; }

    public static GovernanceAuditPipelineConfig Create(
        IOptions<GatewayOptions>? options,
        IAuditChainAnchorStore? auditAnchorStore,
        IKeyVaultSecretProvider? secretProvider,
        IHostEnvironment? environment,
        ICallerContextProvider? callerContextProvider)
    {
        var channelOptions = new BoundedChannelOptions(Math.Max(1, options?.Value?.Audit?.QueryAuditChannelCapacity ?? 5000))
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        };
        var channel = System.Threading.Channels.Channel.CreateBounded<AuditLogEntry>(channelOptions);

        var envName = environment?.EnvironmentName ??
                      Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") ??
                      Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");
        var isDevOrTest = environment == null ||
                          string.Equals(envName, "Development", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(envName, "Test", StringComparison.OrdinalIgnoreCase);

        byte[]? key = null;
        var auditSecretRef = options?.Value?.GovernanceDb?.AuditHmacKeyVaultRef;
        if (secretProvider != null && !string.IsNullOrWhiteSpace(auditSecretRef))
        {
            try
            {
                key = secretProvider.GetSecretBytes(auditSecretRef);
            }
            catch (Exception)
            {
                if (!isDevOrTest)
                {
                    throw new InvalidOperationException("Security critical: Failed to load AuditHmacKeyVaultRef from Key Vault in non-development environment.");
                }
            }
        }

        if (key != null)
        {
            SecretKeyRequirements.EnsureMinimumLength(key, "The audit HMAC key (AuditHmacKeyVaultRef)", isDevOrTest);
        }

        if (key == null && secretProvider != null && !string.IsNullOrWhiteSpace(options?.Value?.DataMasking?.HmacSecretKeyVaultRef))
        {
            byte[]? masterKey = null;
            try
            {
                masterKey = secretProvider.GetSecretBytes(options.Value.DataMasking.HmacSecretKeyVaultRef);
            }
            catch (Exception)
            {
                if (!isDevOrTest)
                {
                    throw new InvalidOperationException("Security critical: Failed to load DataMasking:HmacSecretKeyVaultRef from Key Vault in non-development environment.");
                }
            }

            if (masterKey != null && masterKey.Length > 0)
            {
                SecretKeyRequirements.EnsureMinimumLength(masterKey, "The HMAC master key (HmacSecretKeyVaultRef)", isDevOrTest);
                try
                {
                    key = HKDF.DeriveKey(
                        HashAlgorithmName.SHA256,
                        masterKey,
                        32,
                        info: "Autheris:AuditChain:v1"u8.ToArray());
                }
                catch
                {
                    // Fallback below
                }
            }
        }

        if (key == null || key.Length == 0)
        {
            if (!isDevOrTest)
            {
                throw new InvalidOperationException(
                    "Security critical: No AuditHmacKeyVaultRef or HmacSecretKeyVaultRef configured in non-development environment. Cannot ensure audit log integrity.");
            }

            key = ProcessEphemeralAuditHmacKey;
        }

        var keyRing = AuditHmacKeyRing.FromOptions(options?.Value?.GovernanceDb, key, secretProvider, isDevOrTest);
        var purgeVerificationKeys = keyRing.VerificationKeys().ToArray();
        var anchorVerificationKeys = keyRing.VerificationKeys().Select(AuditHmacKeyRing.DeriveAnchorKey).ToArray();
        var anchorKey = anchorVerificationKeys[0];

        // A signing, governance or composite wrapper around in-memory stores still loses the anchor on restart.
        if (!isDevOrTest && AuditChainAnchorStoreFactory.IsProcessLocalOnly(auditAnchorStore))
        {
            throw new InvalidOperationException(AuditChainAnchorStoreFactory.MissingPersistentStoreMessage);
        }

        return new GovernanceAuditPipelineConfig(
            channel,
            key,
            keyRing,
            anchorVerificationKeys,
            purgeVerificationKeys,
            anchorKey,
            auditAnchorStore,
            isDevOrTest,
            callerContextProvider);
    }
}
