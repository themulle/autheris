using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

public sealed class GovernanceAuditPipelineConfigTests
{
    private static readonly byte[] PrimaryKey = new byte[32];
    private static readonly byte[] SecondaryKey = new byte[32];

    static GovernanceAuditPipelineConfigTests()
    {
        for (var i = 0; i < 32; i++)
        {
            PrimaryKey[i] = (byte)(i + 1);
            SecondaryKey[i] = (byte)(i + 101);
        }
    }

    [Fact]
    public void Create_InProduction_WithProcessLocalAnchorStore_FailsClosed()
    {
        var options = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions
            {
                AuditHmacKeyVaultRef = "kv://audit-key"
            }
        });
        var secrets = new StubSecretProvider(new Dictionary<string, byte[]>
        {
            ["kv://audit-key"] = PrimaryKey
        });
        var env = new StubHostEnvironment("Production");
        var localAnchor = new InMemoryAuditChainAnchorStore();

        var ex = Should.Throw<InvalidOperationException>(() =>
            GovernanceAuditPipelineConfig.Create(options, localAnchor, secrets, env, callerContextProvider: null));

        ex.Message.ShouldBe(AuditChainAnchorStoreFactory.MissingPersistentStoreMessage);
    }

    [Fact]
    public void Create_InProduction_WithoutHmacKey_FailsClosed()
    {
        var options = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions(),
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = string.Empty }
        });
        var secrets = new StubSecretProvider(new Dictionary<string, byte[]>());
        var env = new StubHostEnvironment("Production");
        var persistentAnchor = new StubPersistentAnchorStore();

        var ex = Should.Throw<InvalidOperationException>(() =>
            GovernanceAuditPipelineConfig.Create(options, persistentAnchor, secrets, env, callerContextProvider: null));

        ex.Message.ShouldContain("No AuditHmacKeyVaultRef or HmacSecretKeyVaultRef configured");
    }

    [Fact]
    public void Create_InProduction_WithValidKeyAndPersistentAnchor_DerivesAnchorAndPurgeKeys()
    {
        var options = Options.Create(new GatewayOptions
        {
            Audit = new AuditOptions { QueryAuditChannelCapacity = 42 },
            GovernanceDb = new GovernanceDbOptions
            {
                AuditHmacKeyVaultRef = "kv://audit-key",
                AuditHmacKeyId = "k2",
                AuditHmacRetiredKeyVaultRefs = new Dictionary<string, string> { ["k1"] = "kv://audit-key-prev" }
            }
        });
        var secrets = new StubSecretProvider(new Dictionary<string, byte[]>
        {
            ["kv://audit-key"] = PrimaryKey,
            ["kv://audit-key-prev"] = SecondaryKey
        });
        var env = new StubHostEnvironment("Production");
        var persistentAnchor = new StubPersistentAnchorStore();

        var config = GovernanceAuditPipelineConfig.Create(options, persistentAnchor, secrets, env, callerContextProvider: null);

        config.IsDevOrTest.ShouldBeFalse();
        config.HmacKey.ShouldBe(PrimaryKey);
        config.AnchorStore.ShouldBeSameAs(persistentAnchor);
        config.PurgeVerificationKeys.Length.ShouldBe(2);
        config.AnchorVerificationKeys.Length.ShouldBe(2);
        config.AnchorKey.ShouldBe(AuditHmacKeyRing.DeriveAnchorKey(PrimaryKey));
        config.AnchorVerificationKeys[0].ShouldBe(config.AnchorKey);
        config.AnchorVerificationKeys[1].ShouldBe(AuditHmacKeyRing.DeriveAnchorKey(SecondaryKey));
        config.Channel.ShouldNotBeNull();
    }

    [Fact]
    public void Create_InDevelopment_WithoutKey_UsesEphemeralKeyAndAllowsNullAnchorStore()
    {
        var env = new StubHostEnvironment("Development");

        var config = GovernanceAuditPipelineConfig.Create(
            options: null,
            auditAnchorStore: null,
            secretProvider: null,
            environment: env,
            callerContextProvider: null);

        config.IsDevOrTest.ShouldBeTrue();
        config.HmacKey.Length.ShouldBe(32);
        config.AnchorKey.ShouldBe(AuditHmacKeyRing.DeriveAnchorKey(config.HmacKey));
        config.AnchorStore.ShouldBeNull();
        config.Channel.ShouldNotBeNull();
    }

    private sealed class StubHostEnvironment(string environmentName) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = environmentName;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class StubSecretProvider(IReadOnlyDictionary<string, byte[]> secrets) : IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) =>
            secrets.TryGetValue(secretRef, out var value)
                ? value
                : throw new KeyNotFoundException($"Secret not found: {secretRef}");
    }

    private sealed class StubPersistentAnchorStore : IAuditChainAnchorStore
    {
        public AuditChainAnchor? Load() => null;

        public void Save(AuditChainAnchor anchor)
        {
        }
    }
}
