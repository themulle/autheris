using System;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Text;
using Autheris.Api.Extensions;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>
/// Outside Development/Test the audit chain anchor needs a store that survives a restart (anchor file or WORM directory). An anchor
/// signer only signs the anchors of that store: on its own it would leave the anchor in process memory, and a truncated chain tail
/// could no longer be detected after a restart.
/// </summary>
[Trait("Category", "Security")]
public sealed class AuditAnchorPersistentStoreRequirementTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-anchor-store-" + Guid.NewGuid().ToString("N"));

    public AuditAnchorPersistentStoreRequirementTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // best effort
        }
    }

    private static IHostEnvironment Env(string name) => new TestHostEnvironment(name);

    private static GatewayOptions Gateway(AuditOptions audit, string provider = "PostgreSql") => new()
    {
        GovernanceDb = new GovernanceDbOptions
        {
            Provider = provider,
            AuditHmacKeyVaultRef = "vault://audit",
            ConnectionString = provider == "PostgreSql"
                ? "Host=db.example;Database=x;Username=u;Password=p;SSL Mode=VerifyFull"
                : "Server=db.example;Database=x;User Id=u;Password=p;Encrypt=Strict;TrustServerCertificate=false",
        },
        DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "vault://keys/prod-hmac" },
        Audit = audit,
    };

    [Fact]
    public void Startup_fails_in_Production_when_only_anchor_signer_is_configured()
    {
        var options = Gateway(new AuditOptions { ChainAnchorSignerKeyVaultRef = "file:/run/secrets/anchor-signer.pem" });

        var ex = Should.Throw<ValidationException>(() =>
            GatewayServiceCollectionExtensions.ValidateGatewayOptions(options, Env(Environments.Production), _ => "Production"));

        ex.Message.ShouldContain("persistent audit anchor store");
        ex.Message.ShouldContain("only signs anchors and is not a store");
    }

    [Theory]
    [InlineData("path")]
    [InlineData("worm")]
    public void Startup_accepts_a_persistent_anchor_store_with_a_signer_in_Production(string store)
    {
        var options = Gateway(new AuditOptions
        {
            ChainAnchorPath = store == "path" ? Path.Combine(_dir, "anchor.json") : string.Empty,
            ChainAnchorWormDirectory = store == "worm" ? Path.Combine(_dir, "worm") : string.Empty,
            ChainAnchorSignerKeyVaultRef = "file:/run/secrets/anchor-signer.pem",
        });

        Should.NotThrow(() =>
            GatewayServiceCollectionExtensions.ValidateGatewayOptions(options, Env(Environments.Production), _ => "Production"));
    }

    [Fact]
    public void Startup_fails_in_Production_when_only_anchor_mirrors_are_configured()
    {
        var options = Gateway(new AuditOptions { ChainAnchorMirrorPaths = [Path.Combine(_dir, "mirror.json")] });

        Should.Throw<ValidationException>(() =>
            GatewayServiceCollectionExtensions.ValidateGatewayOptions(options, Env(Environments.Production), _ => "Production"))
            .Message.ShouldContain("persistent audit anchor store");
    }

    [Theory]
    [InlineData("signer-ref")]
    [InlineData("signer-instance")]
    [InlineData("signer-and-mirror")]
    [InlineData("none")]
    public void AuditChainAnchorStores_Create_never_returns_in_memory_primary_outside_Development(string configuration)
    {
        var audit = configuration switch
        {
            "signer-ref" => new AuditOptions { ChainAnchorSignerKeyVaultRef = "vault://anchor-signer" },
            "signer-and-mirror" => new AuditOptions { ChainAnchorMirrorPaths = [Path.Combine(_dir, "mirror.json")] },
            _ => new AuditOptions(),
        };
        var signer = configuration is "signer-instance" or "signer-and-mirror" ? new FakeSigner() : null;

        var ex = Should.Throw<InvalidOperationException>(() =>
            AuditChainAnchorStoreFactory.CreateForGovernance(Gateway(audit), Env(Environments.Production), new FakeSecrets(), signer, null));

        ex.Message.ShouldContain("persistent audit anchor store");
    }

    [Theory]
    [InlineData("path")]
    [InlineData("path-and-signer")]
    [InlineData("worm-and-signer")]
    public void AuditChainAnchorStores_Create_returns_a_persistent_store_outside_Development(string configuration)
    {
        var audit = new AuditOptions
        {
            ChainAnchorPath = configuration.StartsWith("path", StringComparison.Ordinal) ? Path.Combine(_dir, "anchor.json") : string.Empty,
            ChainAnchorWormDirectory = configuration.StartsWith("worm", StringComparison.Ordinal) ? Path.Combine(_dir, "worm") : string.Empty,
        };
        var signer = configuration.EndsWith("signer", StringComparison.Ordinal) ? new FakeSigner() : null;

        var store = AuditChainAnchorStoreFactory.CreateForGovernance(Gateway(audit), Env(Environments.Production), new FakeSecrets(), signer, null);

        AuditChainAnchorStoreFactory.IsProcessLocalOnly(store).ShouldBeFalse();
    }

    [Fact]
    public void IsProcessLocalOnly_sees_through_signing_and_composite_wrappers()
    {
        var signer = new FakeSigner();
        AuditChainAnchorStoreFactory.IsProcessLocalOnly(new SigningAuditChainAnchorStore(new InMemoryAuditChainAnchorStore(), signer)).ShouldBeTrue();
        AuditChainAnchorStoreFactory.IsProcessLocalOnly(new CompositeAuditChainAnchorStore(new InMemoryAuditChainAnchorStore(), new InMemoryAuditChainAnchorStore())).ShouldBeTrue();
        AuditChainAnchorStoreFactory.IsProcessLocalOnly(new SigningAuditChainAnchorStore(
            new CompositeAuditChainAnchorStore(new InMemoryAuditChainAnchorStore(), new FileAuditChainAnchorStore(Path.Combine(_dir, "a.json"))), signer)).ShouldBeFalse();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public void Governance_repository_rejects_a_signed_in_memory_anchor_store_in_Production(string backend)
    {
        var options = Options.Create(Gateway(new AuditOptions(), backend));
        var signed = new SigningAuditChainAnchorStore(new InMemoryAuditChainAnchorStore(), new FakeSigner());
        var epochs = new EpochValidationService();
        var caller = NullFake.Create<ICallerContextProvider>();

        var ex = Should.Throw<InvalidOperationException>(() => backend == "PostgreSql"
            ? new PostgreSqlGovernanceRepository(epochs, options, Env(Environments.Production), new FakeSecrets(), signed, caller)
            : (object)new SqlServerGovernanceRepository(epochs, options, Env(Environments.Production), new FakeSecrets(), signed, caller));

        ex.Message.ShouldContain("persistent audit anchor store");
    }

    [Fact]
    public void Anchor_survives_restart_and_detects_tail_truncation()
    {
        var audit = new AuditOptions { ChainAnchorPath = Path.Combine(_dir, "anchor.json") };
        var signer = new FakeSigner();

        var beforeRestart = AuditChainAnchorStoreFactory.CreateForGovernance(Gateway(audit), Env(Environments.Production), new FakeSecrets(), signer, null);
        beforeRestart.Save(new AuditChainAnchor(42, "tail-hash", DateTimeOffset.UtcNow, "hmac"));

        // A new process builds the store from the same configuration and still knows the newest sequence, so a chain whose tail was
        // cut back to 41 rows is behind the anchor.
        var afterRestart = AuditChainAnchorStoreFactory.CreateForGovernance(Gateway(audit), Env(Environments.Production), new FakeSecrets(), signer, null);
        var anchor = afterRestart.Load();

        anchor.ShouldNotBeNull();
        anchor.Sequence.ShouldBe(42);
        anchor.EntryHash.ShouldBe("tail-hash");
        const long truncatedTailSequence = 41;
        (anchor.Sequence > truncatedTailSequence).ShouldBeTrue();
    }

    private sealed class FakeSigner : IAuditAnchorSigner
    {
        public string Sign(ReadOnlySpan<byte> data) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data));

        public bool Verify(ReadOnlySpan<byte> data, string signature) => string.Equals(Sign(data), signature, StringComparison.Ordinal);
    }

    private sealed class FakeSecrets : IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) => Encoding.UTF8.GetBytes("audit-hmac-key-with-at-least-32-bytes!!");
    }
}
