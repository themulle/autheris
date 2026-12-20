using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

/// <summary>#2011: two-phase audit HMAC key rotation across replicas sharing one chain.</summary>
public sealed partial class GovernanceRepositoryAuditShutdownTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task Two_phase_key_rotation_never_alternates_keys_along_the_chain()
    {
        var db = new FakeAuditStore();
        var anchors = new InMemoryAuditChainAnchorStore();
        var secrets = new StaticSecrets(new Dictionary<string, byte[]>
        {
            ["k1"] = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
            ["k2"] = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
        });

        // Phase one: v2 is deployed verify-only next to the active v1. Phase two (started on one replica): v2 active, v1 retired.
        await using var phaseOne = CreateRotatingRepository(db, anchors, secrets, new GovernanceDbOptions
        {
            AuditHmacKeyVaultRef = "k1", AuditHmacKeyId = "v1", AuditHmacNextKeyId = "v2", AuditHmacNextKeyVaultRef = "k2",
        });
        await using var phaseTwo = CreateRotatingRepository(db, anchors, secrets, new GovernanceDbOptions
        {
            AuditHmacKeyVaultRef = "k2", AuditHmacKeyId = "v2", AuditHmacRetiredKeyVaultRefs = new() { ["v1"] = "k1" },
        });

        await phaseOne.RecordAuditEventAsync(CreateTierAEntry("old-1"));
        await phaseTwo.RecordAuditEventAsync(CreateTierAEntry("new-1"));
        await phaseOne.RecordAuditEventAsync(CreateTierAEntry("old-2"));
        await phaseTwo.RecordAuditEventAsync(CreateTierAEntry("new-2"));

        db.GetVerifyRows().Select(r => r.KeyId).ShouldBe(["v1", "v2", "v2", "v2"]);
        (await phaseOne.VerifyAuditHashChainAsync()).ShouldBeTrue();
        (await phaseTwo.VerifyAuditHashChainAsync()).ShouldBeTrue();
        phaseOne.IsAuditPipelineFaulted.ShouldBeFalse();
        phaseTwo.IsAuditPipelineFaulted.ShouldBeFalse();
    }

    private static GovernanceRepository CreateRotatingRepository(
        FakeAuditStore db, IAuditChainAnchorStore anchors, Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider secrets, GovernanceDbOptions governanceDb)
    {
        var repo = new GovernanceRepository(
            new PostgreSqlGovernanceDialect(() => new FakeAuditDbConnection(db, isSqlServer: false)),
            options: Options.Create(new GatewayOptions { GovernanceDb = governanceDb }),
            auditAnchorStore: anchors,
            secretProvider: secrets);
        repo.InitializeAudit();
        return repo;
    }

    private sealed class StaticSecrets(Dictionary<string, byte[]> secrets) : Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) => secrets[secretRef];
    }
}
