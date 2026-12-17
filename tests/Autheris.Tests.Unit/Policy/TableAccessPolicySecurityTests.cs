namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Messaging;
using Autheris.Tests.Unit.Governance;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class TableAccessPolicySecurityTests
{
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(false, true, true)]
    [InlineData(true, true, true)]
    [Trait("Category", "Security")]
    public async Task SEC_36_SP3a_02_Write_decision_denies_without_write_grant(bool allowDml, bool consentBypass, bool clusterAdmin)
    {
        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { AllowDml = allowDml },
            Insecure = new InsecureGettingStartedOptions { danger_bypass_consent_checks = consentBypass }
        });
        var pdp = new AccessDecisionPoint(
            options,
            new ConsentResolutionService(),
            new FakeConsentRepository(),
            NullConsentCacheService.Instance,
            mandatoryFilters: NullMandatoryRowFilterResolver.Instance);

        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, "S-1-5-21-U1"),
            new(ClaimTypes.NameIdentifier, "u1"),
            new("tenant_id", "t1"),
            new(ClaimTypes.Role, "Writer")
        };
        if (clusterAdmin)
        {
            claims.Add(new Claim(ClaimTypes.Role, "ClusterAdmin"));
        }

        var user = Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "Test")));
        var id = new TableIdentifier("default", "main", "orders");
        var metadata = new TableMetadata
        {
            Identifier = id,
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };
        var subject = SecurityPrincipalContext.FromPrincipal(user);

        var update = await pdp.DecideAsync(new AccessRequest(subject, metadata, AccessOperation.Update, AccessTransport.WebSql, Columns: ["id"]));
        var insert = await pdp.DecideAsync(new AccessRequest(subject, metadata, AccessOperation.Insert, AccessTransport.WebSql, Columns: ["id"]));
        var delete = await pdp.DecideAsync(new AccessRequest(subject, metadata, AccessOperation.Delete, AccessTransport.WebSql));

        update.IsAllowed.ShouldBeFalse();
        insert.IsAllowed.ShouldBeFalse();
        delete.IsAllowed.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DecisionCache_SameUserSidWithDifferentAllUserSids_DoesNotCrossServe()
    {
        var primarySid = new Sid("c032cb03-518d-4e92-9430-803513a96860");
        var altOnPremSidA = new Sid("S-1-5-21-1000-2000-3000-101");
        var altOnPremSidB = new Sid("S-1-5-21-1000-2000-3000-202");
        var tableId = new TableIdentifier("prod", "sales", "orders");
        var metadata = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "prod", SchemaName = "sales", TableName = "orders", SourceType = "PostgreSql", IsActive = true },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };

        var consentRepo = new CountingConsentRepository(new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = tableId,
            GranteeType = GranteeType.User,
            GranteeSid = altOnPremSidA,
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        });

        using var memoryCache = new MemoryCache(new MemoryCacheOptions());
        await using var bus = new InProcessChannelEventBus();
        using var cache = new ConsentCacheService(memoryCache, new EpochValidationService(), bus);
        var policy = new TableAccessPolicy(
            consentRepo,
            new ConsentResolutionService(),
            cache,
            new GatewayOptions(),
            NullMandatoryRowFilterResolver.Instance);

        var emptyGroups = new HashSet<Sid>();
        var emptyRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var queryWithAltA = new TableAccessQuery(
            primarySid,
            emptyGroups,
            emptyRoles,
            metadata,
            AllUserSids: new HashSet<Sid> { primarySid, altOnPremSidA });
        var queryWithoutAlt = new TableAccessQuery(
            primarySid,
            emptyGroups,
            emptyRoles,
            metadata,
            AllUserSids: new HashSet<Sid> { primarySid });
        var queryWithAltB = new TableAccessQuery(
            primarySid,
            emptyGroups,
            emptyRoles,
            metadata,
            AllUserSids: new HashSet<Sid> { primarySid, altOnPremSidB });
        var queryWithAltAReordered = new TableAccessQuery(
            primarySid,
            emptyGroups,
            emptyRoles,
            metadata,
            AllUserSids: new HashSet<Sid> { altOnPremSidA, primarySid });

        // 1. Token with altOnPremSidA populates the cache with an Allow decision.
        var decisionA = await policy.DecideAsync(queryWithAltA, CancellationToken.None);
        decisionA.IsAllowed.ShouldBeTrue();
        consentRepo.Calls.ShouldBe(1);

        // 2. Token with the same UserSid but without altOnPremSidA must NOT receive A's cached Allow.
        var decisionNoAlt = await policy.DecideAsync(queryWithoutAlt, CancellationToken.None);
        decisionNoAlt.IsAllowed.ShouldBeFalse();
        consentRepo.Calls.ShouldBe(2);

        // 3. Token with the same UserSid and a different alternate SID (altOnPremSidB) also gets its own cache entry.
        var decisionB = await policy.DecideAsync(queryWithAltB, CancellationToken.None);
        decisionB.IsAllowed.ShouldBeFalse();
        consentRepo.Calls.ShouldBe(3);

        // 4. Token with the exact same effective alternate SIDs (in any order) hits the cache without extra repository reads.
        var decisionAReordered = await policy.DecideAsync(queryWithAltAReordered, CancellationToken.None);
        decisionAReordered.IsAllowed.ShouldBeTrue();
        consentRepo.Calls.ShouldBe(3);

        // 5. Token with AllUserSids = null shares the canonical entry of AllUserSids = { UserSid }.
        var queryWithNullAlt = queryWithoutAlt with { AllUserSids = null };
        var decisionNullAlt = await policy.DecideAsync(queryWithNullAlt, CancellationToken.None);
        decisionNullAlt.IsAllowed.ShouldBeFalse();
        consentRepo.Calls.ShouldBe(3);
    }

    private sealed class CountingConsentRepository(Consent consent) : IConsentRepository
    {
        public int Calls { get; private set; }

        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(
            IEnumerable<Sid> subjects,
            TableIdentifier table,
            DateTimeOffset atTime,
            CancellationToken ct = default)
        {
            Calls++;
            var subjectSet = subjects.ToHashSet();
            if (consent.TableIdentifier == table &&
                (true) &&
                consent.IsActive(atTime, IndividualGrantLimits.Unbounded) &&
                consent.GranteeSid is { } gs &&
                subjectSet.Contains(gs))
            {
                return Task.FromResult<IReadOnlyList<Consent>>([consent]);
            }

            return Task.FromResult<IReadOnlyList<Consent>>([]);
        }

        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<Consent> CreateConsentAsync(Consent consentToCreate, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) => Task.FromResult<Consent?>(null);
        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<ConsentPage> GetConsentPageAsync(ConsentPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, Autheris.Application.Common.Interfaces.SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
