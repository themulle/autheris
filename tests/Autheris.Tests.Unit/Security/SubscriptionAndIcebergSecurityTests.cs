#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Security;

using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Events.Services;
using Autheris.Application.Extensibility;
using Autheris.Application.Extensibility.Interceptors;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Audit;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.State;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Webhooks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Extensions.Lakehouse.Interfaces;
using Autheris.Extensions.Lakehouse.Services;
using Autheris.GraphQL.Subscriptions;
using Autheris.Infrastructure.Persistence;
using HotChocolate;
using Path = System.IO.Path;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Security review G5: subscriptions, MCP, SSRF/outbound HTTP, webhooks, ITSM, Iceberg guard, audit anchors.</summary>
[Trait("Category", "Security")]
public sealed class SubscriptionAndIcebergSecurityTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "g5-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_dir))
            {
                foreach (var f in Directory.GetFiles(_dir, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }

                Directory.Delete(_dir, true);
            }
        }
        catch (IOException) { }
    }

    // ---------------------------------------------------------------- A-3

    private sealed class BlockingChannel : ICdcEventChannel
    {
        public async IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Autheris.Tests.Common.Hang.UntilCancelledAsync(ct).ConfigureAwait(false);
            yield break;
        }

        public ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default) => ValueTask.CompletedTask;
    }

    /// <summary>GQL-3/GQL-4: admitted subscriptions need the governor and an allowing access decision.</summary>
    private static IServiceCollection SubscriptionServices()
    {
        var resolver = new StubTableAccessResolver((p, table) => new ResolvedTableAccess(
            new TableMetadata { Identifier = table },
            TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            new Sid("S-1-5-21-G5"),
            p!));
        return new ServiceCollection()
            .AddLogging()
            .AddSingleton(Options.Create(new GatewayOptions()))
            .AddSingleton<CdcSubscriptionGovernor>()
            .AddSingleton<ITableAccessResolver>(resolver)
            .AddSingleton<IAuditLogRepository>(new InMemoryAuditLogRepository())
            .AddSingleton<Autheris.Application.DataSources.IDataSourceTransportGate>(global::Autheris.Tests.Unit.TestDoubles.AllowAllTransportGate.Instance);
    }

    private static ClaimsPrincipal TokenPrincipal(DateTimeOffset exp) => new(new ClaimsIdentity(
        [new Claim("exp", exp.ToUnixTimeSeconds().ToString()), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-G5")], "Bearer"));

    [Fact]
    public async Task A3_Subscription_ExpiredToken_IsRejected()
    {
        var enumerator = new Subscription().SubscribeToTableEventsAsync(
            "orders", new BlockingChannel(), NoopStreamRlsEnforcer.Instance,
            new ServiceCollection().BuildServiceProvider(), TokenPrincipal(DateTimeOffset.UtcNow.AddMinutes(-1)), CancellationToken.None).GetAsyncEnumerator();

        await Should.ThrowAsync<GraphQLException>(async () => await enumerator.MoveNextAsync());
    }

    [Fact]
    public async Task A3_Subscription_RevokedToken_IsRejected()
    {
        ITokenRevocationService revocation = new StubTokenRevocationService(() => true);
        var sp = new ServiceCollection().AddSingleton(revocation).BuildServiceProvider();

        var enumerator = new Subscription().SubscribeToTableEventsAsync(
            "orders", new BlockingChannel(), NoopStreamRlsEnforcer.Instance,
            sp, TokenPrincipal(DateTimeOffset.UtcNow.AddHours(1)), CancellationToken.None).GetAsyncEnumerator();

        await Should.ThrowAsync<GraphQLException>(async () => await enumerator.MoveNextAsync());
    }

    [Fact]
    public async Task A3_Subscription_StreamEndsWhenTokenExpiresMidStream()
    {
        var enumerator = new Subscription().SubscribeToTableEventsAsync(
            "orders", new BlockingChannel(), NoopStreamRlsEnforcer.Instance,
            SubscriptionServices().BuildServiceProvider(), TokenPrincipal(DateTimeOffset.UtcNow.AddSeconds(2)), CancellationToken.None).GetAsyncEnumerator();

        var moveNext = enumerator.MoveNextAsync().AsTask();
        (await moveNext.WaitAsync(TimeSpan.FromSeconds(10))).ShouldBeFalse();
    }

    [Fact]
    public async Task A3_Subscription_StreamEndsWhenTokenIsRevokedMidStream()
    {
        var revoked = 0;
        ITokenRevocationService revocation = new StubTokenRevocationService(() => Volatile.Read(ref revoked) == 1);
        var options = Options.Create(new GatewayOptions { GraphQL = new GraphQLOptions { SubscriptionRevalidationSeconds = 1 } });
        var sp = SubscriptionServices().AddSingleton(revocation).AddSingleton(options).BuildServiceProvider();

        var enumerator = new Subscription().SubscribeToTableEventsAsync(
            "orders", new BlockingChannel(), NoopStreamRlsEnforcer.Instance,
            sp, TokenPrincipal(DateTimeOffset.UtcNow.AddHours(1)), CancellationToken.None).GetAsyncEnumerator();

        var moveNext = enumerator.MoveNextAsync().AsTask();
        Volatile.Write(ref revoked, 1);
        (await moveNext.WaitAsync(TimeSpan.FromSeconds(10))).ShouldBeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Subscription_on_one_table_ends_with_a_code_when_no_event_of_it_can_be_delivered(bool notEnforceable)
    {
        var table = new Autheris.Domain.Common.TableIdentifier("shop", "public", "orders");
        var channel = NullFake.Create<ICdcEventChannel>((m, _) => m.Name == nameof(ICdcEventChannel.SubscribeAsync)
            ? OneEventAsync(new CdcEvent("e", table, CdcOperation.Insert, null, new Dictionary<string, object?> { ["id"] = 1 }, DateTimeOffset.UtcNow))
            : NullFake.UseDefault);
        var enforcer = NullFake.Create<Autheris.Application.Streaming.Interfaces.IStreamRlsPolicyEnforcer>((_, _) => new ValueTask<StreamSecurityDecision>(Task.FromResult(
            notEnforceable ? StreamSecurityDecision.NotEnforceable("a key source") : StreamSecurityDecision.Denied("Filtered by row-level security"))));
        await using var events = new Subscription().SubscribeToTableEventsAsync(
            "shop.public.orders", channel, enforcer, SubscriptionServices().BuildServiceProvider(), TokenPrincipal(DateTimeOffset.UtcNow.AddHours(1)), CancellationToken.None).GetAsyncEnumerator();

        if (notEnforceable)
        {
            var error = await Should.ThrowAsync<GraphQLException>(async () => await events.MoveNextAsync());
            error.Errors[0].Code.ShouldBe("CHANGE_EVENTS_NOT_ENFORCEABLE");
        }
        else
        {
            (await events.MoveNextAsync()).ShouldBeFalse("the row is filtered, and the channel ends");
        }

        static async IAsyncEnumerable<CdcEvent> OneEventAsync(CdcEvent change)
        {
            await Task.Yield();
            yield return change;
        }
    }

    // ---------------------------------------------------------------- A-4

    [Fact]
    public void A4_CuratedOperation_AllRootFieldsAreResolved()
    {
        var tool = new McpToolDefinition("curated", "d", "{}", "query { orders { id } payroll { id } }");

        var tables = AiDataGuardrailService.ParseTablesFromTool(tool);

        tables.ShouldNotBeNull();
        tables.Select(t => t.TableName).ShouldBe(["orders", "payroll"], ignoreOrder: true);
    }

    [Fact]
    public void A4_TableRootField_UsesLiteralDomainSchemaAndName()
    {
        var tool = new McpToolDefinition("curated", "d", "{}", "{ table(domain: \"hr\", schema: \"sec\", name: \"salaries\") { rows } }");

        var tables = AiDataGuardrailService.ParseTablesFromTool(tool);

        tables.ShouldNotBeNull();
        tables.Single().ShouldBe(new TableIdentifier("hr", "sec", "salaries"));
    }

    [Theory]
    [InlineData("{ table(domain: $d, name: \"x\") { rows } }")]
    [InlineData("{ table(name: \"x\") { rows } }")]
    [InlineData("this is not graphql")]
    [InlineData("fragment F on Query { id }")]
    public void A4_UnresolvableOperation_FailsClosed(string operation)
    {
        var tool = new McpToolDefinition("curated", "d", "{}", operation);

        AiDataGuardrailService.ParseTablesFromTool(tool).ShouldBeNull();
    }

    [Fact]
    public void A4_FragmentsAtRoot_AreExpanded()
    {
        var tool = new McpToolDefinition("curated", "d", "{}", "query { ...F } fragment F on Query { secrets { id } }");

        AiDataGuardrailService.ParseTablesFromTool(tool)!.Single().TableName.ShouldBe("secrets");
    }

    // ---------------------------------------------------------------- MCP client IP

    [Fact]
    public void Mcp_RefreshPrincipalContext_UpdatesClientIp()
    {
        var store = new McpSessionStore(NullLogger<McpSessionStore>.Instance);
        var session = store.CreateSession("svc", "S-1", ["Reader"], [], "10.0.0.1");

        var refreshed = store.RefreshPrincipalContext(session.SessionId, ["Reader"], [], "10.0.0.2");

        refreshed!.ClientIp.ShouldBe("10.0.0.2");
        store.RefreshPrincipalContext(session.SessionId, ["Reader"], []).ShouldNotBeNull().ClientIp.ShouldBe("10.0.0.2");
    }

    // ---------------------------------------------------------------- I-1

    [Fact]
    public async Task I1_ValidateResolved_UnresolvableHost_FailsClosed()
    {
        await Should.ThrowAsync<SecurityException>(() =>
            EgressUrlPolicy.ValidateResolvedAsync(new Uri("https://does-not-exist.invalid/x"), isDev: false));
    }

    [Theory]
    [InlineData("https://[::ffff:127.0.0.1]/test")]
    [InlineData("https://[::ffff:10.0.0.1]/test")]
    [InlineData("https://[::ffff:169.254.169.254]/test")]
    public void EgressUrlPolicy_ValidateStatic_RejectsIpv4MappedIpv6Restricted(string url)
    {
        Should.Throw<SecurityException>(() => EgressUrlPolicy.ValidateStatic(new Uri(url), isDev: false));
    }

    [Fact]
    public void I1_PrimaryHandler_DoesNotUseSystemProxyByDefault()
    {
        using var closed = SecureOutboundHttp.CreatePrimaryHandler(false, EgressAllowlist.Empty, false, (_, _) => Task.FromResult(Array.Empty<IPAddress>()));
        using var opted = SecureOutboundHttp.CreatePrimaryHandler(false, EgressAllowlist.Empty, false, (_, _) => Task.FromResult(Array.Empty<IPAddress>()), allowSystemProxy: true);

        closed.UseProxy.ShouldBeFalse();
        opted.UseProxy.ShouldBeTrue();
    }

    [Fact]
    public void I1_EgressOptions_SystemProxyIsOffByDefault() => new GatewayOptions().Egress.AllowSystemProxy.ShouldBeFalse();

    // ---------------------------------------------------------------- Webhook dispatcher

    [Theory]
    [InlineData("Host")]
    [InlineData("host")]
    [InlineData("Proxy-Authorization")]
    [InlineData("Forwarded")]
    [InlineData("X-Forwarded-For")]
    [InlineData("X-Forwarded-Host")]
    [InlineData("Transfer-Encoding")]
    [InlineData("Connection")]
    [InlineData("ce-id")]
    [InlineData("X-Autheris-Signature")]
    public void Webhook_ForbiddenCustomHeaders(string name) => WebhookDeliveryClient.IsForbiddenCustomHeader(name).ShouldBeTrue();

    [Theory]
    [InlineData("X-Api-Key")]
    [InlineData("Authorization")]
    [InlineData("X-Custom-Tenant")]
    public void Webhook_AllowedCustomHeaders(string name) => WebhookDeliveryClient.IsForbiddenCustomHeader(name).ShouldBeFalse();

    // ---------------------------------------------------------------- Secrets

    [Fact]
    public void Secrets_NullEnvironment_IsTreatedAsProduction()
    {
        Should.Throw<SecurityException>(() => SecretReferenceResolver.Resolve(null, "literal-secret", null));
    }

    [Fact]
    public void Secrets_Development_StillAllowsPlaintextFallback()
    {
        IHostEnvironment env = new TestHostEnvironment("Development");

        SecretReferenceResolver.Resolve(null, "literal-secret", env).ShouldBe("literal-secret");
    }

    // ---------------------------------------------------------------- WORM anchors

    [Fact]
    public void Worm_InvalidNewestFile_FallsBackToNewestValidAnchor()
    {
        var worm = new WormDirectoryAuditChainAnchorStore(_dir);
        worm.Save(new AuditChainAnchor(1, "h1", DateTimeOffset.UtcNow.AddMinutes(-2), "sig1"));
        worm.Save(new AuditChainAnchor(2, "h2", DateTimeOffset.UtcNow.AddMinutes(-1), "sig2"));
        File.WriteAllText(Path.Combine(_dir, "anchor-" + new string('9', 20) + "-" + new string('9', 20) + ".json"), "{ not json");

        var loaded = worm.Load();

        loaded.ShouldNotBeNull();
        loaded.Sequence.ShouldBe(2);
    }

    [Fact]
    public void Worm_NewestFileWithBadSignature_IsSkipped()
    {
        var worm = new WormDirectoryAuditChainAnchorStore(_dir, a => a.Signature == "good");
        worm.Save(new AuditChainAnchor(1, "h1", DateTimeOffset.UtcNow.AddMinutes(-2), "good"));
        worm.Save(new AuditChainAnchor(5, "forged", DateTimeOffset.UtcNow, "bad"));

        worm.Load()!.Sequence.ShouldBe(1);
    }

    [Fact]
    public void Worm_OnlyInvalidFiles_ReturnsInvalidAnchor()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "anchor-00000000000000000001-00000000000000000001.json"), "garbage");

        new WormDirectoryAuditChainAnchorStore(_dir).Load()!.Sequence.ShouldBe(-1);
    }

    [Fact]
    public void Worm_UnchangedDirectory_IsNotListedAgainAcrossLoads()
    {
        var worm = new WormDirectoryAuditChainAnchorStore(_dir) { StampSettleTime = TimeSpan.Zero };
        worm.Save(new AuditChainAnchor(1, "h1", DateTimeOffset.UtcNow.AddMinutes(-2), "sig1"));
        var stamp = DateTime.UtcNow.AddHours(-1);
        Directory.SetLastWriteTimeUtc(_dir, stamp);

        for (var i = 0; i < 6; i++)
        {
            worm.Load()!.Sequence.ShouldBe(1);
        }

        worm.DirectoryListings.ShouldBeLessThanOrEqualTo(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Worm_SecondAnchorUnderTheSameDirectoryTime_IsFound()
    {
        // a file server whose clock is far behind: the directory time never moves past the first listing's time
        var worm = new WormDirectoryAuditChainAnchorStore(_dir);
        worm.Save(new AuditChainAnchor(1, "h1", DateTimeOffset.UtcNow.AddMinutes(-2), "sig1"));
        var stamp = DateTime.UtcNow.AddHours(-5);
        Directory.SetLastWriteTimeUtc(_dir, stamp);
        worm.Load()!.Sequence.ShouldBe(1);

        new WormDirectoryAuditChainAnchorStore(_dir).Save(new AuditChainAnchor(2, "h2", DateTimeOffset.UtcNow, "sig2"));
        Directory.SetLastWriteTimeUtc(_dir, stamp);

        worm.Load()!.Sequence.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Worm_RemovedNewestFile_GivesTheSameResultAsWithoutACache()
    {
        var worm = new WormDirectoryAuditChainAnchorStore(_dir) { StampSettleTime = TimeSpan.Zero };
        worm.Save(new AuditChainAnchor(1, "h1", DateTimeOffset.UtcNow.AddMinutes(-2), "sig1"));
        worm.Save(new AuditChainAnchor(2, "h2", DateTimeOffset.UtcNow.AddMinutes(-1), "sig2"));
        var stamp = DateTime.UtcNow.AddHours(-1);
        Directory.SetLastWriteTimeUtc(_dir, stamp);
        for (var i = 0; i < 3; i++)
        {
            worm.Load()!.Sequence.ShouldBe(2);
        }

        var newest = Directory.GetFiles(_dir, "anchor-*.json").OrderBy(f => f, StringComparer.Ordinal).Last();
        File.SetAttributes(newest, FileAttributes.Normal);
        File.Delete(newest);
        Directory.SetLastWriteTimeUtc(_dir, stamp);

        var withoutCache = new WormDirectoryAuditChainAnchorStore(_dir).Load();
        var cached = worm.Load();

        cached!.Sequence.ShouldBe(withoutCache!.Sequence);
    }

    // ---------------------------------------------------------------- Iceberg guard

    private static readonly TableIdentifier OrdersId = new("tenant-1", "raw", "orders");

    private static IcebergRestCatalogFederationService IcebergService(bool tableActive)
    {
        var meta = new TableMetadata
        {
            Identifier = OrdersId,
            Table = new Table { SourceName = "tenant-1", SchemaName = "raw", TableName = "orders", DataSourceType = DataSourceType.LakehouseIceberg, IsActive = tableActive },
            Columns = [new TableColumn { ColumnName = "id" }]
        };
        var metaRepo = new FixedTableRepo(meta);
        var consentRepo = new InMemoryConsentRepository(new Consent
        {
            TableIdentifier = OrdersId,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("analyst@corp.com"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = Array.Empty<ConsentColumnRule>()
        });
        var options = Options.Create(new GatewayOptions());
        var adp = new Autheris.Application.Policy.Pdp.AccessDecisionPoint(
            options,
            new Autheris.Application.Services.ConsentResolutionService(),
            consentRepo);
        var reader = Substitute.For<IIcebergMetadataReader>();
        reader.ResolveMetadataLocationAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ci => new ValueTask<string>($"{ci.Arg<string>().TrimEnd('/')}/metadata/v1.metadata.json"));
        reader.LoadTableMetadataAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ci => new ValueTask<Autheris.Modules.Lakehouse.Models.IcebergTableMetadata>(
                new Autheris.Modules.Lakehouse.Models.IcebergTableMetadata(
                    "uuid", 2, ci.Arg<string>(), 1, 0, 1,
                    new Autheris.Modules.Lakehouse.Models.IcebergSchema(0, []),
                    new Autheris.Modules.Lakehouse.Models.IcebergPartitionSpec(0, []), [])));

        var svc = new IcebergRestCatalogFederationService(
            reader, metaRepo, options,
            NullLogger<IcebergRestCatalogFederationService>.Instance, global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            adp, consentRepo: consentRepo);
        return svc;
    }

    private static ClaimsPrincipal Analyst() => Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [new Claim(ClaimTypes.Name, "analyst@corp.com"), new Claim(ClaimTypes.PrimarySid, "analyst@corp.com")], "Bearer")));

    [Fact]
    public async Task Iceberg_InactiveTable_IsNotServed()
    {
        var svc = IcebergService(tableActive: false);

        await Should.ThrowAsync<System.Security.SecurityException>(() => svc.LoadTableAsync("tenant-1", "raw", "orders", Analyst()).AsTask());
    }

    [Fact]
    public async Task Iceberg_ServesFullyConsentedTable()
    {
        var svc = IcebergService(tableActive: true);

        var response = await svc.LoadTableAsync("tenant-1", "raw", "orders", Analyst());

        response.ShouldNotBeNull();
    }

    // ---------------------------------------------------------------- Consent external approval status

    private sealed class NoopStreamRlsEnforcer : IStreamRlsPolicyEnforcer
    {
        public static readonly NoopStreamRlsEnforcer Instance = new();
        public ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(CdcEvent cdcEvent, ClaimsPrincipal subscriber, CancellationToken ct = default)
            => ValueTask.FromResult(new StreamSecurityDecision(false, null, "noop"));
    }

    private sealed class StubTokenRevocationService(Func<bool> isRevoked) : ITokenRevocationService
    {
        public ValueTask<bool> IsRevokedAsync(ClaimsPrincipal principal, CancellationToken ct = default) => ValueTask.FromResult(isRevoked());
        public Task RevokeAsync(string subjectOrJti, DateTimeOffset until, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FixedTableRepo(TableMetadata meta) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
            => Task.FromResult<TableMetadata?>(meta);
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<TableMetadata>>([meta]);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
            => Task.FromResult(metadata);
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default)
            => throw new NotSupportedException();
    }
}
