namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Plugins;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Authorization;
using NSubstitute;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>#1935, #1936: <c>PUT /api/v1/catalog/secrets</c> (plugin store and datasource references).</summary>
[Trait("Category", "Security")]
public sealed class SecretEndpointTests
{
    private const string StoreRef = "datasource:acme:_pluginstore:weather:api-key";
    private const string Value = "very-secret-api-key-value";
    private readonly InMemoryDatasourceSecretStore _rows = new();

    private DefaultEnvironmentSecretProvider Store() => new(
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = "0123456789abcdef0123456789abcdef-kek" }).Build(),
        new TestHostEnvironment(Environments.Production),
        null,
        Path.GetTempPath(),
        _rows);

    private static IOptions<GatewayOptions> Options_(params string[] allowlist) => Options.Create(new GatewayOptions
    {
        DataSources = new SqlDataSourceOptions { Allowlist = allowlist.Length == 0 ? ["acme"] : [.. allowlist] }
    });

    private static DefaultHttpContext Context(bool dryRun = false, string? ifMatch = null)
    {
        var context = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "admin"), new Claim(ClaimTypes.Role, "GovernanceAdmin")], "TestAuth"))
        };
        context.Response.Body = new MemoryStream();
        if (dryRun)
        {
            context.Request.QueryString = new QueryString("?dryRun=true");
        }

        if (ifMatch is not null)
        {
            context.Request.Headers.IfMatch = ifMatch;
        }

        return context;
    }

    private static int Status(IResult result) => ((IStatusCodeHttpResult)result).StatusCode ?? StatusCodes.Status200OK;

    private static string Body(IResult result) => JsonSerializer.Serialize((result as IValueHttpResult)?.Value);

    private static IAuthorizationService Authorization(bool allowed)
    {
        var service = Substitute.For<IAuthorizationService>();
        service.AuthorizeAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<object?>(), Arg.Any<string>())
            .Returns(allowed ? AuthorizationResult.Success() : AuthorizationResult.Failed());
        return service;
    }

    private readonly Notifier _notifier = new();

    private Task<IResult> PutAsync(DefaultEnvironmentSecretProvider store, Audit audit, string secretRef = StoreRef, string? value = Value, bool dryRun = false, string? ifMatch = null, HttpContext? context = null, IAuthorizationService? authorization = null, bool owner = false, bool rollback = false) =>
        PutAsync(store, store, audit, secretRef, value, dryRun, ifMatch, context, authorization, owner, rollback);

    private Task<IResult> PutAsync(IPluginSecretStore plugin, IManagedSecretStore managed, Audit audit, string secretRef = StoreRef, string? value = Value, bool dryRun = false, string? ifMatch = null, HttpContext? context = null, IAuthorizationService? authorization = null, bool owner = false, bool rollback = false) =>
        SecretEndpoints.PutSecretHandler(
            new SecretWriteRequest(secretRef, value, rollback),
            plugin,
            managed,
            new OwnerCheck(owner),
            _notifier,
            authorization ?? Authorization(true),
            audit,
            Options_(),
            context ?? Context(dryRun, ifMatch),
            CancellationToken.None);

    [Fact]
    public async Task Create_Stores_AuditsReferenceOnly_AndNeverEchoesTheValue()
    {
        var store = Store();
        var audit = new Audit();
        var context = Context();

        var result = await PutAsync(store, audit, context: context);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        Body(result).ShouldNotContain(Value);
        context.Response.Headers.ETag.ToString().ShouldNotBeNullOrEmpty();
        Encoding.UTF8.GetString(store.GetSecretBytes(StoreRef)).ShouldBe(Value);
        var entry = audit.Entries.ShouldHaveSingleItem();
        entry.EventType.ShouldBe(AuditEventTypes.SecretWritten);
        entry.DetailsJson.ShouldContain("\"refKind\":\"pluginStore\"");
        entry.Decision.ShouldBe("ALLOW");
        JsonSerializer.Serialize(entry).ShouldNotContain(Value);
        entry.DetailsJson.ShouldContain(StoreRef);
    }

    [Fact]
    public async Task Replace_NeedsTheCurrentETag_ElseConflictOrPreconditionFailed()
    {
        var store = Store();
        var audit = new Audit();
        var etag = store.Write(StoreRef, Encoding.UTF8.GetBytes("old"), null).ETag!;

        Status(await PutAsync(store, audit)).ShouldBe(StatusCodes.Status409Conflict);
        Status(await PutAsync(store, audit, ifMatch: "\"stale\"")).ShouldBe(StatusCodes.Status412PreconditionFailed);
        audit.Entries.ShouldBeEmpty();
        Encoding.UTF8.GetString(store.GetSecretBytes(StoreRef)).ShouldBe("old");

        var replaced = await PutAsync(store, audit, ifMatch: $"\"{etag}\"");

        Status(replaced).ShouldBe(StatusCodes.Status200OK);
        Body(replaced).ShouldContain("replace");
        Encoding.UTF8.GetString(store.GetSecretBytes(StoreRef)).ShouldBe(Value);
        audit.Entries.ShouldHaveSingleItem().DetailsJson.ShouldContain("replace");
    }

    [Fact]
    public async Task DryRun_ValidatesWithoutWritingOrAuditing()
    {
        var store = Store();
        var audit = new Audit();

        var result = await PutAsync(store, audit, dryRun: true);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        Body(result).ShouldContain("VALID");
        _rows.Rows.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task AuditFailure_FailsClosed_AndNothingIsWritten()
    {
        var store = Store();
        var audit = new Audit { Fail = true };

        IResult? result = null;
        var thrown = await Record.ExceptionAsync(async () => result = await PutAsync(store, audit));

        (thrown is not null || Status(result!) >= StatusCodes.Status500InternalServerError).ShouldBeTrue();
        _rows.Rows.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("datasource:acme:_plugin:weather:api-key")]
    [InlineData("datasource:acme:_gitsync:weather:api-key")]
    [InlineData("datasource:acme:weather:auth_secret")]
    [InlineData("datasource:other:_pluginstore:weather:api-key")]
    [InlineData("Gateway:GovernanceDb:AuditHmacKey")]
    [InlineData("datasource:acme:_pluginstore:weather:../x")]
    public async Task ReferenceOutsideTheStoredPluginNamespaceOrAllowlist_IsRefused_WithoutEcho(string secretRef)
    {
        var store = Store();
        var audit = new Audit();

        var result = await PutAsync(store, audit, secretRef: secretRef);

        Status(result).ShouldBe(StatusCodes.Status400BadRequest);
        Body(result).ShouldNotContain(Value);
        _rows.Rows.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public async Task EmptyOrOversizedValue_IsRefused(string? value)
    {
        var store = Store();

        Status(await PutAsync(store, new Audit(), value: value!)).ShouldBe(StatusCodes.Status400BadRequest);
        Status(await PutAsync(store, new Audit(), value: new string('x', (16 * 1024) + 1))).ShouldBe(StatusCodes.Status400BadRequest);
        _rows.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task UnavailableStore_Answers503_WithoutWriting()
    {
        var audit = new Audit();

        Status(await PutAsync(UnavailablePluginSecretStore.Instance, UnavailableManagedSecretStore.Instance, audit)).ShouldBe(StatusCodes.Status503ServiceUnavailable);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task DryRun_AnswersExistenceAndETag_NeverTheValue()
    {
        var store = Store();
        var etag = store.Write(StoreRef, Encoding.UTF8.GetBytes(Value), null).ETag;
        var context = Context(dryRun: true, ifMatch: "\"" + etag + "\"");

        var result = await PutAsync(store, new Audit(), value: "new-value", context: context);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        var body = Body(result);
        body.ShouldContain(etag!);
        body.ShouldNotContain(Value);
        body.ShouldNotContain("new-value");
        Encoding.UTF8.GetString(store.GetSecretBytes(StoreRef)).ShouldBe(Value);
    }

    [Fact]
    public async Task CallerWithoutTheKindsPolicy_IsForbidden_BeforeAnyStoreAccessOrAudit()
    {
        var store = Store();
        var audit = new Audit();
        var authorization = Authorization(false);

        var result = await PutAsync(store, audit, authorization: authorization);

        Status(result).ShouldBe(StatusCodes.Status403Forbidden);
        _rows.Rows.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
        await authorization.Received(1).AuthorizeAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<object?>(), Autheris.Api.Security.GatewayPolicies.GovernanceAdmin);
    }

    [Theory]
    [InlineData(StoreRef, SecretRefKind.PluginStore, "GovernanceAdmin")]
    [InlineData("datasource:acme:weather:auth_secret", SecretRefKind.AccessPlanning, "GovernanceAdmin")]
    [InlineData("datasource:acme:weather:auth_secret-client-secret", SecretRefKind.AccessPlanning, "GovernanceAdmin")]
    [InlineData("datasource:acme:weather:secret", SecretRefKind.Registration, "GovernanceAdmin")]
    [InlineData("DATASOURCE:ACME:custom", SecretRefKind.Registration, "GovernanceAdmin")]
    [InlineData("datasource:acme:apikey:0123456789abcdef0123456789abcdef", SecretRefKind.OpenApiIngestion, "OpenApiPublish")]
    [InlineData("datasource:acme:oauth2:0123456789abcdef0123456789abcdef-client-secret", SecretRefKind.OpenApiIngestion, "OpenApiPublish")]
    public void WritePrivilege_IsThePolicyOfTheOwnerPath(string secretRef, SecretRefKind kind, string policy)
    {
        SecretEndpoints.Classify(secretRef, out var canonical).ShouldBe(kind);
        canonical.ShouldBe(secretRef.ToLowerInvariant());
        SecretEndpoints.RequiredPolicy(kind).ShouldBe(policy);
        SecretEndpoints.DomainOwnerMayWrite(kind).ShouldBe(kind != SecretRefKind.PluginStore);
    }

    [Theory]
    [InlineData("datasource:acme:_gitsync:weather:k")]
    [InlineData("datasource:acme:_plugin:weather:k")]
    [InlineData("datasource:acme:_pluginstore:weather:a:b")]
    [InlineData("datasource:ac.me:weather:secret")]
    [InlineData("datasource:acme:")]
    [InlineData("datasource:acme:a..b")]
    [InlineData("forwardauth-secret")]
    [InlineData("file:/run/secrets/x")]
    public void WritePrivilege_IsDecidedPerReferenceKind_AndUnsupportedKindsHaveNone(string secretRef)
    {
        SecretEndpoints.Classify(secretRef, out _).ShouldBe(SecretRefKind.Unsupported);
        SecretEndpoints.RequiredPolicy(SecretRefKind.Unsupported).ShouldBeNull();
        SecretEndpoints.DomainOwnerMayWrite(SecretRefKind.Unsupported).ShouldBeFalse();
    }

    private const string DatasourceRef = "datasource:acme:weather:secret";

    private string Seed(DefaultEnvironmentSecretProvider store, string secretRef = DatasourceRef, string value = "old-value")
    {
        store.SetSecret(secretRef, Encoding.UTF8.GetBytes(value));
        return store.Describe(secretRef).ETag!;
    }

    [Fact]
    public async Task DatasourceSecret_IsReplacedInPlace_Audited_AndAnnouncedToEveryReplica()
    {
        var store = Store();
        var etag = Seed(store);
        var audit = new Audit();
        var context = Context(ifMatch: $"\"{etag}\"");

        var result = await PutAsync(store, audit, secretRef: DatasourceRef, context: context);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        Body(result).ShouldNotContain(Value);
        Encoding.UTF8.GetString(store.GetSecretBytes(DatasourceRef)).ShouldBe(Value);
        context.Response.Headers.ETag.ToString().ShouldNotContain(etag);
        var entry = audit.Entries.ShouldHaveSingleItem();
        entry.DetailsJson.ShouldContain("\"refKind\":\"registration\"");
        entry.DetailsJson.ShouldContain("\"action\":\"replace\"");
        entry.DetailsJson.ShouldContain("\"authority\":\"policy\"");
        JsonSerializer.Serialize(entry).ShouldNotContain(Value);
        _notifier.Published.ShouldBe([DatasourceRef]);
        _rows.Rows.Keys.ShouldBe([DatasourceRef]);
    }

    [Fact]
    public async Task DatasourceSecret_IsNeverCreatedThroughTheRoute()
    {
        var store = Store();
        var audit = new Audit();

        Status(await PutAsync(store, audit, secretRef: DatasourceRef)).ShouldBe(StatusCodes.Status400BadRequest);
        _rows.Rows.ShouldBeEmpty();
        Seed(store);
        Status(await PutAsync(store, audit, secretRef: DatasourceRef)).ShouldBe(StatusCodes.Status409Conflict);
        Encoding.UTF8.GetString(store.GetSecretBytes(DatasourceRef)).ShouldBe("old-value");
        audit.Entries.ShouldBeEmpty();
        _notifier.Published.ShouldBeEmpty();
    }

    [Fact]
    public async Task StaleETag_IsRefusedWith412_AndNothingIsAnnounced()
    {
        var store = Store();
        Seed(store);
        var audit = new Audit();

        Status(await PutAsync(store, audit, secretRef: DatasourceRef, ifMatch: "\"0000\"")).ShouldBe(StatusCodes.Status412PreconditionFailed);
        Encoding.UTF8.GetString(store.GetSecretBytes(DatasourceRef)).ShouldBe("old-value");
        audit.Entries.ShouldBeEmpty();
        _notifier.Published.ShouldBeEmpty();
    }

    [Fact]
    public async Task OpenApiSecret_NeedsTheOpenApiPublishPolicy()
    {
        const string openApiRef = "datasource:acme:bearer:0123456789abcdef0123456789abcdef";
        var store = Store();
        var etag = Seed(store, openApiRef);
        var authorization = Authorization(true);

        Status(await PutAsync(store, new Audit(), secretRef: openApiRef, ifMatch: $"\"{etag}\"", authorization: authorization)).ShouldBe(StatusCodes.Status200OK);
        await authorization.Received(1).AuthorizeAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<object?>(), Autheris.Api.Security.GatewayPolicies.OpenApiPublish);
    }

    [Fact]
    public async Task DomainOwner_MayReplaceTheDomainsDatasourceSecrets_ButNotPluginSecrets()
    {
        var store = Store();
        var etag = Seed(store);
        var pluginTag = store.Write(StoreRef, Encoding.UTF8.GetBytes("plugin-old"), null).ETag!;
        var audit = new Audit();

        Status(await PutAsync(store, audit, secretRef: DatasourceRef, ifMatch: $"\"{etag}\"", authorization: Authorization(false), owner: false))
            .ShouldBe(StatusCodes.Status403Forbidden);
        audit.Entries.ShouldBeEmpty();

        Status(await PutAsync(store, audit, secretRef: DatasourceRef, ifMatch: $"\"{etag}\"", authorization: Authorization(false), owner: true))
            .ShouldBe(StatusCodes.Status200OK);
        audit.Entries.ShouldHaveSingleItem().DetailsJson.ShouldContain("\"authority\":\"domainOwner\"");

        Status(await PutAsync(store, audit, ifMatch: $"\"{pluginTag}\"", authorization: Authorization(false), owner: true))
            .ShouldBe(StatusCodes.Status403Forbidden);
        Encoding.UTF8.GetString(store.GetSecretBytes(StoreRef)).ShouldBe("plugin-old");
    }

    [Fact]
    public async Task ARowOfAnotherDomain_IsNeverReplacedThroughThisReference()
    {
        var store = Store();
        var etag = Seed(store);
        var row = _rows.Rows[DatasourceRef];
        _rows.Put(DatasourceRef, row with { Domain = "other" });
        var audit = new Audit();

        Status(await PutAsync(store, audit, secretRef: DatasourceRef, ifMatch: $"\"{etag}\"")).ShouldBe(StatusCodes.Status409Conflict);
        audit.Entries.ShouldBeEmpty();
        _rows.Rows[DatasourceRef].Ciphertext.ShouldBe(row.Ciphertext);
    }

    [Fact]
    public async Task Rollback_RestoresThePreviousValue_WithIfMatch_AndCarriesNoValue()
    {
        var store = Store();
        var etag = Seed(store);
        var replaceContext = Context(ifMatch: $"\"{etag}\"");
        await PutAsync(store, new Audit(), secretRef: DatasourceRef, context: replaceContext);
        var current = replaceContext.Response.Headers.ETag.ToString();
        var audit = new Audit();

        Status(await PutAsync(store, audit, secretRef: DatasourceRef, value: null, rollback: true)).ShouldBe(StatusCodes.Status428PreconditionRequired);
        Status(await PutAsync(store, audit, secretRef: DatasourceRef, value: "x", rollback: true, ifMatch: current)).ShouldBe(StatusCodes.Status400BadRequest);
        audit.Entries.ShouldBeEmpty();

        var result = await PutAsync(store, audit, secretRef: DatasourceRef, value: null, rollback: true, ifMatch: current);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        Encoding.UTF8.GetString(store.GetSecretBytes(DatasourceRef)).ShouldBe("old-value");
        audit.Entries.ShouldHaveSingleItem().DetailsJson.ShouldContain("\"action\":\"rollback\"");
        _notifier.Published.ShouldBe([DatasourceRef, DatasourceRef]);
    }

    [Fact]
    public async Task Rollback_WithoutARetainedPreviousValue_IsAConflict()
    {
        var store = Store();
        var etag = Seed(store);
        var audit = new Audit();

        Status(await PutAsync(store, audit, secretRef: DatasourceRef, value: null, rollback: true, ifMatch: $"\"{etag}\"")).ShouldBe(StatusCodes.Status409Conflict);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public void Request_ToString_HidesTheValue()
    {
        new SecretWriteRequest(StoreRef, Value).ToString().ShouldNotContain(Value);
    }

    private sealed class OwnerCheck(bool owner) : IDatasourceSecretOwnerCheck
    {
        public ValueTask<bool> IsDomainOwnerAsync(Autheris.Domain.Security.SecurityPrincipalContext caller, string domain, CancellationToken ct) =>
            ValueTask.FromResult(owner && domain == "acme");
    }

    private sealed class Notifier : ISecretChangeNotifier
    {
        public List<string> Published { get; } = [];

        public Task PublishAsync(string secretRef, CancellationToken ct = default)
        {
            Published.Add(secretRef);
            return Task.CompletedTask;
        }
    }

    private sealed class Audit : IAuditWriter
    {
        public bool Fail { get; init; }
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("audit sink down");
            }

            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
    }
}
