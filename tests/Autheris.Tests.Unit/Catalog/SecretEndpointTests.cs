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

/// <summary>#1935: <c>PUT /api/v1/catalog/secrets</c> (plugin store references).</summary>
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

    private Task<IResult> PutAsync(IPluginSecretStore store, Audit audit, string secretRef = StoreRef, string value = Value, bool dryRun = false, string? ifMatch = null, HttpContext? context = null, IAuthorizationService? authorization = null) =>
        SecretEndpoints.PutSecretHandler(new SecretWriteRequest(secretRef, value), store, authorization ?? Authorization(true), audit, Options_(), context ?? Context(dryRun, ifMatch), CancellationToken.None);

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

        Status(await PutAsync(UnavailablePluginSecretStore.Instance, audit)).ShouldBe(StatusCodes.Status503ServiceUnavailable);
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

    [Fact]
    public void WritePrivilege_IsDecidedPerReferenceKind_AndUnsupportedKindsHaveNone()
    {
        SecretEndpoints.Classify(StoreRef, out var canonical).ShouldBe(SecretRefKind.PluginStore);
        canonical.ShouldBe(StoreRef);
        SecretEndpoints.RequiredPolicy(SecretRefKind.PluginStore).ShouldBe(Autheris.Api.Security.GatewayPolicies.GovernanceAdmin);
        SecretEndpoints.RequiredPolicy(SecretRefKind.Unsupported).ShouldBeNull();
        foreach (var other in new[] { "datasource:acme:weather:auth_secret", "datasource:acme:_gitsync:weather:k", "datasource:acme:_plugin:weather:k", "forwardauth-secret" })
        {
            SecretEndpoints.Classify(other, out _).ShouldBe(SecretRefKind.Unsupported);
        }
    }

    [Fact]
    public void Request_ToString_HidesTheValue()
    {
        new SecretWriteRequest(StoreRef, Value).ToString().ShouldNotContain(Value);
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
