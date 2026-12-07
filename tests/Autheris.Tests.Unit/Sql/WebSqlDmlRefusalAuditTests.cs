namespace Autheris.Tests.Unit.Sql;

using System;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.ConsentRequests;
using TrinoSqlEngine.Analysis;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// #1710: a DML refusal at the WebSQL endpoint (request guard, or a refusal the governed executor did not audit) writes
/// <c>WEBSQL_DML_REJECTED</c> with a closed deny code; the HTTP response keeps its fixed code and message and carries no value.
/// </summary>
[Trait("Category", "Security")]
public sealed class WebSqlDmlRefusalAuditTests
{
    private const string Tenant = "tenant_a";
    private const string SecretValue = "zz-secret-value-1710";
    private const string InsertSql = "INSERT INTO controlling.iud_write_test (id, value, updated_at) VALUES (1, '" + SecretValue + "', NULL)";

    private static ClaimsPrincipal User(params Claim[] extra) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1710"), new Claim("tenant_id", Tenant), .. extra], "Test"));

    private static async Task<(int Status, JsonElement Body, string Raw, InMemoryAuditWriter Audit)> PostAsync(
        ClaimsPrincipal user,
        StubGovernedSqlExecutionService? service = null,
        bool withIdempotencyKey = true,
        InMemoryAuditWriter? audit = null,
        IIdempotencyStore? store = null,
        IWebSqlStatementManager? statementManager = null,
        string dataSource = "kostentransparenz_dbx")
    {
        audit ??= new InMemoryAuditWriter();
        var collection = new ServiceCollection()
            .AddSingleton<Autheris.Application.Audit.IAuditWriter>(audit)
            .AddSingleton(store ?? new InMemoryTestIdempotencyStore());
        if (statementManager is not null)
        {
            collection.AddSingleton(statementManager);
        }

        var services = collection.BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = services, User = user };
        context.Request.Path = "/api/v1/sql";
        context.Request.Method = HttpMethods.Post;
        context.Request.ContentType = "application/json";
        if (statementManager is not null)
        {
            context.Request.QueryString = new QueryString("?wait_timeout=5s");
        }

        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { sql = InsertSql, dataSource })));
        if (withIdempotencyKey)
        {
            context.Request.Headers[WebSqlEndpoints.IdempotencyKeyHeader] = "k-1710";
        }

        context.Response.Body = new MemoryStream();

        await WebSqlEndpoints.HandleWebSqlRequest(
            context,
            service ?? StubGovernedSqlExecutionService.Empty,
            Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, AllowDml = true } }),
            NullLoggerFactory.Instance);

        context.Response.Body.Seek(0, SeekOrigin.Begin);
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        using var doc = JsonDocument.Parse(string.IsNullOrEmpty(raw) ? "{}" : raw);
        return (context.Response.StatusCode, doc.RootElement.Clone(), raw, audit);
    }

    private static JsonElement SingleRejection(InMemoryAuditWriter audit)
    {
        var record = audit.Entries.ShouldHaveSingleItem();
        record.EventType.ShouldBe(AuditEventTypes.WebSqlDmlRejected);
        record.Decision.ShouldBe("DENY");
        record.DetailsJson.ShouldNotContain(SecretValue);
        record.DetailsJson.ShouldNotContain("INSERT", Case.Insensitive);
        return JsonDocument.Parse(record.DetailsJson).RootElement.Clone();
    }

    [Fact]
    public async Task TokenWithoutWriteScope_IsAuditedAsReadOnlyToken_AndAnswersTheFixedMessage()
    {
        var (status, body, raw, audit) = await PostAsync(User());

        status.ShouldBe(StatusCodes.Status403Forbidden);
        body.GetProperty("code").GetString().ShouldBe("SQL_POLICY_VIOLATION");
        body.GetProperty("detail").GetString().ShouldBe(WebSqlEndpoints.GenericForbiddenMessage);
        raw.ShouldNotContain(SecretValue);
        raw.ShouldNotContain(DmlDenyCodes.ReadOnlyToken);   // the deny code stays in the audit record
        var details = SingleRejection(audit);
        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.ReadOnlyToken);
        details.GetProperty("dataSource").GetString().ShouldBe("kostentransparenz_dbx");
    }

    [Fact]
    public async Task MissingIdempotencyKey_IsAuditedAsIdempotencyKeyRequired()
    {
        var (status, _, raw, audit) = await PostAsync(User(new Claim("scp", "Sql.Write")), withIdempotencyKey: false);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        raw.ShouldNotContain(SecretValue);
        SingleRejection(audit).GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.IdempotencyKeyRequired);
    }

    [Fact]
    public async Task WriteScopeInTheScopeClaim_PassesTheGuard()
    {
        var service = new StubGovernedSqlExecutionService();

        var (status, _, _, audit) = await PostAsync(User(new Claim("scope", "openid Sql.Write")), service);

        status.ShouldBe(StatusCodes.Status200OK);
        service.Requests.ShouldHaveSingleItem();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task UnauditedExecutorRefusal_IsAuditedByTheEndpoint_WithItsDenyCode_AndTheResponseIsUnchanged()
    {
        var target = new TableAccessTarget(null, "controlling", "iud_write_test", null, "controlling.iud_write_test");
        var service = new StubGovernedSqlExecutionService
        {
            OnStream = (_, _, _, _, _) => throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.WriteDenied, "no_write_grant")
        };

        var (status, body, raw, audit) = await PostAsync(User(new Claim("scp", "Sql.Write")), service);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        body.GetProperty("code").GetString().ShouldBe("SQL_POLICY_DENIED");
        raw.ShouldNotContain("no_write_grant");
        raw.ShouldNotContain(DmlDenyCodes.WriteDenied);
        var details = SingleRejection(audit);
        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.WriteDenied);
        details.GetProperty("policyReason").GetString().ShouldBe("no_write_grant");
    }

    [Fact]
    public async Task RefusalAlreadyAuditedByTheExecutor_IsNotAuditedTwice()
    {
        var service = new StubGovernedSqlExecutionService
        {
            OnStream = (_, _, _, _, _) =>
            {
                var error = new WebSqlPolicyException("WebSQL DML on a table without a tenant column is not permitted.", "SQL_POLICY_VIOLATION");
                DmlRejectionAudit.MarkAudited(error);
                throw error;
            }
        };

        var (status, _, _, audit) = await PostAsync(User(new Claim("scp", "Sql.Write")), service);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public void Classify_KeepsOnlyClosedCodes()
    {
        DmlDenyCodes.Classify(new WebSqlPolicyException("x", WebSqlPolicyException.ReadOnlyTokenCode)).ShouldBe((DmlDenyCodes.ReadOnlyToken, (string?)null));
        DmlDenyCodes.Classify(new System.Security.SecurityException("A column is not covered by a write grant."))
            .ShouldBe((DmlDenyCodes.CompileRejected, "column_not_writable"));
        DmlDenyCodes.Classify(new System.Security.SecurityException("A message with the value " + SecretValue))
            .ShouldBe((DmlDenyCodes.CompileRejected, "unclassified"));
        DmlDenyCodes.Classify(new WebSqlPolicyException("x") { AuditDenyCode = DmlDenyCodes.WriteDenied, AuditPolicyReason = "bad reason ' with value" })
            .ShouldBe((DmlDenyCodes.WriteDenied, "unclassified"));
        DmlDenyCodes.SafeReason(new string('a', 65)).ShouldBe("unclassified");
        DmlDenyCodes.SafeReason("no_write_grant").ShouldBe("no_write_grant");
        DmlDenyCodes.SafeReason(null).ShouldBeNull();
    }

    // Phase 5 review (#1710): the write capability is an exact scope name; a near miss in any scope claim never grants DML.
    [Theory]
    [InlineData("scope", "Sql.Write.Something")]
    [InlineData("scope", "Sql.WriteAll")]
    [InlineData("scope", "MySql.Write")]
    [InlineData("scope", "Sql.Write,openid")]
    [InlineData("scope", "Sql.Write/")]
    [InlineData("scope", "Sql")]
    [InlineData("scp", "Sql.Read")]
    [InlineData("scope_hint", "Sql.Write")]
    public void HasWriteScope_AcceptsOnlyTheExactScopeName(string claimType, string value)
    {
        var principal = User(new Claim(claimType, value));

        principal.HasWriteScope().ShouldBeFalse();
    }

    [Fact]
    public async Task ReadOnlyMarking_WinsOverWriteScopeInTheScopeClaim()
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1710"), new Claim("tenant_id", Tenant), new Claim("scope", "openid Sql.Write")], "Test");
        TokenAccessScope.MarkReadOnly(identity);
        var service = new StubGovernedSqlExecutionService();

        var (status, body, _, audit) = await PostAsync(new ClaimsPrincipal(identity), service);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        body.GetProperty("code").GetString().ShouldBe("SQL_POLICY_VIOLATION");
        service.Requests.ShouldBeEmpty();
        SingleRejection(audit).GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.ReadOnlyToken);
    }

    [Fact]
    public async Task RequestedDataSource_EntersTheRecordOnlyAsAPlainIdentifier()
    {
        var (_, _, raw, audit) = await PostAsync(User(), dataSource: "x' OR 1=1 -- " + SecretValue);

        raw.ShouldNotContain(SecretValue);
        var details = SingleRejection(audit);
        details.GetProperty("dataSource").GetString().ShouldBe("invalid");
        audit.Entries.Single().DetailsJson.ShouldNotContain(SecretValue);
        DmlRejectionAudit.SafeDataSource(new string('a', 129)).ShouldBe("invalid");
        DmlRejectionAudit.SafeDataSource("lwe_dap_dev").ShouldBe("lwe_dap_dev");
        DmlRejectionAudit.SafeDataSource(null).ShouldBeNull();
    }

    [Fact]
    public async Task FailingAuditStore_EvenWithACancellation_KeepsTheRefusalAndItsFixedResponse()
    {
        var (status, body, raw, _) = await PostAsync(User(), audit: new InMemoryAuditWriter(new OperationCanceledException("audit store timeout")));

        status.ShouldBe(StatusCodes.Status403Forbidden);
        body.GetProperty("code").GetString().ShouldBe("SQL_POLICY_VIOLATION");
        body.GetProperty("detail").GetString().ShouldBe(WebSqlEndpoints.GenericForbiddenMessage);
        raw.ShouldNotContain("audit store timeout");
    }

    [Fact]
    public async Task WaitTimeout_FailureAfterTheStatementFinished_IsNotRecordedAsARefusal()
    {
        var manager = new FinishedStatementManager();

        var (_, _, _, audit) = await PostAsync(User(new Claim("scp", "Sql.Write")), store: new OutcomeSaveFailingIdempotencyStore(), statementManager: manager);

        manager.Submissions.ShouldBe(1);
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.WebSqlDmlRejected);
    }

    [Fact]
    public async Task WaitTimeout_SubmissionRefusal_IsAuditedWithItsDenyCode()
    {
        var manager = new FinishedStatementManager
        {
            Failure = new WebSqlPolicyException("x", "dml_transport_not_wired")
        };

        var (_, _, raw, audit) = await PostAsync(User(new Claim("scp", "Sql.Write")), statementManager: manager);

        raw.ShouldNotContain(DmlDenyCodes.TransportNotWired);
        SingleRejection(audit).GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.TransportNotWired);
    }

    private sealed class FinishedStatementManager : IWebSqlStatementManager
    {
        public int Submissions { get; private set; }

        public Exception? Failure { get; init; }

        public Task<StatementExecutionStatus> SubmitOrWaitAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, Sid owner, TenantId tenantId, TimeSpan waitTimeout,
            Autheris.Domain.Options.DataSources.DataSourceTransportFlags ingress = Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None,
            System.Threading.CancellationToken ct = default)
        {
            Submissions++;
            return Failure is null
                ? Task.FromResult(new StatementExecutionStatus("s1", "FINISHED", ["id"], [], 1))
                : Task.FromException<StatementExecutionStatus>(Failure);
        }

        public Task<StatementExecutionStatus> GetStatusOrWaitAsync(
            string statementId, ClaimsPrincipal user, Sid owner, TenantId tenantId, TimeSpan waitTimeout,
            Autheris.Domain.Options.DataSources.DataSourceTransportFlags ingress = Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None,
            System.Threading.CancellationToken ct = default) => throw new NotSupportedException();

        public Task<bool> CancelStatementAsync(string statementId, ClaimsPrincipal user, Sid owner, TenantId tenantId, System.Threading.CancellationToken ct = default)
            => throw new NotSupportedException();
    }

    /// <summary>Reserves the key, then fails to store the outcome (the second conditional write), as an idempotency store outage would.</summary>
    private sealed class OutcomeSaveFailingIdempotencyStore : IIdempotencyStore
    {
        private readonly InMemoryTestIdempotencyStore _inner = new();
        private int _conditionalWrites;

        public Task<T?> GetAsync<T>(string key, System.Threading.CancellationToken ct = default) where T : class => _inner.GetAsync<T>(key, ct);

        public Task<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, System.Threading.CancellationToken ct = default) where T : class =>
            ++_conditionalWrites > 1
                ? throw new InvalidOperationException("idempotency store unavailable")
                : _inner.SetIfNotExistsAsync(key, value, ttl, ct);

        public Task SetAsync<T>(string key, T value, TimeSpan ttl, System.Threading.CancellationToken ct = default) where T : class => _inner.SetAsync(key, value, ttl, ct);

        public Task RemoveAsync(string key, System.Threading.CancellationToken ct = default) => _inner.RemoveAsync(key, ct);
    }
}
