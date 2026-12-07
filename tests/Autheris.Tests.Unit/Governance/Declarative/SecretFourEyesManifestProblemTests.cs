using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Declarative;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Declarative;

/// <summary>
/// Issue #1662 at the HTTP boundary: a manifest refused by the secret four-eyes rule answers 400 with the fixed detail and names the refused
/// policies by index and catalog table (<c>policyIndex</c>, <c>target</c>, <c>violations</c>) on the apply, dry-run, proposal and confirm paths.
/// </summary>
[Trait("Category", "Security")]
public sealed class SecretFourEyesManifestProblemTests
{
    private const string Tenant = "tenant-a";
    private const string FixedDetail = "The grant violates the grant rules.";
    private static readonly DateTimeOffset ValidUntil = new(DateTimeOffset.UtcNow.AddDays(30).UtcDateTime.Date, TimeSpan.Zero);

    private readonly FakeConsentRepository _consents = new();
    private readonly InMemoryManifestProposalRepository _proposals = new();
    private readonly HashSet<string> _secretTables = new(StringComparer.OrdinalIgnoreCase) { "payroll", "ledger" };

    private static ClaimsPrincipal Principal(string sid, string role) => new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim("tenant_id", Tenant),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete),
            new Claim(ClaimTypes.Role, role)
        ], "Bearer"));

    private static DefaultHttpContext Context(ClaimsPrincipal principal, string query, params string[] tables)
    {
        var context = new DefaultHttpContext
        {
            User = principal,
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        context.Request.QueryString = new QueryString(query);
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(Body(tables)));
        context.Request.ContentType = "application/json";
        context.Response.Body = new MemoryStream();
        context.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(Tenant);
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: new TenantId(Tenant));
        return context;
    }

    private static string Body(string[] tables) => JsonSerializer.Serialize(new
    {
        version = "1",
        name = "analytics",
        policies = tables.Select(t => new
        {
            domain = "default",
            schema = "sales",
            tableName = t,
            granteeType = "Group",
            granteeRef = "S-1-5-21-GROUP-A",
            effect = "Allow",
            description = "quarterly analytics access",
            validUntil = ValidUntil
        })
    });

    private (DeclarativeConsentApplyService Apply, ManifestProposalService Proposals) Services()
    {
        var tables = Substitute.For<ITableMetadataRepository>();
        tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => new TableMetadata
            {
                Table = new Table { Id = Guid.NewGuid() },
                Identifier = ci.Arg<TableIdentifier>(),
                Columns = [new TableColumn { ColumnName = "id" }]
            });
        var protection = NullFake.Create<IProtectionSnapshotProvider>((_, args) =>
        {
            var cls = _secretTables.Contains(((TableIdentifier)args![1]!).TableName) ? ProtectionClass.Secret : ProtectionClass.Internal;
            return new ValueTask<EffectiveProtection>(new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), null, cls, cls, null, new Dictionary<string, ColumnProtection>(), default));
        });
        var apply = new DeclarativeConsentApplyService(tables, _consents, Substitute.For<IAuditLogRepository>(), protectionProvider: protection);
        return (apply, new ManifestProposalService(apply, _proposals, new InMemoryAuditWriter()));
    }

    private static async Task<(int Status, JsonElement Body)> ExecuteAsync(IResult result, HttpContext context)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        using var document = await JsonDocument.ParseAsync(context.Response.Body);
        return (context.Response.StatusCode, document.RootElement.Clone());
    }

    private static void ShouldBeSecretRefusal(int status, JsonElement body, params (int Index, string Target)[] expected)
    {
        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.GetProperty("code").GetString().ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        body.GetProperty("detail").GetString().ShouldBe(FixedDetail);
        body.GetProperty("policyIndex").GetInt32().ShouldBe(expected[0].Index);
        body.GetProperty("target").GetString().ShouldBe(expected[0].Target);
        body.GetProperty("violationsTruncated").GetBoolean().ShouldBeFalse();
        body.TryGetProperty("maxValidTo", out _).ShouldBeTrue();
        var violations = body.GetProperty("violations").EnumerateArray().ToList();
        violations.Select(v => (v.GetProperty("policyIndex").GetInt32(), v.GetProperty("target").GetString()!)).ShouldBe(expected);
        violations.ShouldAllBe(v => v.GetProperty("code").GetString() == GrantErrorCodes.SecretRequiresFourEyes);
    }

    [Theory]
    [InlineData("?dryRun=true")]
    [InlineData("")]
    public async Task Governance_apply_and_dry_run_name_every_secret_policy(string query)
    {
        var (apply, proposals) = Services();
        var context = Context(Principal("S-1-5-21-DG", "GovernanceAdmin"), query, "orders", "payroll", "refunds", "ledger");

        var (status, body) = await ExecuteAsync(await GovernanceEndpoints.ApplyOrProposeConsentManifestAsync(context, apply, proposals, CancellationToken.None), context);

        ShouldBeSecretRefusal(status, body, (1, "default.sales.payroll"), (3, "default.sales.ledger"));
        _consents.ReplaceCalls.ShouldBe(0);
    }

    [Theory]
    [InlineData("?dryRun=true")]
    [InlineData("")]
    public async Task Proposal_preview_and_submit_name_the_secret_policy(string query)
    {
        var (apply, proposals) = Services();
        var context = Context(Principal("S-1-5-21-IT", "TenantAdmin"), query, "orders", "payroll");

        var (status, body) = await ExecuteAsync(await GovernanceEndpoints.ApplyOrProposeConsentManifestAsync(context, apply, proposals, CancellationToken.None), context);

        ShouldBeSecretRefusal(status, body, (1, "default.sales.payroll"));
        _proposals.Count.ShouldBe(0);
    }

    [Fact]
    public async Task Confirm_names_the_secret_policy_and_applies_nothing()
    {
        _secretTables.Remove("ledger");
        var (apply, proposals) = Services();
        var submit = Context(Principal("S-1-5-21-IT", "TenantAdmin"), string.Empty, "orders", "ledger");
        (await ExecuteAsync(await GovernanceEndpoints.ApplyOrProposeConsentManifestAsync(submit, apply, proposals, CancellationToken.None), submit)).Status
            .ShouldBe(StatusCodes.Status202Accepted);
        var proposal = _proposals.All.ShouldHaveSingleItem();
        _secretTables.Add("ledger");

        var confirm = Context(Principal("S-1-5-21-DG", "GovernanceAdmin"), string.Empty);
        confirm.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{\"action\":\"APPROVE\"}"));
        var (status, body) = await ExecuteAsync(await GovernanceEndpoints.DecideManifestProposalAsync(confirm, proposal.Id, proposals, CancellationToken.None), confirm);

        ShouldBeSecretRefusal(status, body, (1, "default.sales.ledger"));
        _consents.ReplaceCalls.ShouldBe(0);
        _proposals.Single(proposal.Id).Status.ShouldBe(ManifestProposalStatus.Pending);
    }

    [Fact]
    public async Task Other_grant_refusals_carry_no_policy_extensions()
    {
        var (apply, proposals) = Services();
        // A self-grant through the actor's own SID is refused by another rule: maxValidTo only, as before.
        var context = Context(Principal("S-1-5-21-GROUP-A", "GovernanceAdmin"), "?dryRun=true", "orders");

        var (status, body) = await ExecuteAsync(await GovernanceEndpoints.ApplyOrProposeConsentManifestAsync(context, apply, proposals, CancellationToken.None), context);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.GetProperty("code").GetString().ShouldBe(GrantErrorCodes.FourEyesRequired);
        body.GetProperty("detail").GetString().ShouldBe(FixedDetail);
        foreach (var key in new[] { "policyIndex", "target", "violations", "violationsTruncated" })
        {
            body.TryGetProperty(key, out _).ShouldBeFalse(key);
        }
    }
}
