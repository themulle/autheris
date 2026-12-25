namespace Autheris.Modules.DataProducts.Tests.Import;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Autheris.Modules.DataProducts.Endpoints;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

/// <summary>What the proposal routes bind, answer and audit. The rules themselves are tested on the service.</summary>
[Trait("Category", "Security")]
public sealed class ProposalEndpointsTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static readonly MetadataProposal Proposal = new(
        "p1", "r1", "erp.s.t", null, MetadataProposalKinds.TableDisplayName, "Old", "New", "h", MetadataProposalStatus.Pending, "S-1", T0, T0.AddDays(14));

    private readonly FakeService _service = new();
    private FakeRequestContext _request = new();
    private AuditContext _audit = new();

    [Fact]
    public async Task The_list_passes_the_filter_and_the_position_and_answers_a_page()
    {
        _service.Page = new MetadataProposalPage([new MetadataProposalEntry(Proposal with { Justification = "Technical counter" }) { Run = new MetadataImportRun("r1", "odcs", "abc1234", "contracts", "h", 1, "S-1"), Text = new MetadataTextState(true, "dbt text") }], new MetadataProposalPosition("erp.s.t", "p1"));

        var (status, json) = await RunAsync(c => ProposalEndpoints.ListAsync(c, "erp.s.t", "orders", "r1", "table.displayName", "approved", true, _service, _request, default), page: new Page(25, "erp.s.a\np0"));

        status.ShouldBe(200);
        _service.Filter.ShouldBe(new MetadataProposalFilter("erp.s.t", "orders", "r1", "table.displayName", MetadataProposalStatus.Approved) { SourceDiffers = true });
        (_service.After, _service.Limit).ShouldBe((new MetadataProposalPosition("erp.s.a", "p0"), 25));
        json.GetProperty("next").GetString().ShouldBe("erp.s.t\np1");
        var item = json.GetProperty("items")[0];
        item.GetProperty("justification").GetString().ShouldBe("Technical counter");
        (item.GetProperty("inForce").GetBoolean(), item.GetProperty("sourceText").GetString()).ShouldBe((true, "dbt text"));
        (item.GetProperty("currentValue").GetString(), item.GetProperty("proposedValue").GetString(), item.GetProperty("commit").GetString(), item.GetProperty("bulkApproval").GetBoolean()).ShouldBe(("Old", "New", "abc1234", true));
    }

    [Theory]
    [InlineData("OPEN")]
    [InlineData("0")]
    [InlineData("")]
    public async Task An_unknown_status_is_refused(string value)
    {
        (await RunAsync(c => ProposalEndpoints.ListAsync(c, null, null, null, null, value, null, _service, _request, default), page: new Page(25, null))).Status.ShouldBe(400);
    }

    [Theory]
    [InlineData(MetadataDecisionStatus.Decided, 200)]
    [InlineData(MetadataDecisionStatus.Forbidden, 403)]
    [InlineData(MetadataDecisionStatus.NotFound, 404)]
    [InlineData(MetadataDecisionStatus.InvalidReason, 400)]
    [InlineData(MetadataDecisionStatus.StateChanged, 409)]
    [InlineData(MetadataDecisionStatus.SelfDecision, 409)]
    [InlineData(MetadataDecisionStatus.Busy, 409)]
    [InlineData(MetadataDecisionStatus.AlreadyInForce, 409)]
    public async Task A_decision_answers_with_the_outcome(MetadataDecisionStatus outcome, int expected)
    {
        _service.Decision = new MetadataDecisionResult(outcome, outcome == MetadataDecisionStatus.Decided ? Proposal with { Status = MetadataProposalStatus.Approved } : null);

        var (status, _) = await RunAsync(c => ProposalEndpoints.DecideAsync(c, "p1", _service, _request, default), """{"decision":"approve"}""");

        status.ShouldBe(expected);
        _audit.Decision.ShouldBe(expected == 200 ? "ALLOW" : "DENY");
        if (expected == 409)
        {
            _request.LastCode.ShouldBe("METADATA_PROPOSAL_CONFLICT");
        }
    }

    [Theory]
    [InlineData("""{"decision":"maybe"}""")]
    [InlineData("""{"decision":"approve","force":true}""")]
    [InlineData("""{}""")]
    [InlineData("")]
    public async Task A_malformed_decision_never_reaches_the_service(string body)
    {
        (await RunAsync(c => ProposalEndpoints.DecideAsync(c, "p1", _service, _request, default), body)).Status.ShouldBe(400);
        (await RunAsync(c => ProposalEndpoints.DecideManyAsync(c, _service, _request, default), body)).Status.ShouldBe(400);
        _service.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task A_set_is_previewed_by_default_and_decided_only_with_a_hash()
    {
        _service.Bulk = new MetadataBulkResult(MetadataBulkStatus.Previewed, 3, "hash") { Kinds = new Dictionary<string, int> { ["table.displayName"] = 3 } };
        var (status, json) = await RunAsync(c => ProposalEndpoints.DecideManyAsync(c, _service, _request, default), """{"decision":"approve","filter":{"runId":"r1"}}""");

        (status, json.GetProperty("selected").GetInt32(), json.GetProperty("selectionHash").GetString(), json.GetProperty("complete").GetBoolean()).ShouldBe((200, 3, "hash", false));
        (_service.Previews, _service.Runs).ShouldBe((1, 0));
        _audit.AdditionalDetails["dry_run"].ShouldBe(true);

        (await RunAsync(c => ProposalEndpoints.DecideManyAsync(c, _service, _request, default), """{"decision":"approve"}""", "?dryRun=false")).Status.ShouldBe(400);
        _service.Runs.ShouldBe(0);
    }

    [Theory]
    [InlineData(MetadataBulkStatus.Decided, 200, null)]
    [InlineData(MetadataBulkStatus.SelectionChanged, 409, "METADATA_PROPOSAL_SELECTION_CHANGED")]
    [InlineData(MetadataBulkStatus.Interrupted, 503, "METADATA_PROPOSALS_INTERRUPTED")]
    [InlineData(MetadataBulkStatus.TooMany, 400, null)]
    [InlineData(MetadataBulkStatus.Forbidden, 403, null)]
    public async Task A_run_answers_with_counts_and_one_audit_event(MetadataBulkStatus outcome, int expected, string? code)
    {
        _service.Bulk = new MetadataBulkResult(outcome, 3, "hash") { Decided = 2, BulkId = "b1", ConflictCounts = new Dictionary<MetadataDecisionStatus, int> { [MetadataDecisionStatus.StateChanged] = 1 }, Conflicts = [new("p3", MetadataDecisionStatus.StateChanged)] };

        var (status, json) = await RunAsync(c => ProposalEndpoints.DecideManyAsync(c, _service, _request, default), """{"decision":"approve","selectionHash":"hash"}""", "?dryRun=false");

        (status, _request.LastCode).ShouldBe((expected, code));
        (_audit.AdditionalDetails["selection_hash"], _audit.AdditionalDetails["decided"], _audit.AdditionalDetails["conflicts"]).ShouldBe(("hash", 2, 1));
        if (expected == 200)
        {
            json.GetProperty("conflictCounts").GetProperty("STATE_CHANGED").GetInt32().ShouldBe(1);
            json.GetProperty("conflicts")[0].GetProperty("id").GetString().ShouldBe("p3");
        }
    }

    private async Task<(int Status, JsonElement Json)> RunAsync(Func<HttpContext, Task<IResult>> route, string body = "", string query = "", ModuleListPage? page = null)
    {
        _request = new FakeRequestContext
        {
            Page = page,
            Context = new SecurityPrincipalContext { UserSid = new Sid("S-2"), GroupSids = new HashSet<Sid>(), Roles = new HashSet<string> { "GovernanceAdmin" }, AuthenticationScheme = "Bearer" },
        };
        _audit = new AuditContext();
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("user_sid", "S-2")], "TestAuth")), RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Features.Set(_audit);
        context.Request.QueryString = new QueryString(query);
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Response.Body = new MemoryStream();
        await (await route(context)).ExecuteAsync(context);
        var text = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
        return (context.Response.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement);
    }

    private sealed class Page(int limit, string? position) : ModuleListPage
    {
        public override int Limit => limit;

        public override string? Position => position;
    }

    private sealed class FakeService : IMetadataProposalDecisionService
    {
        public MetadataProposalPage Page { get; set; } = MetadataProposalPage.Empty;

        public MetadataDecisionResult Decision { get; set; } = new(MetadataDecisionStatus.NotFound);

        public MetadataBulkResult Bulk { get; set; } = new(MetadataBulkStatus.Previewed);

        public MetadataProposalFilter? Filter { get; private set; }

        public MetadataProposalPosition? After { get; private set; }

        public int Limit { get; private set; }

        public int Calls { get; private set; }

        public int Previews { get; private set; }

        public int Runs { get; private set; }

        public Task<MetadataProposalPage> ListAsync(ClaimsPrincipal caller, MetadataProposalFilter filter, MetadataProposalPosition? after, int limit, CancellationToken ct = default)
        {
            (Filter, After, Limit) = (filter, after, limit);
            return Task.FromResult(Page);
        }

        public Task<MetadataDecisionResult> DecideAsync(ClaimsPrincipal decider, string proposalId, bool approve, string? reason, SecurityPrincipalContext? callerContext = null, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(Decision);
        }

        public Task<MetadataBulkResult> PreviewAsync(ClaimsPrincipal decider, MetadataProposalFilter filter, bool approve, SecurityPrincipalContext? callerContext = null, CancellationToken ct = default)
        {
            Calls++;
            Previews++;
            return Task.FromResult(Bulk);
        }

        public Task<MetadataBulkResult> DecideManyAsync(ClaimsPrincipal decider, MetadataProposalFilter filter, bool approve, string selectionHash, string? reason, SecurityPrincipalContext? callerContext = null, CancellationToken ct = default)
        {
            Calls++;
            Runs++;
            return Task.FromResult(Bulk);
        }
    }
}
