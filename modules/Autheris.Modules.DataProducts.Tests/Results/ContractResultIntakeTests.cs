namespace Autheris.Modules.DataProducts.Tests.Results;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Endpoints;
using Autheris.Modules.DataProducts.Results;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;

public sealed class ContractResultIntakeTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static StoredContract Contract(int? maxAge = null) => new(
        "contract-orders", "acme.sales.orders", "acme", "sales", "orders", "1.0.0", DataContractStatus.Active, ContractEnforcement.Block,
        [new StoredAssertion("fresh", AssertionType.Freshness, null, null, AssertionSeverity.Critical)], "S-1", T0, T0, ResultMaxAgeMinutes: maxAge);

    private static (FakeContractStore Store, FakeTimeProvider Time, ContractResultIntake Intake) Create(int? maxAge = null)
    {
        var store = new FakeContractStore().With(Contract(maxAge));
        var time = new FakeTimeProvider(T0.AddHours(1));
        return (store, time, new ContractResultIntake(store, time));
    }

    private static ContractResultBatch Batch(string run = "run-1", string contract = "contract-orders", string assertion = "fresh", bool passed = true, DateTimeOffset? at = null, string source = "ci") =>
        new(source, run, [new ContractResultInput(contract, assertion, passed, passed ? null : "LATE", at ?? T0)]);

    [Fact]
    public async Task A_result_is_recorded_with_the_expiry_of_the_contract()
    {
        var (store, _, intake) = Create(maxAge: 90);

        var report = await intake.RecordAsync(Batch(), "S-1-5-21-CI", dryRun: false);

        report.Items.ShouldBe([ContractResultItemStatus.Applied]);
        var recorded = store.Recorded.Single();
        recorded.ExpiresAt.ShouldBe(T0.AddMinutes(90));
        recorded.ReportedBy.ShouldBe("S-1-5-21-CI");
    }

    [Fact]
    public async Task A_result_finds_its_rule_in_any_letter_case_and_is_recorded_under_the_stored_id()
    {
        var (store, _, intake) = Create();

        (await intake.RecordAsync(Batch(assertion: "FRESH"), "S-1", dryRun: false)).Items.ShouldBe([ContractResultItemStatus.Applied]);

        store.Recorded.Single().AssertionId.ShouldBe("fresh");
    }

    [Fact]
    public async Task The_default_expiry_applies_when_the_contract_names_none()
    {
        var (store, _, intake) = Create();

        await intake.RecordAsync(Batch(), "S-1", false);

        store.Recorded.Single().ExpiresAt.ShouldBe(T0 + DataContractKeys.DefaultResultMaxAge);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_replayed_run_is_recorded_once()
    {
        var (store, _, intake) = Create();

        var first = await intake.RecordAsync(Batch(), "S-1", false);
        var replay = await intake.RecordAsync(Batch(), "S-1", false);

        first.Items.ShouldBe([ContractResultItemStatus.Applied]);
        replay.Items.ShouldBe([ContractResultItemStatus.Duplicate]);
        store.Recorded.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task An_older_result_is_history_only()
    {
        var (store, _, intake) = Create();
        await intake.RecordAsync(Batch("run-2", at: T0.AddMinutes(30)), "S-1", false);

        var late = await intake.RecordAsync(Batch("run-1", passed: false, at: T0), "S-1", false);

        late.Items.ShouldBe([ContractResultItemStatus.HistoryOnly]);
        store.Recorded.Single().RunId.ShouldBe("run-2");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task An_unknown_contract_and_an_unknown_assertion_look_the_same()
    {
        var (store, _, intake) = Create();

        var report = await intake.RecordAsync(
            new ContractResultBatch("ci", "run-1", [new ContractResultInput("nope", "fresh", true, null, T0), new ContractResultInput("contract-orders", "nope", true, null, T0)]),
            "S-1",
            false);

        report.Items.ShouldBe([ContractResultItemStatus.UnknownTarget, ContractResultItemStatus.UnknownTarget]);
        store.Recorded.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_result_dated_in_the_future_refuses_the_whole_batch_before_any_write()
    {
        var (store, _, intake) = Create();
        var batch = new ContractResultBatch("ci", "run-1", [new ContractResultInput("contract-orders", "fresh", true, null, T0), new ContractResultInput("contract-orders", "fresh", true, null, T0.AddDays(2))]);

        var ex = await Should.ThrowAsync<ContractResultRejectedException>(() => intake.RecordAsync(batch, "S-1", false));

        ex.Code.ShouldBe("EVALUATED_AT_IN_FUTURE");
        ex.Index.ShouldBe(1);
        store.Recorded.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_small_clock_difference_is_tolerated()
    {
        var (_, time, intake) = Create();

        var report = await intake.RecordAsync(Batch(at: time.GetUtcNow().AddMinutes(4)), "S-1", false);

        report.Items.ShouldBe([ContractResultItemStatus.Applied]);
    }

    [Theory]
    [InlineData("", "run-1", "SOURCE_INVALID")]
    [InlineData("a b", "run-1", "SOURCE_INVALID")]
    [InlineData("ci", "", "RUN_ID_INVALID")]
    [InlineData("ci", "run\n1", "RUN_ID_INVALID")]
    [InlineData("ci", "-run", "RUN_ID_INVALID")]
    [Trait("Category", "Security")]
    public async Task Malformed_source_and_run_identifiers_are_refused(string source, string run, string code)
    {
        var (_, _, intake) = Create();

        var ex = await Should.ThrowAsync<ContractResultRejectedException>(() => intake.RecordAsync(new ContractResultBatch(source, run, Batch().Results), "S-1", false));

        ex.Code.ShouldBe(code);
    }

    [Fact]
    public async Task Empty_and_oversized_batches_and_bad_fields_are_refused()
    {
        var (_, _, intake) = Create();
        var one = Batch().Results[0];

        (await Should.ThrowAsync<ContractResultRejectedException>(() => intake.RecordAsync(new ContractResultBatch("ci", "r", []), "S-1", false))).Code.ShouldBe("RESULTS_EMPTY");
        (await Should.ThrowAsync<ContractResultRejectedException>(() => intake.RecordAsync(new ContractResultBatch("ci", "r", [.. Enumerable.Repeat(one, 1001)]), "S-1", false))).Code.ShouldBe("RESULTS_TOO_MANY");
        (await Should.ThrowAsync<ContractResultRejectedException>(() => intake.RecordAsync(new ContractResultBatch("ci", "r", [one with { ContractId = " " }]), "S-1", false))).Code.ShouldBe("TARGET_INVALID");
        (await Should.ThrowAsync<ContractResultRejectedException>(() => intake.RecordAsync(new ContractResultBatch("ci", "r", [one with { ReasonCode = "a\u0007" }]), "S-1", false))).Code.ShouldBe("REASON_INVALID");
        (await Should.ThrowAsync<ContractResultRejectedException>(() => intake.RecordAsync(new ContractResultBatch("ci", "r", [one with { ReasonCode = new string('x', 300) }]), "S-1", false))).Code.ShouldBe("REASON_INVALID");
    }

    [Fact]
    public async Task A_dry_run_writes_nothing()
    {
        var (store, _, intake) = Create();

        var report = await intake.RecordAsync(Batch(), "S-1", dryRun: true);

        report.DryRun.ShouldBeTrue();
        report.Items.ShouldBe([ContractResultItemStatus.Accepted]);
        store.Recorded.ShouldBeEmpty();
    }

    [Fact]
    public async Task The_retention_job_removes_history_older_than_ninety_days()
    {
        var store = new FakeContractStore().With(Contract());
        var time = new FakeTimeProvider(T0.AddDays(200));
        var intake = new ContractResultIntake(store, new FakeTimeProvider(T0));
        await intake.RecordAsync(Batch(), "S-1", false);
        var job = new ContractEvaluationRetentionJob(store, new Kpi.NoRuns(), NullLogger<ContractEvaluationRetentionJob>.Instance, time);

        await job.ExecuteAsync(null!, default);

        (await store.ListEvaluationsAsync("contract-orders", null, 10)).ShouldBeEmpty();
        ContractEvaluationRetentionJob.Retention.ShouldBe(TimeSpan.FromDays(90));
    }

    private static DefaultHttpContext Http(string body, string query = "", string? sid = "S-1-5-21-CI")
    {
        var claims = new List<Claim>();
        if (sid is not null)
        {
            claims.Add(new Claim(ClaimTypes.NameIdentifier, sid));
            claims.Add(new Claim("user_sid", sid));
        }

        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")) };
        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.ContentType = "application/json";
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<(int Status, string Body)> Run(IResult result, HttpContext ctx)
    {
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    private const string Good = """{"source":"ci","runId":"r1","results":[{"contractId":"contract-orders","assertionId":"fresh","passed":true,"evaluatedAt":"2026-12-01T08:00:00Z"}]}""";

    [Fact]
    public async Task The_route_records_and_reports_counts()
    {
        var (store, _, intake) = Create();
        var ctx = Http(Good);

        var (status, body) = await Run(await ContractResultEndpoints.RecordAsync(ctx, intake, new FakeRequestContext(), default), ctx);

        status.ShouldBe(200);
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("applied").GetInt32().ShouldBe(1);
        store.Recorded.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("""{"source":"ci","runId":"r1"}""")]
    [InlineData("""{"source":"ci","runId":"r1","results":[{"contractId":"c","assertionId":"a","evaluatedAt":"2026-12-01T08:00:00Z"}]}""")]
    [InlineData("""{"source":"ci","runId":"r1","results":[],"extra":1}""")]
    [Trait("Category", "Security")]
    public async Task A_malformed_body_is_a_400_and_writes_nothing(string json)
    {
        var (store, _, intake) = Create();
        var ctx = Http(json);

        var (status, _) = await Run(await ContractResultEndpoints.RecordAsync(ctx, intake, new FakeRequestContext(), default), ctx);

        status.ShouldBe(400);
        store.Recorded.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_route_refuses_a_caller_without_an_identity_and_an_invalid_dry_run_value()
    {
        var (store, _, intake) = Create();
        var anonymous = Http(Good, sid: null);
        var badFlag = Http(Good, "?dryRun=yes");

        (await Run(await ContractResultEndpoints.RecordAsync(anonymous, intake, new FakeRequestContext(), default), anonymous)).Status.ShouldBe(403);
        (await Run(await ContractResultEndpoints.RecordAsync(badFlag, intake, new FakeRequestContext(), default), badFlag)).Status.ShouldBe(400);
        store.Recorded.ShouldBeEmpty();
    }

    [Fact]
    public async Task The_route_dry_run_writes_nothing()
    {
        var (store, _, intake) = Create();
        var ctx = Http(Good, "?dryRun=true");

        var (status, body) = await Run(await ContractResultEndpoints.RecordAsync(ctx, intake, new FakeRequestContext(), default), ctx);

        status.ShouldBe(200);
        body.ShouldContain("\"accepted\":1");
        store.Recorded.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_evaluation_list_answers_404_for_an_unknown_contract_and_lists_history_for_a_known_one()
    {
        var (store, _, intake) = Create();
        await intake.RecordAsync(Batch(), "S-1", false);
        var ctx = Http(string.Empty);

        (await Run(await ContractResultEndpoints.ListAsync(ctx, "missing", null, null, store, new FakeRequestContext(), default), ctx)).Status.ShouldBe(404);
        var (status, body) = await Run(await ContractResultEndpoints.ListAsync(ctx, "contract-orders", null, 5, store, new FakeRequestContext(), default), Http(string.Empty));

        status.ShouldBe(200);
        body.ShouldContain("\"runId\":\"run-1\"");
        body.ShouldNotContain("S-1");
    }
}
