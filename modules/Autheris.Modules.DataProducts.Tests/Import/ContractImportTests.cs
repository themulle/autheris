namespace Autheris.Modules.DataProducts.Tests.Import;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Endpoints;
using Autheris.Modules.DataProducts.Odcs;
using Autheris.Modules.DataProducts.Plan;
using Autheris.Modules.DataProducts.Tests.Plan;
using Autheris.Modules.DataProducts.Tests.Results;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;

public sealed class ContractImportTests
{
    private const string Sid = "S-1-5-21-7";

    [Fact]
    public async Task The_generated_contracts_plan_without_a_rejection_in_bounded_time()
    {
        var contracts = SyntheticContracts.All();
        contracts.Count.ShouldBe(128);
        var host = new Host(contracts.SelectMany(c => c.Tables));
        var started = Stopwatch.StartNew();
        var outcomes = new List<ContractImportOutcome>();
        foreach (var batch in contracts.Chunk(DataProductsModuleOptions.DefaultMaxDocumentsPerRequest))
        {
            var request = new ContractImportRequest([.. batch.Select(c => new ImportDocument(c.Id + ".odcs.yaml", c.Yaml))], "abcdef1", "contracts", null, DryRun: true);
            outcomes.Add(await host.Service.ImportAsync(request, host.User, new Sid(Sid)));
        }

        started.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(60));
        outcomes.SelectMany(o => o.Documents).ShouldAllBe(d => d.Rejection == null);
        outcomes.ShouldAllBe(o => o.IsApplicable);
        outcomes.Sum(o => o.Plan.Targets.Count).ShouldBe(contracts.Sum(c => c.Tables.Count));
        var items = outcomes.SelectMany(o => o.Plan.Items).ToList();
        items.ShouldNotContain(i => i.ReasonCode == PlanReasons.UnknownTable || i.ReasonCode == PlanReasons.RelationTargetNotAvailable || i.ReasonCode == PlanReasons.RelationNotSupported);
        items.Count(i => i.Field == PlanFields.TableRelation && i.Action == PlanAction.Propose).ShouldBe(contracts.Sum(c => c.Tables.Count));
        foreach (var field in new[] { "column.classification", "column.protectionClass", PlanFields.TableSearchTerms, PlanFields.TableGranularity, PlanFields.ColumnDescription })
        {
            items.ShouldContain(i => i.Field == field, field);
        }

        host.Contracts.Upserts.ShouldBe(0);
        host.Proposals.Added.ShouldBeEmpty();
        host.Audit.ShouldBeEmpty("a plan writes nothing itself");
    }

    [Fact]
    public void A_contract_of_the_maximum_size_with_two_thousand_tables_is_read_with_the_default_limits()
    {
        var options = new DataProductsModuleOptions { InformationalCustomProperties = ["acme_*"] };
        var yaml = SyntheticContracts.Build("full", "full", 0, options.MaxTablesPerDocument, 17).Yaml;
        yaml.Length.ShouldBeInRange(options.MaxDocumentBytes * 3 / 4, options.MaxDocumentBytes);

        OdcsReader.Read(yaml, DocumentReadOptions.From(options)).Contract.Schema.Count.ShouldBe(2000);
    }

    private static string Body(string yaml, string? planHash = null) =>
        JsonSerializer.Serialize(new { commit = "abcdef1", repository = "contracts", planHash, documents = new[] { new { path = "a/orders.odcs.yaml", content = yaml } } });

    private static string Small => SyntheticContracts.Build("small", "small", 0, 2, 5).Yaml;

    private static Host SmallHost() => new(SyntheticContracts.Build("small", "small", 0, 2, 5).Tables);

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_route_plans_by_default_and_applies_only_with_the_hash_of_the_plan()
    {
        var host = SmallHost();

        var plan = await host.PostAsync(Body(Small));
        plan.Status.ShouldBe(200);
        var hash = plan.Json.GetProperty("planHash").GetString()!;
        (plan.Json.GetProperty("dryRun").GetBoolean(), plan.Json.GetProperty("applicable").GetBoolean()).ShouldBe((true, true));
        plan.Audit.AdditionalDetails["dry_run"].ShouldBe(true);
        host.Contracts.Upserts.ShouldBe(0);

        foreach (var (body, reason) in new[] { (Body(Small), "PLAN_HASH_REQUIRED"), (Body(Small, new string('0', 64)), "PLAN_HASH_MISMATCH") })
        {
            var refused = await host.PostAsync(body, "?dryRun=false");
            (refused.Status, host.Request.LastCode).ShouldBe((422, "CONTRACT_IMPORT_REJECTED"));
            (refused.Audit.EventType, refused.Audit.Decision, refused.Audit.ReasonCode).ShouldBe((AuditEventTypes.ContractImportRejected, "DENY", reason));
            host.Contracts.Upserts.ShouldBe(0);
            host.Audit.ShouldBeEmpty();
        }

        var applied = await host.PostAsync(Body(Small, hash), "?dryRun=false");
        applied.Status.ShouldBe(200);
        applied.Json.GetProperty("contractsWritten").GetInt32().ShouldBe(2);
        applied.Json.GetProperty("proposalsStored").GetInt32().ShouldBe(host.Proposals.Added.Count);
        host.Proposals.Added.ShouldNotBeEmpty();
        host.Proposals.Runs.Single().CommitId.ShouldBe("abcdef1");
        host.Audit.Single().EventType.ShouldBe(AuditEventTypes.ContractImportApplied);
        host.Audit.Single().DetailsJson.ShouldNotContain("Entity");
    }

    [Fact]
    public async Task The_plan_lists_items_proposals_findings_and_what_is_not_applied()
    {
        var host = SmallHost();
        var yaml = Small.Replace("    businessName: Entity 0\n", "    businessName: Entity 0\n    authoritativeDefinitions:\n      - { url: https://example.org/entity, type: businessDefinition }\n", StringComparison.Ordinal);

        var json = (await host.PostAsync(Body(yaml))).Json;

        json.GetProperty("documents")[0].GetProperty("path").GetString().ShouldBe("a/orders.odcs.yaml");
        var finding = json.GetProperty("findings").EnumerateArray().Single();
        (finding.GetProperty("code").GetString(), finding.GetProperty("path").GetString()).ShouldBe(("LINK_NOT_STORED", "$.schema[0].authoritativeDefinitions"));
        var items = json.GetProperty("items").EnumerateArray().ToList();
        items.ShouldContain(i => i.GetProperty("action").GetString() == "APPLY" && i.GetProperty("field").GetString() == "contract.create");
        var control = items.First(i => i.GetProperty("field").GetString() == "column.classification");
        (control.GetProperty("action").GetString(), control.GetProperty("path").GetString()).ShouldBe(("NOT_APPLIED", "$.schema[0].properties[2]"));
        json.GetProperty("notApplied").EnumerateArray().ShouldAllBe(n => n.GetProperty("reason").GetString() == "WRITE_PATH_NOT_AVAILABLE" && n.GetProperty("count").GetInt32() > 0);
        json.GetProperty("proposals").EnumerateArray().Select(p => p.GetProperty("field").GetString()).ShouldContain("table.relation");
        json.GetProperty("rejections").GetArrayLength().ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stored_catalog_texts_are_not_shown_to_the_caller()
    {
        var host = SmallHost();

        var plan = await host.PostAsync(Body(Small));

        plan.Text.ShouldNotContain(Host.StoredText);
        plan.Json.GetProperty("proposals").EnumerateArray().ShouldContain(p => p.GetProperty("field").GetString() == "table.description" && p.GetProperty("reason").GetString() == "CHANGED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_refused_document_is_reported_with_its_path_and_the_allowed_values_and_blocks_the_apply()
    {
        var host = SmallHost();
        var yaml = Small.Replace("classification: FINANCIAL", "classification: restricted", StringComparison.Ordinal);

        var plan = (await host.PostAsync(Body(yaml))).Json;

        plan.GetProperty("applicable").GetBoolean().ShouldBeFalse();
        plan.GetProperty("planHash").ValueKind.ShouldBe(JsonValueKind.Null);
        var rejection = plan.GetProperty("rejections").EnumerateArray().Single();
        rejection.GetProperty("code").GetString().ShouldBe("UNKNOWN_CLASSIFICATION");
        rejection.GetProperty("documentPath").GetString().ShouldBe("a/orders.odcs.yaml");
        rejection.GetProperty("path").GetString().ShouldEndWith(".classification");
        rejection.GetProperty("allowedValues").EnumerateArray().Select(v => v.GetString()).ShouldContain("PII");
        (await host.PostAsync(Body(yaml, new string('0', 64)), "?dryRun=false")).Audit.ReasonCode.ShouldBe("REJECTED");
        host.Contracts.Upserts.ShouldBe(0);
    }

    [Theory]
    [InlineData("{not json", "")]
    [InlineData("""{"documents":[]}""", "")]
    [InlineData("""{"documents":[{"path":"a"}]}""", "")]
    [InlineData("""{"documents":[null]}""", "")]
    [InlineData("""{"documents":[{"content":"a: 1"}],"extra":1}""", "")]
    [InlineData("""{"commit":"not-a-commit","documents":[{"content":"a: 1"}]}""", "")]
    [InlineData("""{"documents":[{"path":"a\nb","content":"a: 1"}]}""", "")]
    [InlineData("""{"documents":[{"content":"a: 1"}]}""", "?dryRun=no")]
    [InlineData("""{"documents":[{"content":"a: 1"}]}""", "?dryRun=true&dryRun=false")]
    [Trait("Category", "Security")]
    public async Task An_invalid_request_is_a_400(string body, string query) => (await SmallHost().PostAsync(body, query)).Status.ShouldBe(400);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Too_many_documents_are_refused()
    {
        var body = JsonSerializer.Serialize(new { documents = Enumerable.Repeat(new { content = "a: 1" }, 51) });

        (await SmallHost().PostAsync(body)).Status.ShouldBe(400);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Only_the_synchronisation_identity_may_call_the_route()
    {
        var host = SmallHost();
        host.Roles = ["GovernanceAdmin"];

        (await host.PostAsync(Body(Small))).Status.ShouldBe(403);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Glossary_bindings_are_proposals_and_an_unknown_term_is_a_finding()
    {
        var host = SmallHost();
        const string marker = "    customProperties:\n      - { property: autheris_protectionClass";
        var at = Small.IndexOf(marker, StringComparison.Ordinal) + "    customProperties:\n".Length;
        var yaml = Small.Insert(at, "      - { property: autheris_terms, value: [entity, missing] }\n      - { property: autheris_tableRole, value: main }\n");
        host.Glossaries.Stored["g"] = new(new GlossaryDocument("g", "1", [new GlossaryConcept("entity", GlossaryTermStatus.Deprecated, new Dictionary<string, string> { ["en"] = "Entity" })]), 1);

        var plan = (await host.PostAsync(Body(yaml))).Json;

        plan.GetProperty("applicable").GetBoolean().ShouldBeTrue();
        var finding = plan.GetProperty("findings").EnumerateArray().Single(f => f.GetProperty("code").GetString() == "UNKNOWN_TERM");
        (finding.GetProperty("path").GetString(), finding.GetProperty("term").GetString()).ShouldBe(("$.schema[0]", "missing"));
        var proposals = plan.GetProperty("proposals").EnumerateArray().ToList();
        proposals.Single(p => p.GetProperty("field").GetString() == "table.terms").GetProperty("newValue").GetString().ShouldBe("[\"entity\",\"missing\"]");
        proposals.Single(p => p.GetProperty("field").GetString() == "table.tableRole").GetProperty("newValue").GetString().ShouldBe("main");

        host.Glossaries.Stored.Clear();
        (await host.PostAsync(Body(yaml))).Json.GetProperty("planHash").GetString().ShouldBe(plan.GetProperty("planHash").GetString(), "the glossary is not part of the plan");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Nothing_is_written_when_the_start_of_the_apply_cannot_be_audited()
    {
        var host = SmallHost();
        var hash = (await host.PostAsync(Body(Small))).Json.GetProperty("planHash").GetString();
        host.AuditFails = true;

        await Should.ThrowAsync<InvalidOperationException>(() => host.PostAsync(Body(Small, hash), "?dryRun=false"));

        host.Contracts.Upserts.ShouldBe(0);
        host.Proposals.Runs.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_plan_is_not_a_result_the_host_keeps_for_an_idempotency_key()
    {
        new ContractImportEndpoints.PlanResult(new { }).ShouldNotBeAssignableTo<IStatusCodeHttpResult>();
    }

    [Fact]
    public async Task The_state_reads_a_schema_in_pages_and_reports_a_name_of_two_tables_as_ambiguous()
    {
        var host = new Host([.. Enumerable.Range(0, 1200).Select(i => new SyntheticTable("s", $"t{i}", ["id"])), new SyntheticTable("s", "T7", ["id"])]);

        var result = await host.State.ResolveTablesAsync(null, "s", new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "t7", "t1100", "missing" }, default);

        result.Count.ShouldBe(2);
        result["t7"].Ambiguous.ShouldBeTrue();
        var table = result["t1100"].Table!;
        (table.ProtectionClass, table.Columns.Single().ProtectionClass, table.Texts.Description).ShouldBe(("INTERNAL", "INTERNAL", Host.StoredText));
        (await host.State.ResolveTablesAsync(null, new string('x', 300), new HashSet<string> { "t7" }, default)).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_name_of_several_data_sources_is_refused_until_the_server_is_mapped_to_one()
    {
        var contract = SyntheticContracts.Build("small", "small", 0, 2, 5);
        var host = new Host(contract.Tables, "warehouse", "archive");

        var refused = (await host.PostAsync(Body(contract.Yaml))).Json;
        refused.GetProperty("applicable").GetBoolean().ShouldBeFalse();
        var rejection = refused.GetProperty("rejections")[0];
        rejection.GetProperty("code").GetString().ShouldBe("AMBIGUOUS_TABLE");
        rejection.GetProperty("detail").GetString()!.ShouldContain("Gateway:DataProducts:ServerDataSources");

        host.ModuleOptions.ServerDataSources["main"] = "archive";
        var plan = (await host.PostAsync(Body(contract.Yaml))).Json;
        plan.GetProperty("applicable").GetBoolean().ShouldBeTrue();
        plan.GetProperty("items").EnumerateArray().ShouldAllBe(i => i.GetProperty("table").GetString()!.StartsWith("archive."));
    }

    /// <summary>The import with the real plan state over stubbed repositories.</summary>
    private sealed class Host
    {
        public const string StoredText = "Stored text of the catalog";

        private readonly List<TableMetadata> _tables;

        public Host(IEnumerable<SyntheticTable> tables, params string[] dataSources)
        {
            _tables = [.. (dataSources.Length == 0 ? ["warehouse"] : dataSources).SelectMany(source => tables.Select(t => new TableMetadata
            {
                Identifier = new TableIdentifier(source, t.Schema, t.Name),
                Table = new Table { SchemaName = t.Schema, TableName = t.Name, Description = StoredText },
                Columns = [.. t.Columns.Select(c => new TableColumn { Id = Guid.Empty, ColumnName = c })],
            }))];
            State = new CatalogContractPlanState(
                Stub.Of<ITableMetadataRepository>("QueryTablesAsync", a => Task.FromResult(Query((CatalogTableQuery)a[0]!))),
                Contracts,
                Stub.Of<IClassificationRepository>("none", _ => null),
                new Protections(),
                Stub.Of<ITableRelationRepository>("GetAllRelationsAsync", _ => Task.FromResult<IReadOnlyList<TableRelation>>([])));
            var options = Options.Create(ModuleOptions);
            Service = new ContractImportService(
                new ContractPlanBuilder(State),
                new ContractPlanApplier(Contracts, Proposals),
#pragma warning disable CA2012 // The proxy hands the value task to its one caller.
                Stub.Of<IDiscoveryService>("ResolveVisibleColumnsAsync", _ => ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>>(new Dictionary<TableIdentifier, IReadOnlySet<string>>())),
#pragma warning restore CA2012
                Stub.Of<IDataContractSnapshotProvider>("Invalidate", _ => null),
                Glossaries.Provider(),
                Stub.Of<IAuditWriter>("RecordRequiredAsync", a =>
                {
                    if (AuditFails)
                    {
                        throw new InvalidOperationException("audit unavailable");
                    }

                    Audit.Add((AuditLogEntry)a[0]!);
                    return Task.CompletedTask;
                }),
                options);
        }

        public DataProductsModuleOptions ModuleOptions { get; } = new() { Environment = "prod", InformationalCustomProperties = ["acme_*"] };

        public FakeContractStore Contracts { get; } = new();

        public FakeProposalStore Proposals { get; } = new();

        public Tests.Glossaries.FakeGlossaryStore Glossaries { get; } = new();

        public List<AuditLogEntry> Audit { get; } = [];

        public bool AuditFails { get; set; }

        public string[] Roles { get; set; } = ["DataProductSync"];

        public CatalogContractPlanState State { get; }

        public ContractImportService Service { get; }

        public FakeRequestContext Request { get; private set; } = new();

        public ClaimsPrincipal User { get; } = new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, Sid), new Claim("user_sid", Sid)], "TestAuth"));

        public async Task<(int Status, string Text, JsonElement Json, AuditContext Audit)> PostAsync(string body, string query = "")
        {
            Request = new FakeRequestContext
            {
                Context = new SecurityPrincipalContext { UserSid = new Sid(Sid), GroupSids = new HashSet<Sid>(), Roles = new HashSet<string>(Roles), AuthenticationScheme = "Bearer" },
            };
            var context = new DefaultHttpContext { User = User, RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
            context.Request.QueryString = new QueryString(query);
            context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            context.Response.Body = new MemoryStream();
            var audit = new AuditContext();
            context.Features.Set(audit);

            var result = await ContractImportEndpoints.ImportAsync(context, Service, Options.Create(ModuleOptions), Request, default);
            await result.ExecuteAsync(context);

            var text = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
            return (context.Response.StatusCode, text, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement, audit);
        }

        private CatalogTablePage Query(CatalogTableQuery query)
        {
            var all = _tables.Where(t => query.Schema is null || t.Identifier.Schema == query.Schema)
                .Where(t => query.DataSource is null || t.Identifier.Domain == query.DataSource)
                .Where(t => query.NamePrefix is null || t.Identifier.TableName.StartsWith(query.NamePrefix, StringComparison.OrdinalIgnoreCase)).ToList();
            var start = query.After is null ? 0 : int.Parse(query.After);
            var end = start + query.EffectiveLimit;
            return new CatalogTablePage([.. all.Skip(start).Take(query.EffectiveLimit)], end < all.Count ? end.ToString() : null);
        }
    }

    private sealed class Protections : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) => ValueTask.FromResult(new EffectiveProtection(
            new ContainerRef(ContainerKind.Domain, Guid.Empty), null, ProtectionClass.Internal, ProtectionClass.Internal, null, new Dictionary<string, ColumnProtection>(), CatalogVisibilityMode.OnRequest));
    }
}

/// <summary>Creates an implementation of a wide port that answers one method; every other call fails the test.</summary>
internal static class Stub
{
    public static T Of<T>(string method, Func<object?[], object?> answer)
        where T : class => Of<T>((method, answer));

    public static T Of<T>(params (string Method, Func<object?[], object?> Answer)[] answers)
        where T : class
    {
        var port = DispatchProxy.Create<T, StubProxy>();
        ((StubProxy)(object)port).Answers = answers.ToDictionary(a => a.Method, a => a.Answer);
        return port;
    }
}

public class StubProxy : DispatchProxy
{
    internal Dictionary<string, Func<object?[], object?>> Answers { get; set; } = [];

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
        Answers.TryGetValue(targetMethod!.Name, out var answer) ? answer(args ?? []) : throw new NotSupportedException(targetMethod.Name);
}
