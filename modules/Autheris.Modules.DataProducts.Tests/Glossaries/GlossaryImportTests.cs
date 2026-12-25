namespace Autheris.Modules.DataProducts.Tests.Glossaries;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.DataProducts.Endpoints;
using Autheris.Modules.DataProducts.Glossaries;
using Autheris.Modules.DataProducts.Tests.Import;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;

public sealed class GlossaryImportTests
{
    private const string Caller = "S-1-5-21-7";
    private const string TwoTerms = "  - { id: order, prefLabel: { en: Order } }\n  - { id: item, prefLabel: { en: Item } }\n";
    private const string OneTerm = "  - { id: order, prefLabel: { en: Order } }\n";

    private static string Body(string concepts, string? planHash = null, string? id = null, string commit = "abcdef1") => JsonSerializer.Serialize(new
    {
        commit,
        repository = "glossaries",
        planHash,
        document = new { path = "glossary.yaml", content = GlossaryReaderTests.Head.Replace("Enterprise-Glossary", id ?? "enterprise", StringComparison.Ordinal) + concepts },
    });

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_route_plans_by_default_and_applies_only_with_the_hash_of_the_plan()
    {
        var host = new Host();

        var plan = await host.PostAsync(Body(TwoTerms));
        plan.Status.ShouldBe(200);
        (plan.Json.GetProperty("dryRun").GetBoolean(), plan.Json.GetProperty("applicable").GetBoolean(), plan.Json.GetProperty("counts").GetProperty("add").GetInt32()).ShouldBe((true, true, 2));
        plan.Audit.AdditionalDetails["dry_run"].ShouldBe(true);
        host.Store.Writes.ShouldBe(0);

        foreach (var (body, reason) in new[] { (Body(TwoTerms), "PLAN_HASH_REQUIRED"), (Body(TwoTerms, new string('0', 64)), "PLAN_HASH_MISMATCH") })
        {
            var refused = await host.PostAsync(body, "?dryRun=false");
            (refused.Status, host.Request.LastCode).ShouldBe((422, "GLOSSARY_IMPORT_REJECTED"));
            (refused.Audit.EventType, refused.Audit.Decision, refused.Audit.ReasonCode).ShouldBe((AuditEventTypes.GlossaryImportRejected, "DENY", reason));
        }

        host.Audit.ShouldBeEmpty();
        var hash = plan.Json.GetProperty("planHash").GetString();
        var applied = await host.PostAsync(Body(TwoTerms, hash), "?dryRun=false");
        (applied.Status, applied.Json.GetProperty("written").GetBoolean(), host.Store.Writes).ShouldBe((200, true, 1));
        host.Audit.Single().EventType.ShouldBe(AuditEventTypes.GlossaryImportApplied);
        host.Audit.Single().DetailsJson.ShouldNotContain("Order");

        var again = (await host.PostAsync(Body(TwoTerms))).Json.GetProperty("planHash").GetString();
        (await host.PostAsync(Body(TwoTerms, again), "?dryRun=false")).Json.GetProperty("written").GetBoolean().ShouldBeFalse("the same document writes nothing");
        host.Store.Writes.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Terms_that_disappear_are_listed_with_the_bound_tables_the_caller_may_discover()
    {
        var host = new Host { Tables = ["t1", "t2", "secret"], Discoverable = ["t1", "t2"] };
        await host.ApplyAsync(TwoTerms);
        var old = (await host.PostAsync(Body(TwoTerms))).Json.GetProperty("planHash").GetString();

        var plan = (await host.PostAsync(Body(OneTerm))).Json;

        var item = plan.GetProperty("items").EnumerateArray().Single();
        (item.GetProperty("term").GetString(), item.GetProperty("action").GetString(), item.GetProperty("affectedTables").GetInt32()).ShouldBe(("item", "REMOVE", 2));
        (await host.PostAsync(Body(OneTerm, old), "?dryRun=false")).Status.ShouldBe(422, "the hash of another plan does not remove a term");
        host.Discoverable = [];
        var hash = plan.GetProperty("planHash").GetString();
        (await host.PostAsync(Body(OneTerm, hash), "?dryRun=false")).Status.ShouldBe(200, "the number of tables is information and not part of the hash");
        host.Store.Stored["enterprise"].Document.Concepts.Select(c => c.Id).ShouldBe(["order"]);
    }

    [Fact]
    public async Task Deprecating_a_term_counts_its_tables_and_changing_a_label_does_not()
    {
        var host = new Host { Tables = ["t1"], Discoverable = ["t1"] };
        await host.ApplyAsync(TwoTerms);

        var plan = (await host.PostAsync(Body("  - { id: order, prefLabel: { en: Purchase order } }\n  - { id: item, status: deprecated, prefLabel: { en: Item } }\n"))).Json;

        plan.GetProperty("items").EnumerateArray().Select(i => (i.GetProperty("term").GetString(), i.GetProperty("action").GetString(), i.GetProperty("affectedTables").ToString()))
            .ShouldBe([("item", "CHANGE", "1"), ("order", "CHANGE", "")]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_term_of_another_glossary_is_refused_until_it_is_removed_there()
    {
        var host = new Host();
        await host.ApplyAsync(TwoTerms);

        var plan = (await host.PostAsync(Body(OneTerm, id: "sales"))).Json;
        plan.GetProperty("applicable").GetBoolean().ShouldBeFalse();
        plan.GetProperty("planHash").ValueKind.ShouldBe(JsonValueKind.Null);
        var rejection = plan.GetProperty("rejections").EnumerateArray().Single();
        (rejection.GetProperty("code").GetString(), rejection.GetProperty("term").GetString(), rejection.GetProperty("glossaryId").GetString()).ShouldBe(("TERM_IN_OTHER_GLOSSARY", "order", "enterprise"));
        (await host.PostAsync(Body(OneTerm, "x", "sales"), "?dryRun=false")).Status.ShouldBe(422);

        await host.ApplyAsync("  - { id: item, prefLabel: { en: Item } }\n");
        await host.ApplyAsync(OneTerm, "sales");
        host.Store.Stored.Keys.ShouldBe(["enterprise", "sales"], ignoreOrder: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Only_the_synchronisation_identity_imports_and_a_refused_document_writes_nothing()
    {
        var host = new Host { Roles = ["GovernanceAdmin"] };
        (await host.PostAsync(Body(TwoTerms))).Status.ShouldBe(403);
        host.Roles = ["DataProductSync"];

        (await host.PostAsync("{ \"document\": { \"content\": \"x\" }, \"other\": 1 }")).Status.ShouldBe(400);
        (await host.PostAsync(Body(TwoTerms, commit: "not a commit"))).Status.ShouldBe(400);
        (await host.PostAsync(Body(TwoTerms), "?dryRun=no")).Status.ShouldBe(400);
        var refused = (await host.PostAsync(Body(OneTerm + OneTerm))).Json;
        (refused.GetProperty("applicable").GetBoolean(), refused.GetProperty("rejections")[0].GetProperty("code").GetString()).ShouldBe((false, "DUPLICATE_TERM"));
        (await host.PostAsync(Body(OneTerm + OneTerm, "x"), "?dryRun=false")).Status.ShouldBe(422);
        host.Store.Writes.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Nothing_is_written_without_its_audit_entry_and_a_concurrent_change_is_a_conflict()
    {
        var host = new Host();
        var hash = (await host.PostAsync(Body(TwoTerms))).Json.GetProperty("planHash").GetString();
        host.AuditFails = true;
        await Should.ThrowAsync<InvalidOperationException>(() => host.PostAsync(Body(TwoTerms, hash), "?dryRun=false"));
        host.Store.Writes.ShouldBe(0);

        host.AuditFails = false;
        host.Store.Refuses = true;
        (await host.PostAsync(Body(TwoTerms, hash), "?dryRun=false")).Status.ShouldBe(409);
        host.Request.LastCode.ShouldBe("GLOSSARY_IMPORT_CONFLICT");
    }

    private sealed class Host
    {
        private readonly GlossaryProvider _provider;
        private readonly GlossaryImportService _service;

        public Host()
        {
            _provider = Store.Provider();
#pragma warning disable CA2012 // The proxies hand each value task to its one caller.
            _service = new GlossaryImportService(
                Store,
                _provider,
                Stub.Of<ICatalogSnapshotProvider>("GetSnapshotAsync", _ => _provider.AttachAsync(CatalogSnapshot.Create(new CatalogVersion(1, 1), [.. Tables.Select(Bound)], []))),
                Stub.Of<IDiscoveryService>("FilterDiscoverableAsync", a => ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(
                    ((IReadOnlyCollection<TableIdentifier>)a[0]!).Where(t => Discoverable.Contains(t.TableName)).ToHashSet())),
                Stub.Of<IAuditWriter>("RecordRequiredAsync", a =>
                {
                    if (AuditFails)
                    {
                        throw new InvalidOperationException("audit unavailable");
                    }

                    Audit.Add((AuditLogEntry)a[0]!);
                    return Task.CompletedTask;
                }),
                Options.Create(new DataProductsModuleOptions()));
#pragma warning restore CA2012
        }

        public FakeGlossaryStore Store { get; } = new();

        public string[] Tables { get; init; } = [];

        public string[] Discoverable { get; set; } = [];

        public string[] Roles { get; set; } = ["DataProductSync"];

        public bool AuditFails { get; set; }

        public List<AuditLogEntry> Audit { get; } = [];

        public FakeRequestContext Request { get; private set; } = new();

        public async Task ApplyAsync(string concepts, string? id = null)
        {
            var hash = (await PostAsync(Body(concepts, id: id))).Json.GetProperty("planHash").GetString();
            (await PostAsync(Body(concepts, hash, id), "?dryRun=false")).Status.ShouldBe(200);
        }

        public async Task<(int Status, JsonElement Json, AuditContext Audit)> PostAsync(string body, string query = "")
        {
            Request = new FakeRequestContext
            {
                Context = new SecurityPrincipalContext { UserSid = new Sid(Caller), GroupSids = new HashSet<Sid>(), Roles = new HashSet<string>(Roles), AuthenticationScheme = "Bearer" },
            };
            var context = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, Caller), new Claim("user_sid", Caller)], "TestAuth")),
                RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            };
            context.Request.QueryString = new QueryString(query);
            context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            context.Response.Body = new MemoryStream();
            var audit = new AuditContext();
            context.Features.Set(audit);

            var result = await GlossaryImportEndpoints.ImportAsync(context, _service, Options.Create(new DataProductsModuleOptions()), Request, default);
            await result.ExecuteAsync(context);

            var text = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
            return (context.Response.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement, audit);
        }

        // One column of every table is bound to the term "item".
        private static TableMetadata Bound(string name) => new()
        {
            Identifier = new TableIdentifier("warehouse", "s", name),
            Table = new Table { SchemaName = "s", TableName = name, IsActive = true },
            Columns = [new TableColumn { ColumnName = "id", Meta = new Dictionary<string, string> { ["autheris.terms"] = "[\"item\"]", [ReviewedCatalogTexts.MarkerKey] = "{\"Terms\":\"p1\"}" } }],
        };
    }
}
