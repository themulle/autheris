namespace Autheris.Tests.Unit.Policy.Protection;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>The class read report through its route handler: what it says about a table, who sees which table, and what one page costs.</summary>
[Trait("Category", "Security")]
public sealed class ProtectionClassReadReportTests
{
    private const string Caller = "S-1-5-21-REPORT-1";
    private const string Reader = "S-1-5-21-READER-7";
    private static readonly Guid Sales = Guid.Parse("7a4c1f0e-0000-0000-0000-000000000001");
    private static readonly string[] AllOpen = ["crm.public.hidden", "crm.public.orders", "crm.public.prices", "crm.public.stray"];

    private static ClaimsPrincipal Principal(string role) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, Caller), new Claim(ClaimTypes.Role, role)], "Bearer"));

    private static Fixture Catalog()
    {
        var fixture = new Fixture();
        fixture.Add("orders", ProtectionClass.Internal);
        fixture.Add("prices", ProtectionClass.Public);
        fixture.Add("hidden", ProtectionClass.Internal, hidden: true);
        fixture.Add("stray", ProtectionClass.Public, assigned: false);
        fixture.Add("salaries", ProtectionClass.Confidential);
        fixture.Add("contacts", ProtectionClass.Public, column: ProtectionClass.Confidential);
        return fixture;
    }

    private static string[] Names(JsonElement body) => [.. body.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("table").GetString()!)];

    private static JsonElement Item(JsonElement body, string name) =>
        body.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("table").GetString() == "crm.public." + name);

    private static string[] Points(JsonElement item) => [.. item.GetProperty("openPoints").EnumerateArray().Select(static p => p.GetString()!)];

    [Fact]
    public async Task Report_says_per_table_who_reads_by_the_class_and_what_a_grant_would_not_cover()
    {
        var fixture = Catalog();
        fixture.Read("orders", "CLASS:INTERNAL:EMPLOYEE_GROUP");
        fixture.Read("orders", "CLASS:INTERNAL:EMPLOYEE_GROUP", DataSourceTransportFlags.OData);
        fixture.Read("prices", "CLASS:PUBLIC:EMPLOYEE_GROUP");
        fixture.Read("prices", "CLASS:PUBLIC:NO_GROUP");
        fixture.Read("prices", "CLASS:PUBLIC:NO_GROUP");
        fixture.Read("orders", Guid.NewGuid().ToString("D"));

        var (status, body, text) = await fixture.GetAsync("GovernanceAdmin");

        status.ShouldBe(200);
        Names(body).ShouldBe(AllOpen);
        var orders = Item(body, "orders");
        orders.GetProperty("class").GetString().ShouldBe("INTERNAL");
        orders.GetProperty("containerName").GetString().ShouldBe("Sales");
        orders.GetProperty("ownerGroup").GetString().ShouldBe("S-1-5-21-OWNERS");
        orders.GetProperty("employeeGrantCoversCallersSeen").GetBoolean().ShouldBeTrue();
        var reader = orders.GetProperty("readers").EnumerateArray().ShouldHaveSingleItem();
        reader.GetProperty("caller").GetString().ShouldBe("EMPLOYEE_GROUP");
        reader.GetProperty("reads").GetInt64().ShouldBe(2);
        reader.GetProperty("channels").EnumerateArray().Select(static c => c.GetString()).ShouldBe(["ODATA", "REST"]);
        reader.GetProperty("lastRead").GetString().ShouldBe(DateTime.UtcNow.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture));

        Points(Item(body, "prices")).ShouldBe(["OTHER_CALLERS"]);
        Item(body, "prices").GetProperty("employeeGrantCoversCallersSeen").GetBoolean().ShouldBeFalse();
        Points(Item(body, "hidden")).ShouldBe(["HIDDEN_TABLE"]);
        Points(Item(body, "stray")).ShouldBe(["NO_CONTAINER"]);
        body.GetProperty("complete").GetBoolean().ShouldBeTrue();
        body.GetProperty("countsSince").GetString().ShouldBe(reader.GetProperty("lastRead").GetString());
        body.GetProperty("notCounted").EnumerateArray().Select(static c => c.GetString()).ShouldBe(["CATALOG_STATISTICS"]);
        body.GetProperty("totals").EnumerateArray().Select(static t => (t.GetProperty("caller").GetString(), t.GetProperty("reads").GetInt64()))
            .ShouldBe([("EMPLOYEE_GROUP", 3), ("NO_GROUP", 2)]);
        text.ShouldNotContain(Reader);
        text.ShouldNotContain("S-1-5-21-EMPLOYEES");
    }

    [Fact]
    public async Task Without_an_employee_group_no_table_is_covered()
    {
        var fixture = new Fixture { EmployeeGroups = [] };
        fixture.Add("orders", ProtectionClass.Internal);

        var (_, body, _) = await fixture.GetAsync("GovernanceAdmin");

        body.GetProperty("audience").GetProperty("employeeGroups").GetInt32().ShouldBe(0);
        Points(Item(body, "orders")).ShouldBe(["NO_EMPLOYEE_GROUP"]);
    }

    [Fact]
    public async Task Counts_begin_with_the_first_read_but_not_before_the_retention()
    {
        var fixture = new Fixture();
        (await fixture.GetAsync("GovernanceAdmin")).Body.GetProperty("countsSince").ValueKind.ShouldBe(JsonValueKind.Null);

        fixture.Store = new Counts(new UsageAggregator().Swap()) { FirstDay = new DateOnly(2020, 1, 1) };
        var since = (await fixture.GetAsync("GovernanceAdmin", days: 366)).Body.GetProperty("countsSince").GetString();
        since.ShouldBe(DateTime.UtcNow.AddDays(-30).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture));
    }

    [Theory]
    [InlineData("ClusterAdmin", 200)]
    [InlineData("GovernanceAdmin", 200)]
    [InlineData("SecurityAuditor", 200)]
    [InlineData("Consumer", 403)]
    [InlineData("SchemaPublisher", 403)]
    public async Task Only_administrators_and_auditors_read_it(string role, int expected) =>
        (await Catalog().GetAsync(role)).Status.ShouldBe(expected);

    [Theory]
    [InlineData("grants", null)]
    [InlineData("class-reads", 0)]
    [InlineData("class-reads", 367)]
    public async Task Unknown_section_and_period_are_refused(string section, int? days) =>
        (await Catalog().GetAsync("GovernanceAdmin", section: section, days: days)).Status.ShouldBe(400);

    [Fact]
    public async Task Auditor_gets_only_the_tables_the_catalog_shows_and_no_sign_of_the_others()
    {
        var fixture = Catalog();
        fixture.Read("hidden", "CLASS:INTERNAL:EMPLOYEE_GROUP");
        fixture.Read("orders", "CLASS:INTERNAL:EMPLOYEE_GROUP");
        foreach (var table in new[] { "orders", "hidden", "stray" })
        {
            await fixture.Consents.CreateConsentAsync(ProtectionClassReadsTests.Grant(on: new TableIdentifier("crm", "public", table), to: new Sid(Caller)));
        }

        var (_, body, text) = await fixture.GetAsync("SecurityAuditor");
        Names(body).ShouldBe(["crm.public.orders", "crm.public.stray"]);
        body.GetProperty("complete").GetBoolean().ShouldBeFalse();
        text.ShouldNotContain("public.hidden");
        text.ShouldNotContain("totals");
        text.ShouldNotContain("readsWithoutTable");

        // The cursor names the last table of the page, so it must be one the auditor sees.
        var auditor = new CatalogCaller(Principal("SecurityAuditor"), CatalogChannel.Rest);
        var first = await fixture.Report!.ReadAsync(auditor, 30, after: null, limit: 1);
        CatalogTableCursor.DecodeOrThrow(first.NextCursor).TableName.ShouldBe("orders");
        var second = await fixture.Report.ReadAsync(auditor, 30, first.NextCursor, limit: 1);
        second.Items.ShouldHaveSingleItem().Table.ShouldBe("crm.public.stray");
        second.NextCursor.ShouldBeNull();
    }

    [Fact]
    public async Task Page_costs_the_same_in_a_catalog_of_4000_tables()
    {
        var fixture = new Fixture();
        for (var i = 0; i < 4_000; i++)
        {
            fixture.Add($"t{i:D4}", i % 2 == 0 ? ProtectionClass.Internal : ProtectionClass.Confidential);
        }

        fixture.Read("t0002", "CLASS:INTERNAL:EMPLOYEE_GROUP");
        var (tables, pages, cursor) = (0, 0, (string?)null);
        do
        {
            var (_, body, _) = await fixture.GetAsync("GovernanceAdmin", "?limit=200" + (cursor is null ? null : "&cursor=" + cursor));
            tables += Names(body).Length;
            pages++;
            fixture.Protection.Resolved.ShouldBe(200 * pages);
            fixture.Store.Requested.ShouldBe(100);
            cursor = body.GetProperty("nextCursor").GetString();
        }
        while (cursor is not null);

        (pages, tables).ShouldBe((20, 2_000));
        fixture.Protection.Single.ShouldBe(0);
    }

    private sealed class Fixture
    {
        private readonly InMemoryTableMetadataRepository _tables = new();
        private readonly UsageAggregator _usage = new();

        public Protections Protection { get; } = new();
        public FakeConsentRepository Consents { get; } = new();
        public Counts Store { get; set; } = new(new UsageAggregator().Swap());
        public ProtectionClassReadReport? Report { get; private set; }
        public string[] EmployeeGroups { get; init; } = ["S-1-5-21-EMPLOYEES"];

        public void Add(string name, ProtectionClass tableClass, bool hidden = false, bool assigned = true, ProtectionClass? column = null)
        {
            var id = new TableIdentifier("crm", "public", name);
            _tables.Add(new TableMetadata
            {
                Identifier = id,
                Table = new Table { Id = Guid.NewGuid(), SourceName = "crm", SchemaName = "public", TableName = name, IsActive = true, DiscoveryHidden = hidden },
                Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
            });
            Protection.ByTable[id] = new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, assigned ? Sales : Guid.Empty), new Sid("S-1-5-21-OWNERS"), tableClass, tableClass, null,
                column is { } c ? new Dictionary<string, ColumnProtection> { ["id"] = new(c, null) } : [], CatalogVisibilityMode.OnRequest);
        }

        public void Read(string table, string mark, DataSourceTransportFlags transport = DataSourceTransportFlags.Rest) =>
            _usage.Record(
                new UsageIdentity(new Sid(Reader), new HashSet<Sid>()), transport, null, 1, 1, 200,
                [new UsageFact(new TableIdentifier("CRM", "public", table), "crm", UsageOutcome.Allow, 1, true, 0, [new GrantRef(mark, null, null)], default)]);

        public async Task<(int Status, JsonElement Body, string Text)> GetAsync(string role, string query = "", string section = "class-reads", int? days = null)
        {
            Store = new Counts(_usage.Swap(), Store);
            var policy = AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions { Internal = new InternalAccessPolicySettings { EmployeeGroupSids = [.. EmployeeGroups] } });
            Report = new ProtectionClassReadReport(
                _tables, CatalogVisibilityTestFactory.Create(_tables, Consents), Protection, DispatchProxy.Create<IGovernanceDomainRepository, SalesDomain>(),
                new ProtectionClassReadsTests.FixedPolicy(policy), Store,
                Microsoft.Extensions.Options.Options.Create(new UsageAccountingOptions { RetentionDays = 30 }), TimeProvider.System);
            var principal = Principal(role);
            var context = new DefaultHttpContext
            {
                User = principal,
                RequestServices = new ServiceCollection().AddLogging().AddSingleton<IListCursorCodec>(Autheris.Tests.Unit.GraphQL.ConsentRequestPagesGraphQlTests.Codec).BuildServiceProvider()
            };
            context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal);
            context.Request.QueryString = new QueryString(query);
            context.Response.Body = new MemoryStream();
            var result = await AuthzMigrationReportEndpoints.GetSectionAsync(context, Report, section, days, CancellationToken.None);
            await result.ExecuteAsync(context);
            var text = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
            return (context.Response.StatusCode, JsonDocument.Parse(text).RootElement, text);
        }
    }

#pragma warning disable CA1852 // DispatchProxy needs a non-sealed proxy type
    private class SalesDomain : DispatchProxy
#pragma warning restore CA1852
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod!.Name == nameof(IGovernanceDomainRepository.ListAsync)
                ? Task.FromResult<IReadOnlyList<GovernanceDomain>>(
                    [new GovernanceDomain(Sales, "Sales", null, null, null, ProtectionClass.Internal, CatalogVisibilityMode.OnRequest, false, 1, default, default)])
                : throw new NotSupportedException(targetMethod.Name);
    }

    private sealed class Protections : IProtectionSnapshotProvider
    {
        public Dictionary<TableIdentifier, EffectiveProtection> ByTable { get; } = [];
        public int Resolved { get; private set; }
        public int Single { get; private set; }

        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default)
        {
            Single++;
            return ValueTask.FromResult(ByTable[table]);
        }

        public ValueTask<IReadOnlyDictionary<TableIdentifier, EffectiveProtection>> ResolveManyAsync(IReadOnlyList<TableMetadata> tables, CancellationToken ct = default)
        {
            Resolved += tables.Count;
            return ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, EffectiveProtection>>(tables.ToDictionary(static t => t.Identifier, t => ByTable[t.Identifier]));
        }
    }

    /// <summary>Answers from the series the usage accounting would store.</summary>
    private sealed class Counts(UsageGenerationSnapshot usage, Counts? before = null) : IClassReadStore
    {
        private IEnumerable<ClassReadCount> Rows => usage.GrantSeries.Select(static s => new ClassReadCount(s.Key.TableId, s.Key.GrantId, s.Value.Accesses, s.Key.DayUtc)).Concat(before?.Rows ?? []);

        public int Requested { get; private set; }

        public DateOnly? FirstDay { get; init; }

        public Task<DateOnly?> GetFirstDayAsync(CancellationToken ct = default) =>
            Task.FromResult(before?.FirstDay ?? FirstDay ?? (Rows.Any() ? Rows.Min(static r => r.LastDay) : (DateOnly?)null));

        public Task<IReadOnlyList<ClassReadCount>> GetByTableAsync(IReadOnlyCollection<string> tableIds, DateOnly fromUtc, CancellationToken ct = default)
        {
            Requested = Math.Max(Requested, tableIds.Count);
            return Task.FromResult<IReadOnlyList<ClassReadCount>>([.. Rows.Where(r => tableIds.Contains(r.TableId, StringComparer.OrdinalIgnoreCase))]);
        }

        public Task<IReadOnlyList<ClassReadCount>> GetTotalsAsync(DateOnly fromUtc, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ClassReadCount>>([.. Rows.Select(static r => r with { TableId = string.Empty })]);
    }
}
