namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Types;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1675: owner-uploaded (and imported) sample rows are real rows of the whole table and cannot be filtered per caller, and the
/// uploaded row count and size describe the whole table. A row-restricted caller, or one whose row scope cannot be determined, gets
/// neither on the REST samples route, GraphQL <c>catalogSamples</c> or the REST and GraphQL catalog statistics. MCP <c>sample_rows</c>
/// reads through the governed (row-filtered) query path and does not serve uploaded samples.
/// </summary>
[Trait("Category", "Security")]
public sealed class DiscoverySampleRowsRowFilterTests
{
    private const string Canary = "CANARY_ROW_1675";
    private const long RowCount = 123_457;
    private const long SizeBytes = 987_654_321;

    public static TheoryData<string> RestrictedKinds() =>
        ["row-filter", "mandatory", "virtual", "parameters", "row-dependent", "row-dependent-level", "signatures", "transient", "vf-incomplete"];

    [Theory]
    [MemberData(nameof(RestrictedKinds))]
    public async Task Row_restricted_caller_gets_no_uploaded_samples_on_rest_and_graphql(string kind)
    {
        var (service, _, audit, table) = CreateChannels(req => Restrict(Allowed(req.Object.Identifier), kind), ArtifactProvenance.Upload);
        var user = DiscoveryTestBuilder.User("S-USER");

        var rest = await service.GetSamplesAsync(user, table.Identifier.ToString(), surface: DiscoverySurface.Rest);
        rest.Outcome.ShouldBe(DiscoveryArtifactOutcome.Ok);
        rest.ErrorCode.ShouldBeNull();
        rest.Payload!.Available.ShouldBeFalse();
        rest.Payload.Samples.ShouldBeEmpty();

        var gql = await new Query().GetCatalogSamplesAsync(
            "sales", "dbo", "orders", limit: null, service, new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = user } });
        gql.Available.ShouldBeFalse();
        gql.Samples.ShouldBeEmpty();

        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.MetadataSampleRead);
    }

    [Theory]
    [InlineData("transient")]
    [InlineData("vf-incomplete")]
    public async Task Undeterminable_row_state_withholds_samples(string kind)
    {
        var (service, _, _, table) = CreateChannels(req => Restrict(Allowed(req.Object.Identifier), kind), ArtifactProvenance.Upload);

        var res = await service.GetSamplesAsync(DiscoveryTestBuilder.User("S-USER"), table.Identifier.ToString());

        res.Payload!.Available.ShouldBeFalse();
        JsonSerializer.Serialize(res.Payload).ShouldNotContain(Canary, Case.Sensitive);
    }

    [Fact]
    public async Task Row_restricted_caller_gets_no_import_samples()
    {
        var (service, discovery, _, table) = CreateChannels(
            req => Allowed(req.Object.Identifier) with { CombinedRowFilterSql = "region = 'EU'" },
            ArtifactProvenance.Import);
        var user = DiscoveryTestBuilder.User("S-USER");

        var res = await service.GetSamplesAsync(user, table.Identifier.ToString());
        res.Payload!.Available.ShouldBeFalse();
        res.Payload.Samples.ShouldBeEmpty();

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user));
        obj!.SamplesAvailable.ShouldBeFalse();
    }

    [Theory]
    [MemberData(nameof(RestrictedKinds))]
    public async Task Row_restricted_caller_gets_no_row_count_or_size_on_rest_and_graphql(string kind)
    {
        var (_, discovery, _, table) = CreateChannels(req => Restrict(Allowed(req.Object.Identifier), kind), ArtifactProvenance.Upload);
        var user = DiscoveryTestBuilder.User("S-USER");

        var rest = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user));
        rest.ShouldNotBeNull();
        rest!.SamplesAvailable.ShouldBeFalse();
        if (rest.Statistics is { } restStats)
        {
            restStats.ApproxRowCount.ShouldBeNull();
            restStats.SizeBytes.ShouldBeNull();
        }

        var gql = Query.ToTableMetadataDto(rest);
        gql.Statistics?.ApproxRowCount.ShouldBeNull();
        gql.Statistics?.SizeBytes.ShouldBeNull();
        var json = JsonSerializer.Serialize(gql);
        json.ShouldNotContain(RowCount.ToString(System.Globalization.CultureInfo.InvariantCulture), Case.Sensitive);
        json.ShouldNotContain(SizeBytes.ToString(System.Globalization.CultureInfo.InvariantCulture), Case.Sensitive);
    }

    [Fact]
    public async Task Unrestricted_caller_keeps_samples_and_row_count()
    {
        var (service, discovery, audit, table) = CreateChannels(req => Allowed(req.Object.Identifier), ArtifactProvenance.Upload);
        var user = DiscoveryTestBuilder.User("S-USER");

        var res = await service.GetSamplesAsync(user, table.Identifier.ToString());
        res.Payload!.Available.ShouldBeTrue();
        res.Payload.Samples.Count.ShouldBe(2);
        res.Payload.Samples[0]["note"].ShouldBe(Canary);
        audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.MetadataSampleRead);

        var gql = await new Query().GetCatalogSamplesAsync(
            "sales", "dbo", "orders", limit: null, service, new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = user } });
        gql.Available.ShouldBeTrue();

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user));
        obj!.SamplesAvailable.ShouldBeTrue();
        obj.Statistics!.ApproxRowCount.ShouldBe(RowCount);
        obj.Statistics.SizeBytes.ShouldBe(SizeBytes);
        Query.ToTableMetadataDto(obj).Statistics!.ApproxRowCount.ShouldBe(RowCount);
    }

    [Theory]
    [InlineData(ArtifactProvenance.Upload)]
    [InlineData(ArtifactProvenance.Import)]
    public async Task Samples_read_by_the_protection_class_are_counted_and_named_in_the_audit_entry(ArtifactProvenance provenance)
    {
        using var probe = new ClassReadProbe();
        var (service, _, audit, table) = CreateChannels(static req => Allowed(req.Object.Identifier) with { Grants = ClassReadProbe.Mark }, provenance);

        (await service.GetSamplesAsync(DiscoveryTestBuilder.User("S-USER"), table.Identifier.ToString())).Payload!.Available.ShouldBeTrue();

        probe.Counted.ShouldBe([$"{table.Identifier} CLASS:PUBLIC:NO_GROUP:REST=1"]);
        audit.Entries.Single(e => e.EventType == AuditEventTypes.MetadataSampleRead).DetailsJson!
            .ShouldContain("""
                "grants":[{"grantId":"CLASS:PUBLIC:NO_GROUP","grantValidFrom":null,"grantValidUntil":null}]
                """.Trim());
    }

    private static TableAccessDecision Restrict(TableAccessDecision decision, string kind) => kind switch
    {
        "row-filter" => decision with { CombinedRowFilterSql = "region = 'EU'" },
        "mandatory" => decision with { MandatoryRowPredicateSql = "tenant_id = @t" },
        "virtual" => decision with { AppliedVirtualFilters = ["vf-region"] },
        "parameters" => decision with { RowFilterParameters = new Dictionary<string, object?> { ["p0"] = "EU" } },
        "row-dependent" => decision with { RowDependentColumns = new HashSet<string>(["note"], StringComparer.OrdinalIgnoreCase) },
        "row-dependent-level" => decision with
        {
            ColumnAccess = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["note"] = ColumnAccessLevel.RowDependent
            }
        },
        "signatures" => decision with
        {
            ColumnSignatures = [new GrantSignatureScope("sig-a", new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear })]
        },
        "transient" => decision with { IsTransientFailure = true },
        "vf-incomplete" => decision with { DeniedReasons = [TableAccessDecision.VirtualFilterEnforcementIncompleteCode] },
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null)
    };

    private static TableAccessDecision Allowed(TableIdentifier table) => new(
        table,
        IsAllowed: true,
        ColumnAccess: new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["note"] = ColumnAccessLevel.Clear
        },
        CombinedRowFilterSql: null,
        DeniedReasons: []);

    private static (DiscoveryArtifactService Service, DiscoveryService Discovery, FakeAuditWriter Audit, TableMetadata Table) CreateChannels(
        Func<AccessRequest, TableAccessDecision> decide,
        ArtifactProvenance provenance)
    {
        var tables = new FakeDiscoveryTableRepository();
        var table = DiscoveryTestBuilder.MakeTable(
            "sales", "orders", columns: [("id", false, false), ("note", false, false)]);
        tables.Tables.Add(table);

        var store = new FakeDiscoveryArtifactStore();
        store.ScopedArtifacts[(table.Table.Id, provenance)] = new DiscoveryArtifacts(
            table.Table.Id,
            SamplesJson: $$"""[{"id":1,"note":"{{Canary}}"},{"id":2,"note":"{{Canary}}_2"}]""",
            StatisticsJson: provenance == ArtifactProvenance.Import
                ? null
                : JsonSerializer.Serialize(new
                {
                    table = new { approxRowCount = RowCount, sizeBytes = SizeBytes },
                    columns = new Dictionary<string, object> { ["id"] = new { nullable = false, nullRatio = 0.0 } }
                }),
            ContentSha256: "sha",
            UploadedBy: "owner",
            UploadedAt: DateTimeOffset.UtcNow,
            Provenance: provenance);

        var pdp = new FakeAccessDecisionPoint(decide);
        var audit = new FakeAuditWriter();
        var service = new DiscoveryArtifactService(
            tables,
            store,
            new FakeDiscoveryOwnershipRepository(),
            audit,
            new GatewayRoleEvaluator(),
            Options.Create(new GatewayOptions { }),
            Options.Create(new CatalogDiscoveryOptions { Discovery = new CatalogDiscoverySettings { MaxSampleRows = 5 } }),
            decisionPoint: pdp);
        var discovery = DiscoveryTestBuilder.CreateService(tables: tables, pdp: pdp, artifacts: store);
        return (service, discovery, audit, table);
    }
}
