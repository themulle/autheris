namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Security;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The import sample preview of a caller with a restricted scope leaves out every column the decision protects, including a column that is
/// classified only in the local scope; a caller whose decision carries no column facts gets no column.
/// </summary>
[Trait("Category", "Security")]
public sealed class DiscoveryImportSamplesLocalClassificationTests
{
    private const string Canary = "CANARY_LOCAL_CLASS";

    private static EffectiveColumnPolicy PolicyWithLocalClass() => new(
        new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
        {
            ["note"] = [new ColumnClassification { Code = "PII_SPECIAL", Scope = "local", TableColumnId = "c1", Source = "test", AssignedBy = "test", AssignedAt = DateTimeOffset.UtcNow }]
        },
        new Dictionary<string, IReadOnlyList<ColumnMaskOverride>>(),
        new Dictionary<string, MaskingRule>());

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Restricted_caller_does_not_receive_a_locally_classified_column(bool withPolicy)
    {
        var tables = new FakeDiscoveryTableRepository();
        var table = DiscoveryTestBuilder.MakeTable("sales", "orders", columns: [("id", false, false), ("note", false, false)]);
        tables.Tables.Add(table);
        var store = new FakeDiscoveryArtifactStore();
        store.ScopedArtifacts[(table.Table.Id, ArtifactProvenance.Import)] = new DiscoveryArtifacts(
            table.Table.Id, SamplesJson: $$"""[{"id":1,"note":"{{Canary}}"}]""", StatisticsJson: null, ContentSha256: "sha",
            UploadedBy: "importer", UploadedAt: DateTimeOffset.UtcNow, Provenance: ArtifactProvenance.Import);
        var pdp = new FakeAccessDecisionPoint(req => TableAccessDecision.Denied(req.Object.Identifier, "No consent.") with
        {
            ColumnPolicy = withPolicy ? PolicyWithLocalClass() : null
        });
        var consents = new FakeDiscoveryConsentRepository();
        consents.TablePages.Add([new Consent
        {
            TableIdentifier = table.Identifier,
            GranteeSid = new Autheris.Domain.Common.Sid("S-OTHER"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1)
        }]);
        var service = new DiscoveryArtifactService(
            tables, store, new FakeDiscoveryOwnershipRepository(), new FakeAuditWriter(), new GatewayRoleEvaluator(),
            Options.Create(new GatewayOptions()),
            Options.Create(new CatalogDiscoveryOptions { Discovery = new CatalogDiscoverySettings { MaxSampleRows = 5 } }),
            decisionPoint: pdp,
            rowRestrictionProbe: new TableRowRestrictionProbe(new EmptySnapshots(), consents));

        var res = await service.GetSamplesAsync(DiscoveryTestBuilder.User("S-USER", scopes: "Agent.Read"), table.Identifier.ToString());

        res.Payload!.Samples.ShouldAllBe(row => !row.ContainsKey("note"));
        System.Text.Json.JsonSerializer.Serialize(res.Payload).ShouldNotContain(Canary);
    }

    private sealed class EmptySnapshots : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(System.Threading.CancellationToken ct = default) => ValueTask.FromResult(VirtualFilterSnapshot.Empty);

        public void Invalidate()
        {
        }
    }
}
