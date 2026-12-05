namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class OriginVisibilityTests
{
    private static readonly TableIdentifier BaseA = new("erp", "dbo", "orders");
    private static readonly TableIdentifier BaseB = new("hr", "dbo", "salaries");

    [Fact]
    [Trait("Category", "Security")]
    public async Task FilterVisibleAsync_ProbeThrows_ReturnsEmptySet()
    {
        var visibility = OriginVisibility.FromProbe((_, _) => throw new InvalidOperationException("boom"));

        var result = await visibility.FilterVisibleAsync([BaseA], CancellationToken.None);

        result.ShouldBeEmpty();
    }

    [Fact]
    public async Task FilterVisibleAsync_ProbeCancelled_Propagates()
    {
        var visibility = OriginVisibility.FromProbe((_, _) => throw new OperationCanceledException());

        await Should.ThrowAsync<OperationCanceledException>(async () =>
            await visibility.FilterVisibleAsync([BaseA], CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FilterVisibleAsync_ProbeReturnsExtraIds_IntersectsWithCandidates()
    {
        var visibility = OriginVisibility.FromProbe((_, _) =>
            ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier> { BaseA, BaseB }));

        var result = await visibility.FilterVisibleAsync([BaseA], CancellationToken.None);

        result.ShouldBe([BaseA]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FilterVisibleAsync_EmptyCandidates_DoesNotInvokeProbe()
    {
        var calls = 0;
        var visibility = OriginVisibility.FromProbe((_, _) =>
        {
            calls++;
            return ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier> { BaseA });
        });

        var result = await visibility.FilterVisibleAsync([], CancellationToken.None);

        result.ShouldBeEmpty();
        calls.ShouldBe(0);
    }

    [Fact]
    public async Task FilterVisibleAsync_None_NothingVisible()
    {
        var result = await OriginVisibility.None.FilterVisibleAsync([BaseA], CancellationToken.None);

        result.ShouldBeEmpty();
    }

    [Fact]
    public async Task FilterVisibleAsync_FromTables_ReturnsOnlyListedTables()
    {
        var visibility = OriginVisibility.FromTables([DiscoveryTestBuilder.MakeTable("erp", "orders")]);

        var result = await visibility.FilterVisibleAsync([BaseA, BaseB], CancellationToken.None);

        result.ShouldBe([BaseA]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Redact_ViewWithOneHiddenOneVisibleBase_KeepsVisibleOnlyWithoutCount()
    {
        var productId = new TableIdentifier("product", "tenant_a", "v");
        var resolved = new ResolvedProductOrigin(
            Origin: null,
            Origins: [new DiscoveryObjectOrigin("hr", "dbo", "salaries"), new DiscoveryObjectOrigin("erp", "dbo", "orders")],
            ReferencedTables: null,
            Product: null,
            FacetBucket: ("hr", "dbo"));

        var redacted = OriginRedaction.Redact(productId, resolved, new HashSet<TableIdentifier> { BaseA });

        redacted.Origins.ShouldNotBeNull().ShouldBe([new DiscoveryObjectOrigin("erp", "dbo", "orders")]);
        redacted.Origin.ShouldBe(new DiscoveryObjectOrigin("erp", "dbo", "orders"));
        redacted.FacetBucket.ShouldBe(("erp", "dbo"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Redact_AllBasesHidden_FacetBucketFallsBackToProductDomainSchema()
    {
        var productId = new TableIdentifier("product", "tenant_a", "v");
        var resolved = new ResolvedProductOrigin(
            Origin: new DiscoveryObjectOrigin("hr", "dbo", "salaries"),
            Origins: [new DiscoveryObjectOrigin("hr", "dbo", "salaries")],
            ReferencedTables: null,
            Product: null,
            FacetBucket: ("hr", "dbo"));

        var redacted = OriginRedaction.Redact(productId, resolved, new HashSet<TableIdentifier>());

        redacted.Origin.ShouldBeNull();
        redacted.Origins.ShouldBeNull();
        redacted.ReferencedTables.ShouldBeNull();
        redacted.FacetBucket.ShouldBe(("product", "tenant_a"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void BuildReferencedTables_HiddenOrUnresolvableKey_IsDropped()
    {
        var def = new ProcedureDefinition(
            Name: "p",
            Summary: "s",
            ProcedureName: "dbo.usp_p",
            Mode: ProcedureMode.Read,
            DataSource: "erp",
            Parameters: [],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: null,
            ClearedResultColumns: [],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: [])
        {
            ReferencedTables = ["erp.dbo.orders", "hr.dbo.salaries", "a.b.c.d.e"]
        };

        var kept = ProcedureProductMetadataResolver.BuildReferencedTables(def, new HashSet<TableIdentifier> { BaseA });

        kept.ShouldBe(["erp.dbo.orders"]);
        ProcedureProductMetadataResolver.BuildReferencedTables(def, new HashSet<TableIdentifier>()).ShouldBeNull();
    }
}
