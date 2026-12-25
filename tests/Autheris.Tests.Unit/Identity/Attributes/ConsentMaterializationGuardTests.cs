#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Identity.Attributes;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;
using static CallerAttributeTestSupport;

/// <summary>GOV-12: the shared materialisation guard (A-10 across tenants, registry unavailable fails closed).</summary>
[Trait("Category", "Security")]
public sealed class ConsentMaterializationGuardTests
{
    private static readonly TableIdentifier Source = new("hr_db", "main", "person_attributes");

    private static CallerAttributeSnapshot SnapshotWithSource() => new(1,
    [
        Definition("dept", "attribute-table", CallerAttributeType.Text, CallerAttributeCardinality.List, 50, 60,
            ("dataSource", "hr_db"), ("schema", "main"), ("table", "person_attributes"), ("subjectKeyKind", "EntraObjectId"),
            ("subjectKeyColumn", "person_oid"), ("valueColumn", "cost_center"), ("tenantColumn", "tenant_id"))
    ], []);

    private static CallerAttributeConsentGuard Guard(Func<CallerAttributeSnapshot> snapshot, CallerAttributeOptions? options = null, TableMetadata? metadata = null)
    {
        var registry = Substitute.For<ICallerAttributeRegistry>();
        registry.GetAsync(Arg.Any<CancellationToken>()).Returns(_ => new ValueTask<CallerAttributeSnapshot>(snapshot()));
        var tables = Substitute.For<ITableMetadataRepository>();
        tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns(metadata);
        return new CallerAttributeConsentGuard(
            () => registry, () => tables, Microsoft.Extensions.Options.Options.Create(new GatewayOptions { CallerAttributes = options ?? Options(true) }));
    }

    [Fact]
    public async Task LiteralThatDoesNotFitItsColumn_Refused_WithAndWithoutCallerAttributes()
    {
        var metadata = new TableMetadata { Identifier = Source, Columns = [new TableColumn { ColumnName = "day", DataType = "date" }] };
        ConsentRowFilter Day(string json) => new() { ColumnName = "day", Operator = "GTE", ValueJson = json, ValueSource = "LITERAL" };

        foreach (var enabled in new[] { false, true })
        {
            var guard = Guard(() => CallerAttributeSnapshot.Empty, Options(enabled), metadata);

            await guard.EnsureMayMaterializeAsync(Source, [Day("\"2024-10-01\"")]);
            var refused = await Should.ThrowAsync<InvalidOperationException>(async () => await guard.EnsureMayMaterializeAsync(Source, [Day("\"yesterday\"")]));
            refused.Message.ShouldContain("day");
        }
    }

    /// <summary>A number excludes too few rows of a text column, so a deny consent with one is refused while the same allow consent is stored.</summary>
    [Fact]
    public async Task NumberForATextColumn_InADenyConsent_Refused()
    {
        var metadata = new TableMetadata { Identifier = Source, Columns = [new TableColumn { ColumnName = "code", DataType = "varchar" }] };
        Consent With(ConsentEffect effect) => new() { TableIdentifier = Source, Effect = effect, RowFilters = [new ConsentRowFilter { ColumnName = "code", Operator = "EQ", ValueJson = "5" }] };
        var guard = Guard(() => CallerAttributeSnapshot.Empty, Options(false), metadata);

        await guard.EnsureMayMaterializeAsync(With(ConsentEffect.Allow));
        (await Should.ThrowAsync<RowFilterValueException>(async () => await guard.EnsureMayMaterializeAsync(With(ConsentEffect.Deny)))).Column.ShouldBe("code");
    }

    [Fact]
    public async Task AttributeSourceOfOtherTenant_Refused()
    {
        // The definition belongs to tenant_a; the consent is requested in tenant_b on the same physical table.
        var guard = Guard(SnapshotWithSource);

        await Should.ThrowAsync<ConsentOnAttributeSourceException>(async () =>
            await guard.EnsureMayMaterializeAsync(Source, []));
    }

    [Fact]
    public async Task AttributeSourceOfSameTenant_Refused()
    {
        var guard = Guard(SnapshotWithSource);

        var ex = await Should.ThrowAsync<ConsentOnAttributeSourceException>(async () =>
            await guard.EnsureMayMaterializeAsync(Source, []));
        ex.Code.ShouldBe("CONSENT_ON_ATTRIBUTE_SOURCE");
    }

    [Fact]
    public async Task AllowListedSource_Allowed()
    {
        var guard = Guard(SnapshotWithSource, new CallerAttributeOptions { Enabled = true, AllowAttributeSourceInCatalog = ["main.person_attributes"] });

        await guard.EnsureMayMaterializeAsync(Source, []);
    }

    [Fact]
    public async Task OrdinaryTable_Allowed()
    {
        var guard = Guard(SnapshotWithSource);

        await guard.EnsureMayMaterializeAsync(new TableIdentifier("hr_db", "main", "orders"), []);
    }

    [Fact]
    public async Task RegistryUnavailable_Throws()
    {
        var guard = Guard(() => throw new InvalidOperationException("registry unavailable"));

        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await guard.EnsureMayMaterializeAsync(new TableIdentifier("hr_db", "main", "orders"), []));
    }
}
