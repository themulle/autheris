namespace Autheris.Tests.Unit.Identity.Attributes;

using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Identity.Attributes;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using NSubstitute;
using Shouldly;
using Xunit;
using static CallerAttributeTestSupport;

/// <summary>Saving a definition reports the consents that already exist on its source table.</summary>
[Trait("Category", "Security")]
public sealed class AttributeSourceConsentReportTests
{
    private static CallerAttributeDefinition TableDefinition(string schema = "main") =>
        Definition("dept", "attribute-table", CallerAttributeType.Text, CallerAttributeCardinality.List, 50, 60,
            ("dataSource", "hr_db"), ("schema", schema), ("table", "person_attributes"), ("subjectKeyKind", "EntraObjectId"),
            ("subjectKeyColumn", "person_oid"), ("valueColumn", "cost_center"));

    private static IConsentRepository ConsentsOnTable(int count)
    {
        var consents = Substitute.For<IConsentRepository>();
        var items = new System.Collections.Generic.List<Consent>();
        for (var i = 0; i < count; i++)
        {
            items.Add(new Consent());
        }

        consents.GetConsentPageAsync(Arg.Any<ConsentPageQuery>(), Arg.Any<System.Threading.CancellationToken>())
            .Returns(_ => Task.FromResult(new ConsentPage(items, null)));
        return consents;
    }

    [Fact]
    public async Task Existing_consents_on_the_source_table_are_reported()
    {
        var report = await AttributeSourceConsentReport.BuildAsync(TableDefinition(), new CallerAttributeOptions { Enabled = true }, ConsentsOnTable(2));

        report.ActiveConsents.ShouldBe(2);
    }

    [Fact]
    public async Task A_table_listed_as_allowed_attribute_source_reports_nothing()
    {
        var options = new CallerAttributeOptions { Enabled = true, AllowAttributeSourceInCatalog = ["main.person_attributes"] };

        (await AttributeSourceConsentReport.BuildAsync(TableDefinition(), options, ConsentsOnTable(2))).ActiveConsents.ShouldBe(0);
    }

    [Fact]
    public async Task A_definition_of_another_provider_reports_nothing()
    {
        var report = await AttributeSourceConsentReport.BuildAsync(ClaimsDefinition(), new CallerAttributeOptions { Enabled = true }, ConsentsOnTable(2));

        report.ActiveConsents.ShouldBe(0);
    }
}
