namespace Autheris.Tests.Unit.Governance.Classification;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Types;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog.Discovery;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class MaskedCatalogTextTests
{
    /// <summary>
    /// #1775: get_golden_queries drops the same examples as describe_dataset for a restricted scope: with
    /// HideMaskedColumnCatalogTextForRestrictedScopes an example whose title and description explain the masked column is not returned.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GoldenQueries_RestrictedScopeHiddenColumn_DropsTheExample(bool hideOptionEnabled)
    {
        var table = BuildTable(Guid.NewGuid(), Guid.NewGuid());
        var consents = new[] { BuildAllowConsent() };
        var (policy, _) = await CreatePolicyAsync(consents, CatalogTextVisibility.Visible, unmask: true);
        var pdp = new FakeAccessDecisionPoint(req =>
            policy.DecideAsync(
                new TableAccessQuery(UserSid, Tenant, new HashSet<Sid>(), new HashSet<string>(), req.Object, Claims: req.Subject.Principal?.Claims ?? []),
                CancellationToken.None).GetAwaiter().GetResult());

        var opts = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options(), Mcp = new McpOptions { Enabled = true } });
        var golden = new GoldenQueryService(opts, NullLogger<GoldenQueryService>.Instance);
        golden.RegisterGoldenQuery(new GoldenQuery("q-ssn", "crm", "customers", "Lookup SSN", "Selects SSN", "SELECT id, ssn FROM crm.dbo.customers", null, [], FixedNow));
        golden.RegisterGoldenQuery(new GoldenQuery("q-safe", "crm", "customers", "List IDs", "Selects ID only", "SELECT id FROM crm.dbo.customers", null, [], FixedNow));

        var guardrail = new AiDataGuardrailService(
            new McpToolRegistry(),
            opts,
            NullLogger<AiDataGuardrailService>.Instance,
            new FakeMcpAuditRepo(),
            decisionPoint: pdp,
            tableMetadataRepository: new FakeDiscoveryTableRepository { Tables = { table } },
            goldenQueryService: golden,
            consentRepository: new TestInMemoryConsentRepository(consents, filterWindow: false),
            discoveryOptions: Options.Create(new CatalogDiscoveryOptions
            {
                Discovery = new CatalogDiscoverySettings { HideMaskedColumnCatalogTextForRestrictedScopes = hideOptionEnabled }
            }));
        McpSessionContext Session(string? scope) => new(
            "s-1775", "agent", Tenant.Value, FixedNow, FixedNow, UserSid: UserSid.Value,
            AdditionalClaims: scope is null ? null : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["scp"] = scope });

        var restricted = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("get_golden_queries", "{}"), Session("Agent.Read"));
        var unrestricted = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest("get_golden_queries", "{}"), Session(null));

        restricted.IsSuccess.ShouldBeTrue(restricted.ErrorMessage);
        restricted.ContentJson.ShouldContain("List IDs");
        if (hideOptionEnabled)
        {
            restricted.ContentJson.ShouldNotContain("Lookup SSN");
        }
        else
        {
            restricted.ContentJson.ShouldContain("Lookup SSN");
        }

        unrestricted.ContentJson.ShouldContain("Lookup SSN");
    }
}
