namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Federation.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Federation;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Governed subgraph types (<c>Federation:TypeMappings</c>) are read like their catalog table: the access decision point decides every
/// leaf, no role is exempt, and anything undecidable never returns a clear value.
/// </summary>
[Trait("Category", "Security")]
public sealed class SubgraphResultAuthorizerSecurityTests
{
    private static readonly TableIdentifier CustomersTable = new("crm", "sales", "customers");

    private static TableMetadata CustomersMetadata(bool active = true) => new()
    {
        Identifier = CustomersTable,
        Table = new Table { IsActive = active },
        Columns =
        [
            new TableColumn { ColumnName = "id" },
            new TableColumn { ColumnName = "email" },
            new TableColumn { ColumnName = "phone_number" },
            new TableColumn { ColumnName = "segment" },
        ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        {
            ["phone_number"] = new() { RuleType = "MASK_PHONE" },
        },
    };

    private static GatewayOptions Options(Dictionary<string, string>? fields = null, bool resultMasking = true) => new()
    {
        Federation = new FederationOptions
        {
            Enabled = true,
            EnableResultMasking = resultMasking,
            DefaultMaskUnknownSensitiveScalars = false,
            TypeMappings = new Dictionary<string, FederatedTypeMapping>(StringComparer.Ordinal)
            {
                ["Customer"] = new() { Table = "crm.sales.customers", Fields = fields ?? new Dictionary<string, string>(StringComparer.Ordinal) },
            },
        },
    };

    private static ClaimsPrincipal User(string role = "Consumer") =>
        new(new ClaimsIdentity(
            [new Claim(ClaimTypes.Role, role), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1001")],
            "TestAuth"));

    private static async Task<(JsonElement Root, OperationResult Result)> ExecuteAsync(
        GatewayOptions options,
        FakeDecisionPoint pdp,
        string document,
        ClaimsPrincipal? principal = null,
        TableMetadata? metadata = null)
    {
        var services = new ServiceCollection();
        var maskingProvider = new TaggingMaskingProvider();
        services.AddSingleton<IColumnMaskingProvider>(maskingProvider);
        services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
        var masker = new SubgraphResultMasker(maskingProvider, Microsoft.Extensions.Options.Options.Create(options), NullLogger<SubgraphResultMasker>.Instance);
        services.AddSingleton<ISubgraphResultMasker>(masker);
        services.AddSingleton<ISubgraphResultAuthorizer>(new SubgraphResultAuthorizer(
            pdp,
            new FakeTables(metadata ?? CustomersMetadata()),
            masker,
            Microsoft.Extensions.Options.Options.Create(options),
            NullLogger<SubgraphResultAuthorizer>.Instance));

        var executor = await services.AddGraphQLServer()
            .AddQueryType<CustomerQuery>()
            .AddFusionResultMasking()
            .BuildRequestExecutorAsync();

        var request = OperationRequestBuilder.New()
            .SetDocument(document)
            .SetGlobalState(nameof(ClaimsPrincipal), principal ?? User())
            .Build();
        var executionResult = await executor.ExecuteAsync(request);
        var result = (OperationResult)executionResult;
        using var doc = JsonDocument.Parse(executionResult.ToJson());
        return (doc.RootElement.Clone(), result);
    }

    private static TableAccessDecision Allow(params (string Column, ColumnAccessLevel Level)[] columns) =>
        TableAccessDecision.Allowed(
            CustomersTable,
            columns.ToDictionary(static c => c.Column, static c => c.Level, StringComparer.OrdinalIgnoreCase));

    [Fact]
    public async Task Subgraph_result_denied_when_pdp_denies_table()
    {
        var pdp = new FakeDecisionPoint(_ => TableAccessDecision.Denied(CustomersTable, "no consent"));

        var (root, result) = await ExecuteAsync(Options(), pdp, "{ customer { email segment } }");

        var customer = root.GetProperty("data").GetProperty("customer");
        customer.GetProperty("email").ValueKind.ShouldBe(JsonValueKind.Null);
        customer.GetProperty("segment").ValueKind.ShouldBe(JsonValueKind.Null);
        result.Errors.ShouldNotBeNull();
        result.Errors!.ShouldContain(e => e.Code == SubgraphFieldMaskingTypeInterceptor.FederatedAccessDeniedCode);
        root.GetRawText().ShouldNotContain("alice@example.com");
        root.GetRawText().ShouldNotContain("gold");
    }

    [Fact]
    public async Task Subgraph_result_is_decided_by_the_decision_point_on_the_federation_transport()
    {
        using var probe = new Autheris.Tests.Common.Fakes.ClassReadProbe();
        var pdp = new FakeDecisionPoint(_ => Allow(("email", ColumnAccessLevel.Mask), ("segment", ColumnAccessLevel.Clear), ("id", ColumnAccessLevel.Clear))
            with { Grants = Autheris.Tests.Common.Fakes.ClassReadProbe.Mark });

        var (root, _) = await ExecuteAsync(Options(), pdp, "{ customer { id email segment } }");

        var customer = root.GetProperty("data").GetProperty("customer");
        customer.GetProperty("email").GetString().ShouldBe("[MASKED:REDACT]");
        customer.GetProperty("segment").GetString().ShouldBe("gold");
        customer.GetProperty("id").GetString().ShouldBe("c-1");
        probe.Counted.ShouldHaveSingleItem().ShouldStartWith($"{CustomersTable} CLASS:PUBLIC:NO_GROUP:REST=");
        pdp.Requests.ShouldNotBeEmpty();
        pdp.Requests.ShouldAllBe(r => r.Transport == AccessTransport.Federation && r.Operation == AccessOperation.Read && r.Object.Identifier == CustomersTable);
    }

    [Theory]
    [InlineData("GatewayAdmin")]
    [InlineData("GovernanceAdmin")]
    public async Task Admin_role_gets_the_decision_of_the_decision_point_only(string role)
    {
        var pdp = new FakeDecisionPoint(_ => Allow(("email", ColumnAccessLevel.Mask), ("segment", ColumnAccessLevel.Clear)));

        var (root, _) = await ExecuteAsync(Options(), pdp, "{ customer { email } }", User(role));

        root.GetProperty("data").GetProperty("customer").GetProperty("email").GetString().ShouldBe("[MASKED:REDACT]");
    }

    [Fact]
    public async Task Subgraph_field_with_alias_or_renamed_name_is_still_masked()
    {
        // 'contact' is the subgraph's name for the catalog column 'phone_number'; the alias 'reach' must not change the outcome either.
        var pdp = new FakeDecisionPoint(_ => Allow(("phone_number", ColumnAccessLevel.Mask), ("segment", ColumnAccessLevel.Clear)));
        var options = Options(new Dictionary<string, string>(StringComparer.Ordinal) { ["contact"] = "phone_number" });

        var (root, _) = await ExecuteAsync(options, pdp, "{ customer { reach: contact } }");

        root.GetProperty("data").GetProperty("customer").GetProperty("reach").GetString().ShouldBe("[MASKED:MASK_PHONE]");
    }

    /// <summary>The mask is the one of the decision, which knows the overrides of the deployment; the catalog entry knows the global rule only.</summary>
    [Fact]
    public async Task Masked_field_uses_the_masking_rule_of_the_decision()
    {
        var overridden = EffectiveColumnPolicy.Of(CustomersMetadata()) with { MaskingRules = new Dictionary<string, MaskingRule> { ["phone_number"] = new() { RuleType = "NULLIFY" } } };
        var pdp = new FakeDecisionPoint(_ => Allow(("phone_number", ColumnAccessLevel.Mask)) with { ColumnPolicy = overridden });
        var options = Options(new Dictionary<string, string>(StringComparer.Ordinal) { ["contact"] = "phone_number" });

        var (root, _) = await ExecuteAsync(options, pdp, "{ customer { contact } }");

        root.GetProperty("data").GetProperty("customer").GetProperty("contact").GetString().ShouldBe("[MASKED:NULLIFY]");
    }

    [Fact]
    public async Task Field_without_catalog_column_is_redacted_not_returned_clear()
    {
        var pdp = new FakeDecisionPoint(_ => TableAccessDecision.Allowed(CustomersTable, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));

        var (root, _) = await ExecuteAsync(Options(), pdp, "{ customer { notes } }");

        root.GetProperty("data").GetProperty("customer").GetProperty("notes").GetString().ShouldBe("[MASKED:REDACT]");
    }

    [Fact]
    public async Task Denied_column_resolves_to_null()
    {
        var pdp = new FakeDecisionPoint(_ => Allow(("email", ColumnAccessLevel.Deny), ("segment", ColumnAccessLevel.Clear)));

        var (root, _) = await ExecuteAsync(Options(), pdp, "{ customer { email segment } }");

        var customer = root.GetProperty("data").GetProperty("customer");
        customer.GetProperty("email").ValueKind.ShouldBe(JsonValueKind.Null);
        customer.GetProperty("segment").GetString().ShouldBe("gold");
        root.GetRawText().ShouldNotContain("alice@example.com");
    }

    [Fact]
    public async Task Row_level_restriction_denies_the_type_because_it_cannot_be_enforced_on_subgraph_rows()
    {
        var pdp = new FakeDecisionPoint(_ => TableAccessDecision.Allowed(
            CustomersTable,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["segment"] = ColumnAccessLevel.Clear },
            rowFilterSql: "segment = 'gold'"));

        var (root, result) = await ExecuteAsync(Options(), pdp, "{ customer { segment } }");

        root.GetRawText().ShouldNotContain("gold");
        result.Errors!.ShouldContain(e => e.Code == SubgraphFieldMaskingTypeInterceptor.FederatedAccessDeniedCode);
    }

    [Fact]
    public async Task Failed_decision_denies_the_type()
    {
        var pdp = new FakeDecisionPoint(_ => throw new InvalidOperationException("store down"));

        var (root, result) = await ExecuteAsync(Options(), pdp, "{ customer { segment } }");

        root.GetRawText().ShouldNotContain("gold");
        result.Errors!.ShouldContain(e => e.Code == SubgraphFieldMaskingTypeInterceptor.FederatedAccessDeniedCode);
    }

    [Fact]
    public async Task Unknown_or_inactive_table_denies_the_type()
    {
        var pdp = new FakeDecisionPoint(_ => Allow(("segment", ColumnAccessLevel.Clear)));

        var (root, result) = await ExecuteAsync(Options(), pdp, "{ customer { segment } }", metadata: CustomersMetadata(active: false));

        root.GetRawText().ShouldNotContain("gold");
        result.Errors!.ShouldContain(e => e.Code == SubgraphFieldMaskingTypeInterceptor.FederatedAccessDeniedCode);
        pdp.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Mapped_type_is_decided_even_when_result_masking_is_switched_off()
    {
        var pdp = new FakeDecisionPoint(_ => TableAccessDecision.Denied(CustomersTable, "no consent"));

        var (root, _) = await ExecuteAsync(Options(resultMasking: false), pdp, "{ customer { segment } }");

        root.GetRawText().ShouldNotContain("gold");
    }

    [Fact]
    public async Task One_decision_per_type_and_request()
    {
        var pdp = new FakeDecisionPoint(_ => Allow(("email", ColumnAccessLevel.Clear), ("segment", ColumnAccessLevel.Clear)));

        await ExecuteAsync(Options(), pdp, "{ customers { email segment } }");

        pdp.Requests.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Unauthenticated_caller_gets_no_value()
    {
        var pdp = new FakeDecisionPoint(_ => Allow(("segment", ColumnAccessLevel.Clear)));

        var (root, _) = await ExecuteAsync(Options(), pdp, "{ customer { segment } }", new ClaimsPrincipal(new ClaimsIdentity()));

        root.GetRawText().ShouldNotContain("gold");
    }

    [Theory]
    [InlineData("")]
    [InlineData("customers")]
    [InlineData("sales.customers")]
    [InlineData("a.b.c.d")]
    public void Table_mapping_must_be_a_three_part_identifier(string table) =>
        SubgraphResultAuthorizer.TryParseTable(table, out _).ShouldBeFalse();

    private sealed class FakeDecisionPoint(Func<AccessRequest, TableAccessDecision> decide) : IAccessDecisionPoint
    {
        public List<AccessRequest> Requests { get; } = [];

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            lock (Requests)
            {
                Requests.Add(request);
            }

            return ValueTask.FromResult(decide(request));
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(Autheris.Domain.Security.SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class FakeTables(TableMetadata metadata) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<TableMetadata?>(metadata.Identifier == table ? metadata : null);
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>([metadata]);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata table, CancellationToken ct = default) => Task.FromResult(table);
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes, IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class TaggingMaskingProvider : IColumnMaskingProvider
    {
        public object? MaskValue(string columnName, object? rawValue, MaskingRule rule) => $"[MASKED:{rule.RuleType}]";
    }

    public sealed class Customer
    {
        public string? Id { get; set; } = "c-1";
        public string? Email { get; set; } = "alice@example.com";
        public string? Contact { get; set; } = "+49 170 1234567";
        public string? Segment { get; set; } = "gold";
        public string? Notes { get; set; } = "internal note";
    }

    public sealed class CustomerQuery
    {
        public Customer? Customer => new();

        public Customer?[]? Customers => [new(), new()];
    }
}
