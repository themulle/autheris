namespace Autheris.Tests.Unit.Policy.RowScopes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy.Services;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Governance;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

[Trait("Category", "Security")]
public sealed class WriteRuleRowFilterTests
{
    private static readonly Sid UserSid = new("S-1-5-21-USER-1");
    private static readonly Sid GroupSid = new("S-1-5-21-GROUP-1");
    private static readonly TableIdentifier OrdersId = new("prod", "sales", "orders");

    private static TableMetadata OrdersTable(DatabaseDialect dialect = DatabaseDialect.PostgreSql, bool includeRegion = true, bool includeOrg = true)
    {
        var cols = new List<TableColumn>
        {
            new() { ColumnName = "id", DataType = "bigint" },
            new() { ColumnName = "client_id", DataType = "integer" },
            new() { ColumnName = "tenant_code", DataType = "varchar" },
            new() { ColumnName = "amount", DataType = "decimal" }
        };
        if (includeRegion)
        {
            cols.Add(new TableColumn { ColumnName = "region", DataType = "varchar" });
        }
        if (includeOrg)
        {
            cols.Add(new TableColumn { ColumnName = "org_id", DataType = "integer" });
        }

        return new TableMetadata
        {
            Identifier = OrdersId,
            Table = new Table
            {
                SourceName = OrdersId.Domain,
                SchemaName = OrdersId.Schema,
                TableName = OrdersId.TableName,
                SourceType = dialect.ToString(),
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns = cols
        };
    }

    private static VirtualFilter LiveParamPolicy(string name, string paramName, int maxValues = 10, string keyCol = "client.client_id") => new()
    {
        Name = name,
        Source = "prod",
        EvaluationMode = RowPolicyEvaluationMode.Live,
        KeyColumns = [keyCol],
        Parameters = [new RowPolicyParameter(paramName, RowPolicyParameterType.String, IsList: true, MaxValues: maxValues)],
        Structured = new StructuredFilterDefinition
        {
            From = new TableIdentifier("prod", "conf", "client"),
            FromAlias = "client",
            Where = [new FilterCondition("client.region", FilterConditionOperator.Eq, ":" + paramName)]
        }
    };

    private static VirtualFilter LiveStatusPolicy(string name, string keyCol = "org.org_id", string col = "org.status", string val = "ACTIVE") => new()
    {
        Name = name,
        Source = "prod",
        EvaluationMode = RowPolicyEvaluationMode.Live,
        KeyColumns = [keyCol],
        Structured = new StructuredFilterDefinition
        {
            From = new TableIdentifier("prod", "conf", "org"),
            FromAlias = "org",
            Where = [new FilterCondition(col, FilterConditionOperator.Eq, val)]
        }
    };

    private static VirtualFilter CompositeKeySetPolicy(string name, string source = "ref_src") => new()
    {
        Name = name,
        Source = source,
        EvaluationMode = RowPolicyEvaluationMode.KeySet,
        KeyColumns = ["acl.tenant_code", "acl.client_id"],
        Structured = new StructuredFilterDefinition
        {
            From = new TableIdentifier(source, "auth", "acl"),
            FromAlias = "acl",
            Where = [new FilterCondition("acl.active", FilterConditionOperator.Eq, "Y")]
        }
    };

    private static JsonElement JsonOf(object? value) => JsonSerializer.SerializeToElement(value);

    private static Dictionary<string, JsonElement> Params(string name, params string[] values) =>
        new(StringComparer.OrdinalIgnoreCase) { [name] = JsonOf(values) };

    private static RowScopeCompiler CreateCompiler(VirtualFilterSnapshot snapshot) =>
        new(
            new FixedSnapshotProvider(snapshot),
            new StructuredFilterSqlBuilder(),
            null,
            new RowPolicyFactory(new PolicyPredicateRenderer(), new PolicyExpressionParser(FastSqlEngine.Default)));

    private static string RenderSql(PolicyPredicate predicate, TargetSqlDialect dialect) =>
        new PolicyPredicateRenderer().Render(predicate, dialect, RowFilterAliases.Target).Sql;

    private static Consent ReadConsent() => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = OrdersId,
        GranteeType = GranteeType.User,
        GranteeSid = UserSid,
        Effect = ConsentEffect.Allow,
        ValidFrom = DateTimeOffset.UtcNow.AddHours(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(1)
    };

    private static WriteRule Rule(string column, WriteRowScope scope, bool filtered) =>
        new(
            Guid.NewGuid(),
            WriteOperation.Update,
            [column],
            scope,
            RowFilter: filtered ? [new GrantRowScopeEntry("write_region_policy", Params("regions", "EU"))] : null);

    private static async Task<TableAccessDecision> DecideAsync(bool withReadGrant, string[] written, params WriteRule[] rules)
    {
        var compiler = CreateCompiler(new VirtualFilterSnapshot(1, [LiveParamPolicy("write_region_policy", "regions")], []));
        var consentRepo = new FakeConsentRepository();
        var writeConsent = ReadConsent();
        writeConsent.WriteRules = rules;
        await consentRepo.CreateConsentAsync(writeConsent);
        if (withReadGrant)
        {
            await consentRepo.CreateConsentAsync(ReadConsent());
        }

        var options = Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, AllowDml = true } });
        var pdp = new AccessDecisionPoint(
            options,
            new ConsentResolutionService(),
            consentRepo,
            writeGrantEvaluator: new WriteGrantEvaluator(consentRepo, Autheris.Tests.Common.Fakes.NoRowPolicyDependencyIndex.Instance),
            rowScopeCompiler: compiler);
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, UserSid.Value)], "Test"));
        var subject = new SecurityPrincipalContext
        {
            IsAuthenticated = true,
            AuthenticationScheme = "Test",
            UserSid = UserSid,
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            Claims = principal.Claims,
            ClientIp = IPAddress.Loopback,
            Principal = principal
        };
        var table = OrdersTable(includeOrg: false);
        var cols = new HashSet<string>(written, StringComparer.OrdinalIgnoreCase);
        return await pdp.DecideAsync(new AccessRequest(
            subject,
            table,
            AccessOperation.Update,
            AccessTransport.WebSql,
            Write: new Autheris.Application.Policy.Pdp.WriteGrantQuery(principal, table, cols)));
    }

    [Fact]
    public async Task Own_rows_write_filter_applies_on_top_of_an_unfiltered_read_grant()
    {
        var decision = await DecideAsync(true, ["amount"], Rule("amount", WriteRowScope.OwnRows, filtered: true));

        decision.IsAllowed.ShouldBeTrue();
        decision.RowPolicy.ShouldNotBeNull();
        decision.RowPolicy!.Project().Sql.ShouldContain("\"client\".\"region\"");
    }

    [Fact]
    public async Task All_rows_write_filter_restricts_the_rows()
    {
        var decision = await DecideAsync(false, ["amount"], Rule("amount", WriteRowScope.AllRows, filtered: true));

        decision.IsAllowed.ShouldBeTrue();
        decision.RowPolicy.ShouldNotBeNull();
        decision.RowPolicy!.Project().Sql.ShouldContain("\"client\".\"region\"");
    }

    [Fact]
    public async Task Unfiltered_write_rule_with_read_grant_adds_no_row_filter()
    {
        var decision = await DecideAsync(true, ["amount"], Rule("amount", WriteRowScope.OwnRows, filtered: false));

        decision.IsAllowed.ShouldBeTrue();
        decision.RowPolicy.ShouldBeNull();
    }

    [Fact]
    public async Task Row_scope_of_one_write_rule_does_not_widen_the_columns_of_another()
    {
        var open = Rule("amount", WriteRowScope.AllRows, filtered: false);
        var restricted = Rule("region", WriteRowScope.OwnRows, filtered: true);

        var both = await DecideAsync(true, ["amount", "region"], open, restricted);
        both.IsAllowed.ShouldBeTrue();
        both.RowPolicy.ShouldNotBeNull();
        both.RowPolicy!.Project().Sql.ShouldContain("\"client\".\"region\"");

        var onlyOpen = await DecideAsync(true, ["amount"], open, restricted);
        onlyOpen.IsAllowed.ShouldBeTrue();
        onlyOpen.RowPolicy.ShouldBeNull();
    }

    [Fact]
    public async Task Write_rules_covering_the_same_column_widen_each_other()
    {
        var decision = await DecideAsync(
            true,
            ["amount"],
            Rule("amount", WriteRowScope.OwnRows, filtered: true),
            Rule("amount", WriteRowScope.OwnRows, filtered: false));

        decision.IsAllowed.ShouldBeTrue();
        decision.RowPolicy.ShouldBeNull();
    }

    private sealed class FixedSnapshotProvider(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
        public void Invalidate() { }
    }
}
