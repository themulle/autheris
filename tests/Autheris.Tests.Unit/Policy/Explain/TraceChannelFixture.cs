#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Services;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Unit.TestSupport;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;

/// <summary>
/// One allowed decision explained through REST, GraphQL and MCP, built over the same decision, the same builder and the same
/// audience resolver, so the channels can be compared and failed the same way.
/// </summary>
internal sealed class TraceChannelFixture
{
    private static readonly IGatewayExecutionService Gateway = Substitute.For<IGatewayExecutionService>();

    internal const string Tenant = "tenant-a";
    internal const string Sid = "S-1-USER";
    internal static readonly TableIdentifier Orders = new("default", "public", "orders");

    internal TraceChannelFixture(bool owner = false, bool withVirtualFilter = true)
    {
        Owners = new FixedOwnership(owner);
        Decision = BuildDecision(withVirtualFilter);
        Tables = Substitute.For<ITableMetadataRepository>();
        Tables.GetTableMetadataAsync(Orders, Arg.Any<CancellationToken>()).Returns(Meta());
        Tables.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([Meta()]));
        Consents = Substitute.For<IConsentRepository>();
        Consents.GetActiveConsentsForSubjectsAsync(default!, default, default, default, default)
            .ReturnsForAnyArgs(Task.FromResult<IReadOnlyList<Consent>>([]));
        Consents.GetAllActiveConsentsForSubjectsAsync(default!, default, default, default, default)
            .ReturnsForAnyArgs(Task.FromResult<IReadOnlyList<Consent>>([]));
    }

    internal IContainerOwnership Owners { get; }

    internal TableAccessDecision Decision { get; }

    internal ITableMetadataRepository Tables { get; }

    internal IConsentRepository Consents { get; }

    internal IDecisionTraceAudienceResolver Resolver => new DecisionTraceAudienceResolver(Owners);

    internal static TableMetadata Meta() => new()
    {
        Table = new Table
        {
            SourceName = "default",
            SchemaName = "public",
            TableName = "orders",
            IsActive = true,
            RequiredFilterColumns = ["region"]
        },
        Identifier = Orders,
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "tenant_id", DataType = "varchar" },
            new TableColumn { ColumnName = "ssn", DataType = "varchar" }
        ]
    };

    internal static ClaimsPrincipal User() =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, Sid), new Claim("tenant_id", Tenant)], "test"));

    internal SecurityPrincipalContext Caller() => SecurityPrincipalContext.FromPrincipal(User(), new TenantId(Tenant));

    private static TableAccessDecision BuildDecision(bool withVirtualFilter)
    {
        var decision = TableAccessDecision.Allowed(
            Orders,
            new Dictionary<string, ColumnAccessLevel>
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["region"] = ColumnAccessLevel.Clear,
                ["tenant_id"] = ColumnAccessLevel.Clear,
                ["ssn"] = ColumnAccessLevel.Mask
            },
            rowFilterSql: "region = 'EU'",
            hasUnconstrainedColumnAllow: false);
        decision = decision with
        {
            Reasons = [new DecisionReason(DecisionStep.Narrowing, TraceReasonCodes.RowFilter, "RowFilter", "rf-1", "region")]
        };
        return withVirtualFilter
            ? decision with { MandatoryRowPredicateSql = "tenant_id = 'tenant-a'", RowFilterSqlBeforeVirtualFilters = "region = 'EU'" }
            : decision;
    }

    internal EffectiveAccessExplanationService Effective(IDecisionTraceBuilder? builder, bool withResolver = true)
    {
        var resolution = Substitute.For<IConsentResolutionService>();
        resolution.ResolveAccess(Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(),
            Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>(), Arg.Any<IReadOnlySet<Sid>?>(), Arg.Any<IReadOnlySet<string>?>()).Returns(Decision);
        return new EffectiveAccessExplanationService(
            Tables, Consents, resolution, Owners,
            Options.Create(new GatewayOptions { Tenancy = new TenancyOptions { DefaultTenantId = "default-tenant" } }),
            traceBuilder: builder,
            audienceResolver: withResolver ? Resolver : null);
    }

    internal AccessExplanationService Rest(IDecisionTraceBuilder? builder, IAuditWriter? audit = null)
    {
        var pdp = Substitute.For<IAccessDecisionPoint>();
        pdp.ExplainAsync(Arg.Any<AccessRequest>(), Arg.Any<CancellationToken>()).Returns(new ValueTask<AccessExplanation>(
            new AccessExplanation(
                true,
                Decision.Reasons,
                [new ColumnStateExplanation("id", ColumnAccessLevel.Clear)],
                new EffectiveGroupsExplanation([], "Token", "Complete"),
                [],
                1)
            {
                SourceDecision = Decision
            }));
        var visibility = new FixedVisibility();
        return new AccessExplanationService(
            pdp, Tables, visibility, Owners, Consents, new DegradedExplainSubjectResolver(), audit ?? new Autheris.Tests.Common.Fakes.InMemoryAuditWriter(),
            traceBuilder: builder, audienceResolver: Resolver);
    }

    internal static ExplainRequest RestRequest() =>
        new(new ExplainSubjectRef(Sid, null), Orders.ToString(), AccessOperation.Read, AccessTransport.Mcp);

    internal McpDatasetCatalog Catalog(EffectiveAccessExplanationService explanation) => new(
        Tables,
        Consents,
        Gateway,
        goldenQueryService: null,
        options: Options.Create(new GatewayOptions()),
        explanationService: explanation,
        visibilityService: CatalogVisibilityTestFactory.Create(Tables, Consents, new GatewayOptions()));

    internal GatewayMcpQueryExecutor McpExecutor(EffectiveAccessExplanationService explanation) => new(
        Substitute.For<IRequestExecutorProvider>(),
        Gateway,
        NullLogger<GatewayMcpQueryExecutor>.Instance,
        Autheris.Tests.Unit.Mcp.McpRowCapTests.Options(100),
        persistedToolValidator: new PersistedToolValidator(),
        datasetCatalog: Catalog(explanation));

    internal static McpSessionContext Session() =>
        new("s1", "agent", Tenant, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: Sid);

    internal static IHttpContextAccessor GraphQlAccessor()
    {
        return new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = User() } };
    }
}

/// <summary>A builder that fails the way a broken contributor does; the message is a canary that must never leave the service.</summary>
internal sealed class ThrowingTraceBuilder(Exception? failure = null) : IDecisionTraceBuilder
{
    internal const string Canary = "CANARY-predicate-region-EU";

    public ValueTask<IReadOnlyList<DecisionTraceEntry>> BuildAsync(DecisionTraceContext context, CancellationToken ct) =>
        throw (failure ?? new InvalidOperationException(Canary));
}

/// <summary>Ownership answer that is the same for every table: the caller is an owner or not.</summary>
internal sealed class FixedOwnership(bool owner) : IContainerOwnership
{
    public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

    public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
        Task.FromResult(owner);
}

/// <summary>Every table is visible in full to the caller.</summary>
internal sealed class FixedVisibility : ICatalogVisibilityService
{
    public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default) =>
        ValueTask.FromResult<CatalogVisibleRow?>(new CatalogVisibleRow(TraceChannelFixture.Meta(), CatalogOutputShape.Full));

    public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract = null, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
        throw new NotSupportedException();
}
