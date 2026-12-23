using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Types;
using Autheris.Tests.Unit.TestDoubles;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Language;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

public sealed class QueryConsentAndCatalogPagingTests
{
    private static ClaimsPrincipal AuthenticatedUser(string sid = "S-USER-1") =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.NameIdentifier, sid),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete)
        ], "TestAuth"));

    private static IHttpContextAccessor AccessorFor(ClaimsPrincipal user) =>
        new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = user } };

    private static TableMetadata MakeTable(int index)
    {
        var tableId = new TableIdentifier("sales", "dbo", $"tbl_{index:D3}");
        return new TableMetadata
        {
            Identifier = tableId,
            CatalogView = CatalogView.Granted,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "sales",
                SchemaName = "dbo",
                TableName = $"tbl_{index:D3}",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                Description = $"Table {index}"
            },
            Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "id", DataType = "int" }]
        };
    }

    private sealed class CountingApprovalRepository(
        IReadOnlyList<ConsentRequest> requesterItems,
        IReadOnlyList<ConsentRequest> approverItems) : IConsentApprovalRepository
    {
        public Task<ConsentRequest> CreateConsentRequestAsync(
            ConsentRequest request, System.Func<System.Data.Common.DbTransaction?, ConsentRequest, Task> inTransaction, CancellationToken ct = default) =>
            Autheris.Tests.Common.Fakes.ConsentRequestCreation.CreateThenFollowUpAsync(this, request, inTransaction, ct);

        public Task<ConsentRequest> CreateConsentRequestAsync(ConsentRequest request, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ConsentRequest?> GetConsentRequestAsync(Guid requestId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ConsentRequest>> GetRequestsByRequesterSidAsync(Sid requesterSid, string? status = null, CancellationToken ct = default) =>
            Task.FromResult(requesterItems);
        public Task<IReadOnlyList<ConsentRequest>> GetPendingRequestsForApproverAsync(Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(approverItems);
        public Task<ConsentRequest> RejectConsentRequestAsync(Guid requestId, Sid approverSid, string reason, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ActivateConsentAsync(Guid requestId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task DeleteConsentRequestAsync(Guid requestId, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<ConsentRequest?> GetConsentRequestByExternalReferenceAsync(Guid externalSystemId, string externalReference, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ConsentRequest> RejectExternalConsentRequestAsync(Guid requestId, ExternalDecisionAttribution attribution, Sid effectiveApproverSid, string reason, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<Autheris.Application.Governance.Requests.DecisionCasResult> TryDecideAsync(Guid requestId, int expectedVersion, Func<Autheris.Application.Governance.Requests.IGovernanceTransaction, ConsentRequest, Task<Autheris.Application.Governance.Requests.PermissionDecisionRecord>> decideInTransaction, Func<Autheris.Application.Governance.Requests.IGovernanceTransaction, Autheris.Application.Governance.Requests.PermissionDecisionRecord, ConsentRequest, Task<IReadOnlyList<Autheris.Application.Governance.Requests.GrantRef>>> applyEffect, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class CountingTableMetadataRepository(IReadOnlyList<TableMetadata> tables) : ITableMetadataRepository
    {
        public int QueryTablesCalls { get; private set; }
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(tables.FirstOrDefault(t => t.Identifier == table));
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult(tables);
        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            QueryTablesCalls++;
            return Task.FromResult(new CatalogTablePage(tables.ToList(), null));
        }
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes, IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class CountingConsentRepository(IReadOnlyList<Consent> consents) : IConsentRepository, IConsentDescriptionRepository
    {
        public int GetAllActiveConsentsCalls { get; private set; }
        public int LoadedDescriptionBatchSize { get; private set; }

        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default)
        {
            GetAllActiveConsentsCalls++;
            return Task.FromResult(consents);
        }
        public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<ConsentPage> GetConsentPageAsync(ConsentPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> UpdateConsentDescriptionWithAuditAsync(Guid consentId, string? description, AuditLogEntry audit, CancellationToken ct = default) => Task.FromResult(false);
        public Task LoadDescriptionsAsync(IReadOnlyCollection<Consent> batch, CancellationToken ct = default)
        {
            LoadedDescriptionBatchSize = batch.Count;
            return Task.CompletedTask;
        }
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries, IReadOnlySet<Guid>? prunedConsentIds, string? pruneReason = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries, IReadOnlyList<ConsentDescriptionUpdate>? descriptionUpdates, CancellationToken ct) => throw new NotSupportedException();

        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class CountingClassificationRepository : IClassificationRepository
    {
        public int ColumnClassificationLookups { get; private set; }
        public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DataClassification>>([]);
        public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult<DataClassification?>(null);
        public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, int? expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ClassificationMaskRule>>([]);
        public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult<ClassificationMaskRule?>(null);
        public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, int? expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default)
        {
            ColumnClassificationLookups++;
            return Task.FromResult<IReadOnlyList<ColumnClassification>>([]);
        }
        public Task AssignColumnClassificationAsync(ColumnClassification assignment, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RemoveColumnClassificationAsync(string scope, string tableColumnId, string code, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ColumnMaskOverride>>([]);
        public Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(ColumnMaskOverride maskOverride, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteColumnMaskOverrideAsync(string scope, string tableColumnId, string? code, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> IsClassificationReferencedAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult(false);
    }

    private sealed class FixedVisibilityService(IReadOnlyList<TableMetadata> tables, CallerScope scope = CallerScope.CatalogOwner) : ICatalogVisibilityService
    {
        public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract = null, CancellationToken ct = default) =>
            ValueTask.FromResult(new CatalogVisibleSet(tables, scope, isAdminView: false));
        public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult<CatalogVisibleRow?>(null);
        public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier>());
    }

    [Fact]
    public async Task CatalogFallback_EliminatesNPlusOneQueries()
    {
        var user = AuthenticatedUser();
        var accessor = AccessorFor(user);
        var tables = Enumerable.Range(0, 10).Select(MakeTable).ToList();
        var tableRepo = new CountingTableMetadataRepository(tables);
        var consentRepo = new CountingConsentRepository([]);
        var approvalRepo = new CountingApprovalRepository([], []);
        var query = new Query();

        var classificationRepo = new CountingClassificationRepository();
        var catalog = await query.GetCatalogAsync(
            first: 2,
            offset: 3,
            metadataRepository: tableRepo,
            consentRepository: consentRepo,
            approvalRepository: approvalRepo,
            httpContextAccessor: accessor,
            visibilityService: new FixedVisibilityService(tables),
            classificationRepository: classificationRepo);

        catalog.Count.ShouldBe(2);
        catalog[0].TableName.ShouldBe("tbl_003");
        catalog[1].TableName.ShouldBe("tbl_004");
        classificationRepo.ColumnClassificationLookups.ShouldBe(2);
    }

    [Fact]
    public async Task GetCatalogAsync_SearchDoesNotLeakInaccessibleColumnNames()
    {
        var user = AuthenticatedUser();
        var accessor = AccessorFor(user);
        var employeesId = new TableIdentifier("sales", "dbo", "employees");
        var table = new TableMetadata
        {
            Identifier = employeesId,
            CatalogView = CatalogView.Granted,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "sales",
                SchemaName = "dbo",
                TableName = "employees",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "public_id", DataType = "int" },
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "secret_salary", DataType = "decimal" }
            ]
        };

        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = employeesId,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-USER-1"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(7),
            ColumnRules = [new ConsentColumnRule { ColumnName = "public_id", AccessLevel = ColumnAccessLevel.Clear }]
        };

        var tables = new[] { table };
        var query = new Query();
        var tableRepo = new CountingTableMetadataRepository(tables);
        var consentRepo = new CountingConsentRepository([consent]);
        var approvalRepo = new CountingApprovalRepository([], []);
        var visibility = new FixedVisibilityService(tables, CallerScope.Subject);
        var resolution = new ConsentResolutionService();

        (await query.GetCatalogAsync(
            search: "secret_salary",
            metadataRepository: tableRepo,
            consentRepository: consentRepo,
            approvalRepository: approvalRepo,
            httpContextAccessor: accessor,
            visibilityService: visibility,
            consentResolution: resolution)).ShouldBeEmpty();

        (await query.GetCatalogAsync(
            search: "secret_salary",
            metadataRepository: tableRepo,
            consentRepository: consentRepo,
            approvalRepository: approvalRepo,
            httpContextAccessor: accessor,
            visibilityService: visibility,
            consentResolution: null)).ShouldBeEmpty();

        var allowed = await query.GetCatalogAsync(
            search: "public_id",
            metadataRepository: tableRepo,
            consentRepository: consentRepo,
            approvalRepository: approvalRepo,
            httpContextAccessor: accessor,
            visibilityService: visibility,
            consentResolution: resolution);

        allowed.Count.ShouldBe(1);
        allowed[0].TableName.ShouldBe("employees");
    }

    private static async Task<GraphQLException> CaptureAsync(Func<Task> call) => await Should.ThrowAsync<GraphQLException>(call);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Offset_OutOfRange_ReturnsBadRequestNamingOffset() // SEC-1620-14
    {
        var accessor = AccessorFor(AuthenticatedUser());
        var opts = Options.Create(new GatewayOptions { GraphQL = new GraphQLOptions { MaxAllowedOffset = 10 } });
        var query = new Query();

        var ex = await CaptureAsync(() => query.GetTableAsync("d", "t", offset: -1, httpContextAccessor: accessor, gatewayOptions: opts));
        ex.Errors[0].Code.ShouldBe("BAD_REQUEST");
        ex.Errors[0].Message.ShouldBe("Argument 'offset' must be between 0 and 10.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Offset_AboveMaxAllowedOffset_Rejected() // SEC-1620-14
    {
        var accessor = AccessorFor(AuthenticatedUser());
        var opts = Options.Create(new GatewayOptions { GraphQL = new GraphQLOptions { MaxAllowedOffset = 10 } });
        var query = new Query();

        var ex = await CaptureAsync(() => query.GetTableAsync("d", "t", offset: 11, httpContextAccessor: accessor, gatewayOptions: opts));
        ex.Errors[0].Message.ShouldBe("Argument 'offset' must be between 0 and 10.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task First_Negative_Rejected() // SEC-1620-14
    {
        var accessor = AccessorFor(AuthenticatedUser());
        var query = new Query();
        var approvalRepo = new CountingApprovalRepository([], []);

        var ex = await CaptureAsync(() => query.MyAccessRequestsAsync(first: -1, approvalRepository: approvalRepo, cursorCodec: ConsentRequestPagesGraphQlTests.Codec, httpContextAccessor: accessor));
        ex.Errors[0].Message.ShouldBe("Argument 'first' must not be negative.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Sdl_HasNoIntAfterArgument() // SEC-1620-14
    {
        var services = new ServiceCollection();
        services.AddGraphQLServer()
            .AddQueryType<Query>()
            .AddMutationType<Mutation>();
        var sp = services.BuildServiceProvider();
        var executor = await sp.GetRequiredService<IRequestExecutorProvider>().GetExecutorAsync();
        var doc = Utf8GraphQLParser.Parse(executor.Schema.ToString());

        var offenders = doc.Definitions
            .OfType<ObjectTypeDefinitionNode>()
            .SelectMany(o => o.Fields.Select(f => (Type: o.Name.Value, Field: f)))
            .SelectMany(x => x.Field.Arguments
                .Where(a => a.Name.Value == "after" && a.Type.NamedType().Name.Value == "Int")
                .Select(a => $"{x.Type}.{x.Field.Name.Value}"))
            .ToList();

        offenders.ShouldBeEmpty();
    }
}
