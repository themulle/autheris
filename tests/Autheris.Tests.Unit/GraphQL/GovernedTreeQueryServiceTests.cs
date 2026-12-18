using Autheris.Tests.Unit.TestSupport;
using System.Data.Common;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql.Tree;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;
using BinaryOperator = TrinoSqlEngine.Ast.Nodes.BinaryOperator;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// G2/G3/G5: unit tests of <see cref="GovernedTreeQueryService"/> covering access
/// resolution memoization, fail-closed checks, pseudonymization, response limits and audit recording using an in-memory DB stub.
/// Real multi-table/composite-join SQL execution tests live in <c>GovernedTreeQueryServiceIntegrationTests</c>.
/// </summary>
public sealed partial class GovernedTreeQueryServiceTests
{
    private static readonly TableIdentifier Authors = new("blog", "main", "authors");
    private static readonly TableIdentifier Articles = new("blog", "main", "articles");
    private static readonly TableIdentifier Elsewhere = new("crm", "main", "contacts");

    private const string StubConnectionString = "Host=stub;Database=test;";

    private sealed class CountingFactory(string? stubReaderJson = null, Func<Task>? onOpen = null) : ISqlConnectionFactory
    {
        private int _opened;

        public int Opened => Volatile.Read(ref _opened);

        public async Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _opened);
            if (onOpen is not null)
            {
                await onOpen().ConfigureAwait(false);
            }

            return new StubJsonDbConnection(stubReaderJson ?? "[]");
        }
    }

    private sealed class FullGate : ITableReadConcurrencyGate
    {
        public IDisposable? TryEnter(string key, int maxConcurrent) => null;
    }

    private static TableMetadata Meta(TableIdentifier id, string sourceName, params (string Name, string Type)[] columns) => new()
    {
        Identifier = id,
        Table = new Table { SourceName = sourceName, SchemaName = id.Schema, TableName = id.TableName, SourceType = "PostgreSql" },
        PrimaryKeyColumns = ["id"],
        Columns = columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList()
    };

    private static ResolvedTableAccess Allowed(TableMetadata metadata) => new(
        metadata,
        TableAccessDecision.Allowed(metadata.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
        new Sid("S-1-5-21-DAVID"),
        Caller());

    private static ClaimsPrincipal Caller() => new(new ClaimsIdentity([new Claim("objectSid", "S-1-5-21-DAVID")], "TestAuth"));

    private sealed class Fixture
    {
        public required GovernedTreeQueryService Service { get; init; }
        public required ITableAccessResolver Resolver { get; init; }
        public required IAuditLogRepository Audit { get; init; }
        public required CountingFactory Factory { get; init; }

        public Task<JsonDocument> ExecuteAsync(
            ClaimsPrincipal? principal,
            TreeQueryNode root,
            IReadOnlyDictionary<string, string[]>? headers,
            string? opId = null,
            CancellationToken ct = default) =>
            Service.ExecuteAsync(principal, root, headers, opId ?? Guid.NewGuid().ToString("N"), ct);
    }

    private Fixture Create(
        Action<Dictionary<TableIdentifier, ResolvedTableAccess>>? configure = null,
        GatewayOptions? options = null,
        ITableReadConcurrencyGate? gate = null,
        IColumnMaskingProvider? masking = null,
        Microsoft.Extensions.Logging.ILogger<GovernedTreeQueryService>? logger = null,
        bool unbackedBlogSource = false,
        string provider = "PostgreSql",
        string? stubReaderJson = null,
        Func<Task>? onOpen = null,
        ISqlConnectionFactory? connectionFactory = null,
        Autheris.Application.Sql.Services.CompiledSqlAuditDigester? digester = null,
        TimeSpan? statementDeadline = null)
    {
        var access = new Dictionary<TableIdentifier, ResolvedTableAccess>
        {
            [Authors] = Allowed(Meta(Authors, "blog", ("id", "integer"), ("name", "text"), ("email", "text"))),
            [Articles] = Allowed(Meta(Articles, "blog", ("id", "integer"), ("author_id", "integer"), ("title", "text"))),
            [Elsewhere] = Allowed(Meta(Elsewhere, "crm", ("id", "integer"), ("author_id", "integer")))
        };
        configure?.Invoke(access);

        var resolver = Substitute.For<ITableAccessResolver>();
        resolver.ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal?>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<string>?>(),
                Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(ci => access[ci.ArgAt<TableIdentifier>(1)]);

        options ??= new GatewayOptions();
        var effectiveOptions = new GatewayOptions
        {
            GraphQL = options.GraphQL,
            DataMasking = options.DataMasking,
            DataSources = new SqlDataSourceOptions
            {
                MaxConcurrentReadsPerUserAndTable = options.DataSources.MaxConcurrentReadsPerUserAndTable,
                TableReadWaitTimeoutMs = options.DataSources.TableReadWaitTimeoutMs,
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["blog"] = new() { Provider = provider, ConnectionString = StubConnectionString },
                    ["crm"] = new() { Provider = provider, ConnectionString = StubConnectionString }
                }
            }
        };

        if (unbackedBlogSource)
        {
            effectiveOptions.DataSources.Connections.Remove("blog");
        }

        var audit = Substitute.For<IAuditLogRepository>();
        var factory = new CountingFactory(stubReaderJson, onOpen);
        var service = new GovernedTreeQueryService(
            resolver, connectionFactory ?? factory, audit, masking ?? Substitute.For<IColumnMaskingProvider>(), Options.Create(effectiveOptions), gate, logger: logger,
            statementSubstrate: TreeStatementSubstrate.Create(
                digester ?? new Autheris.Application.Sql.Services.CompiledSqlAuditDigester(Options.Create(effectiveOptions)), deadlineOverride: statementDeadline));
        return new Fixture { Service = service, Resolver = resolver, Audit = audit, Factory = factory };
    }

    private static TreeQueryNode AuthorsWithArticles() => new(Authors, ["id", "name"])
    {
        Relations = [new TreeRelationNode("articles", ["id"], ["author_id"], true, new TreeQueryNode(Articles, ["title"]) { OrderBy = [new TreeOrder("id")] })],
        OrderBy = [new TreeOrder("id")]
    };

    [Fact]
    public async Task AccessIsResolvedOncePerTable_EvenWhenTheTableAppearsTwice()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id"])
        {
            Relations =
            [
                new TreeRelationNode("articles", ["id"], ["author_id"], true, new TreeQueryNode(Articles, ["id"])
                {
                    Relations = [new TreeRelationNode("author", ["author_id"], ["id"], false, new TreeQueryNode(Authors, ["name"]))]
                })
            ]
        };

        var opId = "op-shared-test";
        await fixture.ExecuteAsync(Caller(), tree, null, opId);
        await fixture.ExecuteAsync(Caller(), tree, null, opId); // same request scope: memoized

        await fixture.Resolver.Received(1).ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal?>(), Authors, Arg.Any<IReadOnlyList<string>?>(),
            Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>());
        await fixture.Resolver.Received(1).ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal?>(), Articles, Arg.Any<IReadOnlyList<string>?>(),
            Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task OneAuditEntryPerTableAndRequest()
    {
        var fixture = Create();

        await fixture.ExecuteAsync(Caller(), AuthorsWithArticles(), null);

        // One table-read record per table, plus the one statement record of the single round trip (#1859).
        await fixture.Audit.Received(2).RecordAuditEventAsync(
            Arg.Is<AuditLogEntry>(e => e.EventType != Autheris.Domain.Audit.AuditEventTypes.GraphQlTreeStatement), Arg.Any<CancellationToken>());
        await fixture.Audit.Received(1).RecordAuditEventAsync(
            Arg.Is<AuditLogEntry>(e => e.EventType == Autheris.Domain.Audit.AuditEventTypes.GraphQlTreeStatement), Arg.Any<CancellationToken>());
        await fixture.Audit.Received(1).RecordAuditEventAsync(Arg.Is<AuditLogEntry>(e => e.TargetTable == Articles.ToString() && e.Decision == "ALLOW"), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task DeniedTable_FailsBeforeAnyDatabaseAccess_AndIsAudited()
    {
        var fixture = Create(a => a[Articles] = a[Articles] with { Decision = TableAccessDecision.Denied(Articles, "no consent") });

        await Should.ThrowAsync<GatewayForbiddenException>(() => fixture.ExecuteAsync(Caller(), AuthorsWithArticles(), null));

        fixture.Factory.Opened.ShouldBe(0);
        await fixture.Audit.Received(1).RecordAuditEventAsync(Arg.Is<AuditLogEntry>(e => e.TargetTable == Articles.ToString() && e.Decision == "DENY"), Arg.Any<CancellationToken>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnbackedSource_DeniedCaller_DecisionAndAuditRunBeforeConnectionCheck()
    {
        // #341 (C341-1): the policy denial and its audit come first; the missing connection is neither reached nor logged.
        var logger = Substitute.For<Microsoft.Extensions.Logging.ILogger<GovernedTreeQueryService>>();
        logger.IsEnabled(Arg.Any<Microsoft.Extensions.Logging.LogLevel>()).Returns(true);
        var fixture = Create(
            a => a[Authors] = a[Authors] with { Decision = TableAccessDecision.Denied(Authors, "no consent") },
            logger: logger,
            unbackedBlogSource: true);

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null));

        ex.Message.ShouldBe("Access denied.");
        await fixture.Audit.Received(1).RecordAuditEventAsync(Arg.Is<AuditLogEntry>(e => e.TargetTable == Authors.ToString() && e.Decision == "DENY"), Arg.Any<CancellationToken>());
        logger.ReceivedCalls().Any(c => c.GetArguments().FirstOrDefault() is Microsoft.Extensions.Logging.LogLevel.Warning).ShouldBeFalse();
        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task RelationAcrossDataSources_IsRejected()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id"])
        {
            Relations = [new TreeRelationNode("contacts", ["id"], ["author_id"], true, new TreeQueryNode(Elsewhere, ["id"]))]
        };

        await Should.ThrowAsync<GatewayInvalidQueryException>(() => fixture.ExecuteAsync(Caller(), tree, null));
        fixture.Factory.Opened.ShouldBe(0);
    }

    private static TableMetadata MetaOf(
        TableIdentifier id,
        string sourceName,
        string sourceType,
        DataSourceType dataSourceType,
        IReadOnlyDictionary<string, MaskingRule>? masking,
        params (string Name, string Type)[] columns) => new()
    {
        Identifier = id,
        Table = new Table { SourceName = sourceName, SchemaName = id.Schema, TableName = id.TableName, SourceType = sourceType, DataSourceType = dataSourceType },
        PrimaryKeyColumns = ["id"],
        Columns = columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList(),
        ColumnMaskingRules = masking ?? new Dictionary<string, MaskingRule>()
    };

    private static readonly (string, string)[] AuthorColumns = [("id", "integer"), ("name", "text"), ("email", "text")];
    private static readonly (string, string)[] ArticleColumns = [("id", "integer"), ("author_id", "integer"), ("title", "text")];

    [Theory]
    [MemberData(nameof(RelationExecutabilityTests.Cases), MemberType = typeof(RelationExecutabilityTests))]
    public async Task GovernedTreeQueryService_UsesSharedPredicate(
        string name,
        string parentSource,
        string childSource,
        string childSourceType,
        DataSourceType childDsType,
        bool executable,
        RelationExecutabilityTests.TreeOutcome outcome)
    {
        _ = name;
        var authors = MetaOf(Authors, parentSource, "PostgreSql", DataSourceType.Sql, null, AuthorColumns);
        var articles = MetaOf(Articles, childSource, childSourceType, childDsType, null, ArticleColumns);

        // Runtime: the tree service rejects exactly the cases the shared predicate rejects, with the unchanged errors.
        var fixture = Create(a =>
        {
            a[Authors] = Allowed(authors);
            a[Articles] = Allowed(articles);
        }, provider: "PostgreSql", stubReaderJson: "[{\"id\":1,\"name\":\"Alice\",\"articles\":[]}]");
        var run = () => fixture.ExecuteAsync(Caller(), AuthorsWithArticles(), null);
        switch (outcome)
        {
            case RelationExecutabilityTests.TreeOutcome.Runs:
                using (await run())
                {
                }
                fixture.Factory.Opened.ShouldBe(1);
                break;
            case RelationExecutabilityTests.TreeOutcome.AcrossSources:
                (await Should.ThrowAsync<GatewayInvalidQueryException>(run)).Message.ShouldBe("Relations across data sources are not supported in one query.");
                break;
            case RelationExecutabilityTests.TreeOutcome.NotSql:
                (await Should.ThrowAsync<GatewayInvalidQueryException>(run)).Message.ShouldContain("is not a SQL table");
                break;
            case RelationExecutabilityTests.TreeOutcome.DialectMismatch:
                (await Should.ThrowAsync<InvalidOperationException>(run)).Message.ShouldContain("does not match the provider");
                break;
            case RelationExecutabilityTests.TreeOutcome.NoConnection:
                (await Should.ThrowAsync<GatewayForbiddenException>(run)).Message.ShouldBe("Access denied.");
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(outcome));
        }

        if (outcome != RelationExecutabilityTests.TreeOutcome.Runs)
        {
            fixture.Factory.Opened.ShouldBe(0);
        }

        // Schema: the relation is exposed exactly when the predicate accepts the pair.
        var metadata = Substitute.For<ITableMetadataRepository>();
        metadata.StubAllTables([authors, articles]);
        var relations = Substitute.For<ITableRelationRepository>();
        relations.GetRelationsForTableAsync(Authors, Arg.Any<CancellationToken>()).Returns([new TableRelation
        {
            RelationName = "articles",
            ParentTableIdentifier = Authors,
            ChildTableIdentifier = Articles,
            Cardinality = RelationCardinality.OneToMany,
            JoinKeysParent = ["id"],
            JoinKeysChild = ["author_id"]
        }]);
        relations.GetRelationsForTableAsync(Articles, Arg.Any<CancellationToken>()).Returns([]);

        var model = await CatalogSchemaModel.BuildAsync(metadata, relations);

        (model.Tables.Single(t => t.Identifier == Authors).Relations.Count > 0).ShouldBe(executable);
    }

    private static readonly TableIdentifier CrmArticles = new("crm", "main", "articles");

    private static TreeQueryNode AuthorsWithCrmArticles() => new(Authors, ["id"])
    {
        Relations = [new TreeRelationNode("articles", ["id"], ["author_id"], true, new TreeQueryNode(CrmArticles, ["title"]) { OrderBy = [new TreeOrder("id")] })],
        OrderBy = [new TreeOrder("id")]
    };

    [Fact]
    public async Task Tree_CrossDomainSameSource_DeniedChild_FailsBeforeAnySql()
    {
        var fixture = Create(a =>
        {
            var child = MetaOf(CrmArticles, "blog", "PostgreSql", DataSourceType.Sql, null, ArticleColumns);
            a[CrmArticles] = Allowed(child) with { Decision = TableAccessDecision.Denied(CrmArticles, "no consent") };
        });

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => fixture.ExecuteAsync(Caller(), AuthorsWithCrmArticles(), null));

        ex.Message.ShouldBe("Access denied.");
        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public void GraphQlAssembly_DoesNotDependOnCrossSourceResolverDirectly()
    {
        // SEC-B75-05: GraphQL catalog and schema types must not directly depend on cross-source relation resolvers.
        var forbidden = new[]
        {
            typeof(Autheris.Application.DataSources.Relations.ICrossSourceRelationResolver),
            typeof(Autheris.Application.DataSources.Relations.ICrossSourceRowReader),
            typeof(Autheris.Application.DataSources.Relations.CrossSourceRelationResolver),
            typeof(Autheris.Application.DataSources.Relations.InMemoryCrossSourceRowReader)
        };
        var assemblies = new[] { typeof(CatalogSchemaModel).Assembly };
        var offenders = assemblies
            .SelectMany(asm => asm.GetTypes())
            .Where(t => t.Namespace is { } ns && ns.StartsWith("Autheris.GraphQL", StringComparison.Ordinal))
            .Where(t => t.GetConstructors(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic)
                .SelectMany(c => c.GetParameters())
                .Any(p => forbidden.Contains(p.ParameterType)))
            .Select(t => t.FullName)
            .ToList();

        offenders.ShouldBeEmpty();
    }

    [Fact]
    public void GovernedTreeQueryService_WiresCrossSourceResolver()
    {
        // REQ-DATA-75 AC-1.1: GovernedTreeQueryService accepts ICrossSourceRelationResolver
        var constructorParams = typeof(GovernedTreeQueryService)
            .GetConstructors()
            .SelectMany(c => c.GetParameters())
            .Select(p => p.ParameterType)
            .ToList();

        constructorParams.ShouldContain(typeof(Autheris.Application.DataSources.Relations.ICrossSourceRelationResolver));
    }

    [Fact]
    public async Task HmacColumns_ArePseudonymizedInTheGateway_WithConfiguredKey()
    {
        var masking = Substitute.For<IColumnMaskingProvider>();
        masking.MaskValue(Arg.Any<string>(), Arg.Any<object?>(), Arg.Any<MaskingRule>())
            .Returns(ci => "H(" + ci.ArgAt<object?>(1) + ")");
        var fixture = Create(a =>
        {
            var meta = a[Authors].Metadata;
            a[Authors] = a[Authors] with
            {
                Metadata = new TableMetadata
                {
                    Identifier = meta.Identifier,
                    Table = meta.Table,
                    Columns = meta.Columns,
                    PrimaryKeyColumns = meta.PrimaryKeyColumns,
                    ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["email"] = new MaskingRule { RuleType = "HMAC_SHA256" } }
                }
            };
        }, masking: masking, stubReaderJson: """[{"id":10,"author":{"email":"ann@example.com"}}]""");
        var tree = new TreeQueryNode(Articles, ["id"])
        {
            Relations = [new TreeRelationNode("author", ["author_id"], ["id"], false, new TreeQueryNode(Authors, ["email"]))],
            OrderBy = [new TreeOrder("id")],
            Limit = 1
        };

        using var result = await fixture.ExecuteAsync(Caller(), tree, null);

        result.RootElement[0].GetProperty("author").GetProperty("email").GetString().ShouldBe("H(ann@example.com)");
        masking.Received().MaskValue("email", Arg.Any<object?>(), Arg.Is<MaskingRule>(r => r.HmacKeyId == new Autheris.Domain.Options.DataMaskingOptions().HmacKeyId));
    }

    [Fact]
    public async Task ResponseAboveByteLimit_IsRejected()
    {
        var fixture = Create(
            options: new GatewayOptions { GraphQL = new GraphQLOptions { MaxResponseBytes = 16 } },
            stubReaderJson: """[{"id":1,"name":"Ann","articles":[{"title":"A1"}]}]""");

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => fixture.ExecuteAsync(Caller(), AuthorsWithArticles(), null));

        ex.ErrorCode.ShouldBe("RESPONSE_TOO_LARGE");
    }

    [Fact]
    public async Task RootPageAboveMaxResponseRows_IsRejected()
    {
        var fixture = Create(options: new GatewayOptions { GraphQL = new GraphQLOptions { MaxResponseRows = 10 } });

        var ex = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]) { Limit = 11 }, null));
        ex.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");
    }

    [Fact]
    public async Task RootOffsetOutOfRange_IsRejected()
    {
        var fixture = Create(options: new GatewayOptions { GraphQL = new GraphQLOptions { MaxAllowedOffset = 100 } });

        var exNeg = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]) { Limit = 5, Offset = -1 }, null));
        exNeg.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");

        var exOver = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]) { Limit = 5, Offset = 101 }, null));
        exOver.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");
    }

    [Fact]
    public async Task ConcurrencyGateFull_Throttles()
    {
        var gate = new FullGate();
        var fixture = Create(options: new GatewayOptions { DataSources = new SqlDataSourceOptions { MaxConcurrentReadsPerUserAndTable = 1 } }, gate: gate);

        await Should.ThrowAsync<GatewayThrottledException>(() => fixture.ExecuteAsync(Caller(), AuthorsWithArticles(), null));
        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SixRootsSameOperation_LimitFour_AllSucceed()
    {
        var gate = new TableReadConcurrencyGate();
        var running = 0;
        var peak = 0;
        var fourEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var fixture = Create(
            options: new GatewayOptions { DataSources = new SqlDataSourceOptions { MaxConcurrentReadsPerUserAndTable = 4, TableReadWaitTimeoutMs = 0 } },
            gate: gate,
            onOpen: async () =>
            {
                var now = Interlocked.Increment(ref running);
                int seen;
                while (now > (seen = Volatile.Read(ref peak)) && Interlocked.CompareExchange(ref peak, now, seen) != seen)
                {
                }

                if (now == 4)
                {
                    fourEntered.TrySetResult();
                }

                await release.Task;
                Interlocked.Decrement(ref running);
            });
        var opId = "op-six-roots";

        var roots = Enumerable.Range(0, 6)
            .Select(_ => fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null, opId))
            .ToArray();
        await fourEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        release.SetResult();

        await Task.WhenAll(roots).WaitAsync(TimeSpan.FromSeconds(10));
        peak.ShouldBeLessThanOrEqualTo(4);
        fixture.Factory.Opened.ShouldBe(6);

        // Every slot went back to the gate: a later operation with no wait gets all four at once.
        await Should.NotThrowAsync(() => fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null, "op-after"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OtherUsersOperation_CannotBorrowSlots()
    {
        // A different operation has its own slot pool: it never inherits slots a sibling operation of the same user holds.
        var gate = new TableReadConcurrencyGate();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var fixture = Create(
            options: new GatewayOptions { DataSources = new SqlDataSourceOptions { MaxConcurrentReadsPerUserAndTable = 1, TableReadWaitTimeoutMs = 0 } },
            gate: gate,
            onOpen: async () =>
            {
                entered.TrySetResult();
                await release.Task;
            });

        var holder = fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null, "op-holder");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));

        await Should.ThrowAsync<GatewayThrottledException>(() =>
            fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null, "op-other"));

        release.SetResult();
        await holder;
    }

    [Fact]
    public async Task CatalogDialectDifferentFromProvider_FailsClosed()
    {
        var fixture = Create(a =>
        {
            var meta = a[Authors].Metadata;
            a[Authors] = a[Authors] with
            {
                Metadata = new TableMetadata
                {
                    Identifier = meta.Identifier,
                    Table = new Table { SourceName = "blog", SchemaName = "main", TableName = "authors", SourceType = "SqlServer" },
                    Columns = meta.Columns,
                    PrimaryKeyColumns = meta.PrimaryKeyColumns
                }
            };
        });

        await Should.ThrowAsync<InvalidOperationException>(() =>
            fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null));
        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task NegativeOffset_ThrowsGatewayInvalidQueryException()
    {
        var fixture = Create();

        var ex = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]) { Offset = -1 }, null));

        ex.Message.ShouldContain("negative");
        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task OffsetAboveMaxAllowed_ThrowsGatewayInvalidQueryException()
    {
        var fixture = Create(options: new GatewayOptions { GraphQL = new GraphQLOptions { MaxAllowedOffset = 50 } });

        var ex = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]) { Offset = 51 }, null));

        ex.Message.ShouldContain("offset cannot exceed 50");
        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task AggregateRowBudget_Exceeded_ThrowsGatewayInvalidQueryException()
    {
        var fixture = Create(options: new GatewayOptions { GraphQL = new GraphQLOptions { MaxAggregateRowBudget = 100 } });
        // Root limit 20, relation limit 10 => 20 + 20 * 10 = 220 > 100
        var tree = new TreeQueryNode(Authors, ["id"])
        {
            Limit = 20,
            Relations = [new TreeRelationNode("articles", ["id"], ["author_id"], true, new TreeQueryNode(Articles, ["id"]) { Limit = 10 })]
        };

        var ex = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            fixture.ExecuteAsync(Caller(), tree, null));

        ex.Message.ShouldContain("aggregate row budget");
        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task EmptyOrNullOperationId_ThrowsArgumentException()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id"]);

        await Should.ThrowAsync<ArgumentException>(() =>
            fixture.Service.ExecuteAsync(Caller(), tree, null, ""));
        await Should.ThrowAsync<ArgumentException>(() =>
            fixture.Service.ExecuteAsync(Caller(), tree, null, "   "));
    }

    [Fact]
    public async Task ClearOperation_RemovesMemoAndAudit_AllowingFreshReEvaluation()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id"]);
        var opId = "op-clear-test";

        await fixture.Service.ExecuteAsync(Caller(), tree, null, opId);
        await fixture.Resolver.Received(1).ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal?>(), Authors, Arg.Any<IReadOnlyList<string>?>(),
            Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>());

        fixture.Service.ClearOperation(opId);

        await fixture.Service.ExecuteAsync(Caller(), tree, null, opId);
        await fixture.Resolver.Received(2).ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal?>(), Authors, Arg.Any<IReadOnlyList<string>?>(),
            Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ClearOperation_WhileResolveOnceInFlight_DoesNotThrowObjectDisposedException()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resolver = Substitute.For<ITableAccessResolver>();
        resolver.ResolveTableAccessAsync(
                Arg.Any<ClaimsPrincipal?>(),
                Arg.Any<TableIdentifier>(),
                Arg.Any<IReadOnlyList<string>?>(),
                Arg.Any<IReadOnlyDictionary<string, string[]>?>(),
                Arg.Any<CancellationToken>())
            .Returns(async _ =>
            {
                entered.TrySetResult();
                await release.Task.ConfigureAwait(false);
                return Allowed(Meta(Authors, "blog", ("id", "integer"), ("name", "text"), ("email", "text")));
            });

        var options = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["blog"] = new() { Provider = "PostgreSql", ConnectionString = StubConnectionString }
                }
            }
        };

        var service = new GovernedTreeQueryService(
            resolver,
            new CountingFactory(),
            Substitute.For<IAuditLogRepository>(),
            Substitute.For<IColumnMaskingProvider>(),
            Options.Create(options));

        var tree = new TreeQueryNode(Authors, ["id"]);
        const string opId = "op-concurrent-clear";

        var executeTask = service.ExecuteAsync(Caller(), tree, null, opId);
        await entered.Task;

        service.ClearOperation(opId);
        release.TrySetResult();

        using var doc = await executeTask;
        doc.RootElement.ValueKind.ShouldBe(JsonValueKind.Array);
    }

    [Fact]
    public async Task DifferentOperationIds_DoNotShareTableAccessMemo()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id"]);

        await fixture.Service.ExecuteAsync(Caller(), tree, null, "op-A");
        await fixture.Service.ExecuteAsync(Caller(), tree, null, "op-B");

        await fixture.Resolver.Received(2).ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal?>(), Authors, Arg.Any<IReadOnlyList<string>?>(),
            Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task SameOperationId_DifferentPrincipals_DoNotShareTableAccessMemo_ResolvesIndependently()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id"]);
        var sameOpId = "shared-op-id";

        var userA = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("objectSid", "S-1-5-21-USER-A")
        }, "TestAuth"));

        var userB = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("objectSid", "S-1-5-21-USER-B")
        }, "TestAuth"));

        await fixture.Service.ExecuteAsync(userA, tree, null, sameOpId);
        await fixture.Service.ExecuteAsync(userB, tree, null, sameOpId);

        // SQL2-13: Both users must have their table access resolved independently, never sharing a cached decision
        await fixture.Resolver.Received(2).ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal?>(), Authors, Arg.Any<IReadOnlyList<string>?>(),
            Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task SameOperationId_DifferentUsers_AuditsSeparatelyPerUser()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id"]);
        var sameOpId = "shared-op-id-users";

        var user1 = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("objectSid", "S-1-5-21-USER-1")
        }, "TestAuth"));

        var user2 = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("objectSid", "S-1-5-21-USER-2")
        }, "TestAuth"));

        await fixture.Service.ExecuteAsync(user1, tree, null, sameOpId);
        await fixture.Service.ExecuteAsync(user2, tree, null, sameOpId);

        // SQL2-13: Auditing must record both users separately, never suppressing the second user
        await fixture.Audit.Received(2).RecordAuditEventAsync(
            Arg.Is<AuditLogEntry>(e => e.EventType != Autheris.Domain.Audit.AuditEventTypes.GraphQlTreeStatement), Arg.Any<CancellationToken>());
    }

    // ---- Issue #151 WP-151-5: composite-key relations ----

    private static readonly TableIdentifier Orders = new("blog", "main", "orders");
    private static readonly TableIdentifier Lines = new("blog", "main", "lines");
    private static readonly (string, string)[] OrderColumns = [("id", "integer"), ("k1", "integer"), ("k2", "integer"), ("k3", "integer"), ("name", "text")];
    private static readonly (string, string)[] LineColumns = [("id", "integer"), ("p1", "integer"), ("p2", "integer"), ("p3", "integer"), ("label", "text")];

    private Fixture CreateComposite(
        Dictionary<string, ColumnAccessLevel>? orderAccess = null,
        Dictionary<string, ColumnAccessLevel>? lineAccess = null,
        IRowPolicy? orderFilter = null,
        IRowPolicy? lineFilter = null) =>
        Create(a =>
        {
            var orders = Meta(Orders, "blog", OrderColumns);
            var lines = Meta(Lines, "blog", LineColumns);
            a[Orders] = new ResolvedTableAccess(orders,
                TypedTreeRowPolicy.Allowed(Orders, orderAccess ?? new Dictionary<string, ColumnAccessLevel>(), orderFilter), new Sid("S-1-5-21-DAVID"), Caller());
            a[Lines] = new ResolvedTableAccess(lines,
                TypedTreeRowPolicy.Allowed(Lines, lineAccess ?? new Dictionary<string, ColumnAccessLevel>(), lineFilter), new Sid("S-1-5-21-DAVID"), Caller());
        });

    private static TreeQueryNode OrdersWithLines(int keys) => new(Orders, ["id", "name"])
    {
        Relations = [new TreeRelationNode("lines", new[] { "k1", "k2", "k3" }[..keys], new[] { "p1", "p2", "p3" }[..keys], true,
            new TreeQueryNode(Lines, ["label"]) { OrderBy = [new TreeOrder("id")] })],
        OrderBy = [new TreeOrder("id")]
    };

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(1, true, ColumnAccessLevel.Deny)]
    [InlineData(2, true, ColumnAccessLevel.Deny)]
    [InlineData(3, true, ColumnAccessLevel.Deny)]
    [InlineData(1, true, ColumnAccessLevel.Mask)]
    [InlineData(2, true, ColumnAccessLevel.Mask)]
    [InlineData(3, true, ColumnAccessLevel.Mask)]
    [InlineData(1, false, ColumnAccessLevel.Deny)]
    [InlineData(2, false, ColumnAccessLevel.Deny)]
    [InlineData(3, false, ColumnAccessLevel.Deny)]
    [InlineData(1, false, ColumnAccessLevel.Mask)]
    [InlineData(2, false, ColumnAccessLevel.Mask)]
    [InlineData(3, false, ColumnAccessLevel.Mask)]
    public async Task CompositeRelation_AnyKeyPositionMasked_FailsClosed(int position, bool parentSide, ColumnAccessLevel level)
    {
        // SEC-REL151-11 / T-REL151-02: a masked or denied key column at any position, on either side, fails the whole relation.
        var restricted = new Dictionary<string, ColumnAccessLevel> { [(parentSide ? "k" : "p") + position] = level };
        var fixture = CreateComposite(
            orderAccess: parentSide ? restricted : null,
            lineAccess: parentSide ? null : restricted);

        if (level == ColumnAccessLevel.Mask)
        {
            var ex = await Should.ThrowAsync<FilterOnMaskedColumnException>(() => fixture.ExecuteAsync(Caller(), OrdersWithLines(3), null));
            ex.ErrorCode.ShouldBe("FILTER_ON_MASKED_COLUMN");
        }
        else
        {
            await Should.ThrowAsync<GatewayInvalidQueryException>(() => fixture.ExecuteAsync(Caller(), OrdersWithLines(3), null));
        }
        fixture.Factory.Opened.ShouldBe(0);
    }
}
