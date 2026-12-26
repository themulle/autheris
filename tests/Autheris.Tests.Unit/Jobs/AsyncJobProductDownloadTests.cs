namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The result of a job over a data product can be downloaded while a new read would return rows of the same state of the product. A class or
/// mask of a base column counts at once, before the stored product takes it over.
/// </summary>
[Trait("Category", "Security")]
public sealed class AsyncJobProductDownloadTests : IDisposable
{
    private static readonly TableIdentifier BaseTable = new("sales", "dbo", "orders");
    private readonly string _directory = Directory.CreateTempSubdirectory("autheris-job-product-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Theory]
    [InlineData("nothing", StatusCodes.Status200OK)]
    [InlineData("base column masked", StatusCodes.Status403Forbidden)]
    [InlineData("base column classified", StatusCodes.Status403Forbidden)]
    [InlineData("base table inactive", StatusCodes.Status403Forbidden)]
    public async Task Download_FollowsTheBaseColumnsOfTheProduct(string change, int status)
    {
        var product = new DataProduct(
            Guid.NewGuid(), "shared", "orders", DataProductKind.View, "select 1", "h1", [BaseTable],
            [new DataProductColumn("id", "int", ProductColumnClass.NonPii, [new ColumnLineage(BaseTable, "id")], null, null)],
            new Sid("S-1-5-21-1-1"), ProductCreatorAuthority.BaseOwner, DataProductStatus.Active, null, new LoadSettings(LoadMode.Live), ProductLimits.Default, null);
        var identity = ProductSource.ObjectOf("shared", "orders");
        var tables = new InMemoryTableMetadataRepository(
            new TableMetadata
            {
                Identifier = identity,
                Table = new Table { Id = product.Id, SourceName = identity.Domain, SchemaName = identity.Schema, TableName = identity.TableName, IsActive = true },
                Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
            },
            new TableMetadata
            {
                Identifier = BaseTable,
                Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders", IsActive = change != "base table inactive" },
                Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
            });
        var decision = TableAccessDecision.Allowed(identity, new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear })
            with { ProductBinding = ProductResultBinding.Of(product) };
        var column = new CatalogColumnInfo("id", "int", IsPii: change == "base column classified") { Protection = change == "base column masked" ? "REDACT" : null };
        await using var services = new ServiceCollection()
            .AddLogging()
            .AddSingleton<IAccessDecisionPoint>(new SameDecision(decision))
            .AddSingleton<ITableMetadataRepository>(tables)
            .AddSingleton(NullFake.Create<IDataProductRepository>((m, _) =>
                m.Name == nameof(IDataProductRepository.GetProductAsync) ? Task.FromResult<DataProduct?>(product) : NullFake.UseDefault))
            .AddSingleton<IProductBaseObjectCheck>(new ProductBaseObjectCheck(tables))
            .AddSingleton<IProductCatalogColumns>(new Columns(column))
            .BuildServiceProvider();
        var manager = new AsyncQueryJobManager(
            new InMemoryAuditLogRepository(), options: Options.Create(new GatewayOptions { AsyncJobs = new AsyncJobOptions { ScratchDirectory = _directory } }));
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2"), GroupResolutionClaims.CreateMarker(), GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)], "Test"));
        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT id FROM products.shared.orders", Format: "json"), user);
        var path = Path.Combine(_directory, $"{job.JobId}.json");
        await File.WriteAllTextAsync(path, """[{"id":1}]""");
        manager.UpdateJob(job with
        {
            State = AsyncJobState.Completed, CompletedAt = DateTimeOffset.UtcNow, ResultFilePath = path, SubmittedTableSnapshots = await JobPolicyRecords.OfAsync(tables, decision)
        });
        var context = new DefaultHttpContext { User = user, RequestServices = services };
        context.Response.Body = new MemoryStream();

        var result = await AsyncJobEndpoints.DownloadJobResultHandler(job.JobId, manager, context, CancellationToken.None);
        await result.ExecuteAsync(context);

        context.Response.StatusCode.ShouldBe(status);

        // A caller of the manager that cannot tell the state of the product gets no result.
        await Should.ThrowAsync<GatewayForbiddenException>(() => manager.GetJobResultStreamAsync(job.JobId, user, services.GetRequiredService<IAccessDecisionPoint>(), tables));
    }

    private sealed class SameDecision(TableAccessDecision decision) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) => ValueTask.FromResult(decision);

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class Columns(CatalogColumnInfo column) : IProductCatalogColumns
    {
        public Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogColumnInfo>?>([column]);
    }
}
