using System.Collections.Immutable;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance;

public sealed class RequiredFilterColumnsCatalogTests : IDisposable
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private readonly PostgreSqlGovernanceRepository _repo;
    private string _cs = string.Empty;

    public RequiredFilterColumnsCatalogTests()
    {
        _repo = GovernanceTestDatabase.CreateRepository(Substitute.For<IEpochValidationService>(), out var connectionString);
        _cs = connectionString;
    }

    public void Dispose() => _repo.Dispose();

    private static TableMetadata Meta(
        TableIdentifier id,
        ImmutableArray<string> requiredFilters,
        IReadOnlyList<string>? columns = null)
    {
        var cols = columns ?? ["tenant_id", "order_id", "created_at"];
        return new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                DisplayName = id.TableName,
                RequiredFilterColumns = requiredFilters
            },
            Columns = cols.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
        };
    }

    [Fact]
    public async Task RequiredFilterColumns_RoundTrip_PostgreSql_StoresAndLoads()
    {
        var meta = Meta(Orders, ["tenant_id", "order_id"]);
        await _repo.UpsertTableMetadataAsync(meta);

        var loaded = await _repo.GetTableMetadataAsync(Orders);
        loaded.ShouldNotBeNull();
        loaded.RequiredFilterColumns.Length.ShouldBe(2);
        loaded.RequiredFilterColumns[0].ShouldBe("tenant_id");
        loaded.RequiredFilterColumns[1].ShouldBe("order_id");
    }

    [Fact]
    public async Task RequiredFilterColumns_EmptyOrNull_DefaultsToEmptyList()
    {
        var meta = Meta(Orders, ImmutableArray<string>.Empty);
        await _repo.UpsertTableMetadataAsync(meta);

        var loaded = await _repo.GetTableMetadataAsync(Orders);
        loaded.ShouldNotBeNull();
        loaded.RequiredFilterColumns.ShouldBeEmpty();
    }

    [Fact]
    public async Task RequiredFilterColumns_CasePreserved_NormalizedCaseInsensitive()
    {
        var meta = Meta(Orders, ["Tenant_Id"]);
        await _repo.UpsertTableMetadataAsync(meta);

        var loaded = await _repo.GetTableMetadataAsync(Orders);
        loaded.ShouldNotBeNull();
        loaded.RequiredFilterColumns.Length.ShouldBe(1);
        loaded.RequiredFilterColumns[0].ShouldBe("Tenant_Id");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task T_SEC_163_01_Catalog_MalformedJson_ThrowsAndBlocksTableAccess()
    {
        var meta = Meta(Orders, ["tenant_id"]);
        await _repo.UpsertTableMetadataAsync(meta);

        // Corrupt the json in the database directly
        using (var rawConn = new Npgsql.NpgsqlConnection(_cs))
        {
            await rawConn.OpenAsync();
            using var cmd = rawConn.CreateCommand();
            cmd.CommandText = "UPDATE TABLES SET required_filter_columns_json = '{corrupted:json[' WHERE table_name = 'orders'";
            await cmd.ExecuteNonQueryAsync();
        }

        // Create a new repository instance against the same database to ensure cache-free read
        var freshOptions = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = _cs }
        });
        using var freshRepo = GovernanceStoreFactory.CreatePostgreSql(Substitute.For<IEpochValidationService>(), freshOptions);
        // A stored definition that cannot be read makes the table unavailable (fail closed, no parse detail to the caller).
        await Should.ThrowAsync<TableMetadataUnavailableException>(() => freshRepo.GetTableMetadataAsync(Orders));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task T_SEC_163_02_Catalog_NonExistentColumnInRequiredList_FailsClosed()
    {
        // Table schema has columns: [tenant_id, order_id, created_at]
        // But required filter specifies: non_existent_column
        var meta = Meta(Orders, ["non_existent_column"]);

        await Should.ThrowAsync<CatalogValidationException>(() => _repo.UpsertTableMetadataAsync(meta));
    }
}
