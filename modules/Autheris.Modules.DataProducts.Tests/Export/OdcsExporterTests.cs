namespace Autheris.Modules.DataProducts.Tests.Export;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Export;
using Autheris.Modules.DataProducts.Tests.Import;
using Autheris.Modules.DataProducts.Tests.Results;
using Shouldly;

/// <summary>The export shows a caller the columns and texts that discovery shows this caller, and no more.</summary>
[Trait("Category", "Security")]
public sealed class OdcsExporterTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Id = new("acme", "clinic", "patients");

    private static StoredAssertion Rule(string id, string? column, string text) =>
        new(id, AssertionType.SqlExpression, column, $$"""{"description":"{{text}}","expression":"SELECT {{text}}"}""", AssertionSeverity.Critical);

    private static DiscoveryColumn Column(string name, DiscoveryColumnState state, string? description) => new(name, null, "text", description, false, false, state, null);

    private static async Task<string?> ExportAsync(bool admin, DiscoveryObject? seen)
    {
        var metadata = new TableMetadata
        {
            Identifier = Id,
            Table = new Table { SourceName = Id.Domain, SchemaName = Id.Schema, TableName = Id.TableName },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "text", Description = "key text" },
                new TableColumn { ColumnName = "city", DataType = "text", Description = "city text" },
                new TableColumn { ColumnName = "status", DataType = "text", Description = "withheld text" },
                new TableColumn { ColumnName = "secret", DataType = "text", Description = "denied text" },
            ],
        };
        var tables = Stub.Of<ITableMetadataRepository>(
            ("GetActiveTableIdentifierAsync", _ => Task.FromResult<TableIdentifier?>(Id)),
            ("GetStructuralTableMetadataAsync", _ => Task.FromResult<TableMetadata?>(metadata)));
#pragma warning disable CA2012 // The proxy hands the value task to its one caller.
        var discovery = Stub.Of<IDiscoveryService>(
            ("GetAsync", _ => ValueTask.FromResult(seen)),
            ("ResolveVisibleColumnsAsync", _ => ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>>(
                seen is null ? [] : new Dictionary<TableIdentifier, IReadOnlySet<string>> { [Id] = new HashSet<string>(["id", "city", "status"], StringComparer.OrdinalIgnoreCase) })));
#pragma warning restore CA2012
        var contracts = new FakeContractStore().With(new StoredContract(
            "c", DataContractKeys.TableKey(Id), Id.Domain, Id.Schema, Id.TableName, "1.0.0", DataContractStatus.Active, ContractEnforcement.Warn,
            [Rule("rows", null, "table rule"), Rule("city.known", "city", "city rule"), Rule("status.known", "STATUS", "withheld rule"), Rule("secret.known", "secret", "denied rule")],
            "S-1", T0, T0));
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim("user_sid", "S-1"), .. admin ? new[] { new Claim(ClaimTypes.Role, "GovernanceAdmin") } : []], "TestAuth"));
        return await new OdcsExporter(tables, discovery, contracts).ExportAsync("acme.clinic.patients", user, default);
    }

    private static readonly DiscoveryObject Seen = new(
        DiscoveryObjectKind.Table, Id.Domain, Id.Schema, Id.TableName, null, null, "INTERNAL", [], [], DiscoveryAccessState.Granted, null,
        [
            Column("id", DiscoveryColumnState.Clear, "key text"),
            Column("city", DiscoveryColumnState.Masked, "city text"),
            Column("status", DiscoveryColumnState.Masked, null),
            Column("secret", DiscoveryColumnState.NoAccess, null),
        ],
        null, false, false)
    {
        HiddenTextColumns = new HashSet<string>(["status"], StringComparer.OrdinalIgnoreCase),
    };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_column_whose_texts_are_withheld_is_exported_without_description_and_rules(bool admin)
    {
        var yaml = (await ExportAsync(admin, Seen))!;

        yaml.ShouldContain("name: \"status\"");
        yaml.ShouldNotContain("withheld");
        yaml.ShouldNotContain("status.known");
        yaml.ShouldNotContain("denied");
        yaml.ShouldNotContain("secret");
        foreach (var expected in new[] { "key text", "city text", "city rule", "table rule" })
        {
            yaml.ShouldContain(expected);
        }
    }

    [Fact]
    public async Task A_table_the_caller_does_not_see_has_no_export()
    {
        (await ExportAsync(true, null)).ShouldBeNull();
    }
}
