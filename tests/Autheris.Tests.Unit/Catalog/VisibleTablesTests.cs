namespace Autheris.Tests.Unit.Catalog;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Services;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Sql;
using Shouldly;
using Xunit;

/// <summary>
/// Every consumer of <c>CatalogVisibility.VisibleTablesAsync</c> (Trino, Arrow Flight SQL, Iceberg, guardrail, <c>describe_my_access</c>, MCP)
/// shares one rule: administrators see the whole catalog, everybody else only consented tables.
/// </summary>
[Trait("Category", "Security")]
public sealed class VisibleTablesTests
{
    private static readonly TableMetadata OrdersA = Wp0.Table("sales", "orders_a", columns: ["id"]);
    private static readonly TableMetadata InvoicesB = Wp0.Table("sales", "invoices_b", columns: ["id"]);
    private static readonly TableMetadata Countries = Wp0.Table("ref", "countries", columns: ["code"]);

    private static Task<IReadOnlyList<TableMetadata>> VisibleAsync(ClaimsPrincipal user)
    {
        var consents = Wp0.Consents(
            Wp0.Allow(InvoicesB.Identifier, "S-B-OWNER"),
            Wp0.Allow(OrdersA.Identifier, "S-A-OWNER"),
            Wp0.Allow(Countries.Identifier, "S-OTHER"));
        return CatalogVisibility.VisibleTablesAsync([OrdersA, InvoicesB, Countries], user, consents, contract: null, default);
    }

    private static string[] Names(IEnumerable<TableMetadata> tables) => tables.Select(t => t.Identifier.TableName).OrderBy(n => n).ToArray();

    [Fact]
    public async Task GovernanceAdmin_SeesEverything()
        => Names(await VisibleAsync(Wp0.User("S-ADM", ["GovernanceAdmin"]))).ShouldBe(["countries", "invoices_b", "orders_a"]);

    [Fact]
    public async Task GatewayAdmin_SeesEverything()
        => Names(await VisibleAsync(Wp0.User("root", ["GatewayAdmin"]))).ShouldBe(["countries", "invoices_b", "orders_a"]);

    [Fact]
    public async Task Subject_SeesOnlyConsentedTables()
        => Names(await VisibleAsync(Wp0.User("S-B-OWNER"))).ShouldBe(["invoices_b"]);

    [Fact]
    public async Task TrinoShowTables_FollowsTheSameRule()
    {
        var tables = Wp0.Tables(OrdersA, InvoicesB);
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(OrdersA, InvoicesB);
        var consents = Wp0.Consents(Wp0.Allow(InvoicesB.Identifier, "S-B-OWNER"));

        var owner = await TrinoMetadataQueryHandler.TryExecuteAsync("SHOW TABLES FROM sales.dbo", Wp0.User("S-B-OWNER"), tables, consents, Wp0.Options(), null, visibility);
        owner!.Rows.Select(r => r["Table"]?.ToString()).ShouldBe(["invoices_b"]);

        var admin = await TrinoMetadataQueryHandler.TryExecuteAsync("SHOW TABLES FROM sales.dbo", Wp0.User("S-ADM", ["GovernanceAdmin"]), tables, consents, Wp0.Options(), null, visibility);
        admin!.Rows.Select(r => r["Table"]?.ToString()).ShouldBe(["orders_a", "invoices_b"], ignoreOrder: true);
    }
}
