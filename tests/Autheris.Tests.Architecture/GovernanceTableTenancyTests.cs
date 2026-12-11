using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1794: <see cref="GovernanceGlobalTables"/> is verified against the governance base and steps of both engines. A table without a
/// tenant column is either global (platform-wide or <c>scope</c>-keyed) or parent-scoped; a table with a tenant column is never global.
/// A new tenant-less table fails here until it is classified.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernanceTableTenancyTests
{
    private static readonly string[] TenantColumns = ["tenant_id", "owner_tenant_id", "tenant_key"];

    private static bool HasTenantColumn(GovernanceDdlTable table) => TenantColumns.Any(table.HasColumn);

    private static HashSet<string> ParentScopedTables() =>
        GovernanceGlobalTables.ParentScoped.Select(p => p.Table).ToHashSet(StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void Global_allowlist_equals_tenantless_tables_of_the_base_minus_parent_scoped()
    {
        var parentScoped = ParentScopedTables();
        var expected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var engine in GovernanceDdlScan.Engines)
        {
            var tables = GovernanceDdlScan.Tables(engine);
            tables.Count.ShouldBeGreaterThan(90, $"the {engine} DDL scan must find the governance tables (negative control)");
            expected.UnionWith(tables.Values.Where(t => !HasTenantColumn(t) && !parentScoped.Contains(t.Name)).Select(t => t.Key));
        }

        var missing = expected.Except(GovernanceGlobalTables.All, StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal).ToList();
        var stale = GovernanceGlobalTables.All.Except(expected, StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal).ToList();
        missing.ShouldBeEmpty("Tables without a tenant column must be classified in GovernanceGlobalTables (global or parent-scoped): " + string.Join(", ", missing));
        stale.ShouldBeEmpty("GovernanceGlobalTables lists tables that do not exist or have a tenant column: " + string.Join(", ", stale));
    }

    [Fact]
    public void No_table_with_a_tenant_column_is_global()
    {
        var parentScoped = ParentScopedTables();
        foreach (var engine in GovernanceDdlScan.Engines)
        {
            var tenantTables = GovernanceDdlScan.Tables(engine).Values.Where(HasTenantColumn).Select(t => t.Key).ToList();
            tenantTables.ShouldNotBeEmpty("the DDL scan must find tenant-scoped tables (negative control)");
            tenantTables.Where(GovernanceGlobalTables.IsGlobal).ShouldBeEmpty();
            tenantTables.Where(parentScoped.Contains).ShouldBeEmpty();
        }

        GovernanceGlobalTables.IsGlobal("lineage_graph_state").ShouldBeFalse("tenant_key is a tenant column");
        GovernanceGlobalTables.IsGlobal("webhook_outbox").ShouldBeFalse("owner_tenant_id is a tenant column");
    }

    [Fact]
    public void Scope_keyed_tables_have_a_scope_column_and_no_tenant_column()
    {
        var scopeKeyed = GovernanceGlobalTables.All.Where(GovernanceGlobalTables.IsScopeKeyed).ToList();
        scopeKeyed.Count.ShouldBe(4);
        foreach (var engine in GovernanceDdlScan.Engines)
        {
            var tables = GovernanceDdlScan.Tables(engine);
            foreach (var name in scopeKeyed)
            {
                tables[name].HasColumn("scope").ShouldBeTrue($"{engine} {name}");
                HasTenantColumn(tables[name]).ShouldBeFalse($"{engine} {name}");
            }

            tables.Values.Where(t => t.HasColumn("scope")).Select(t => t.Key).Where(t => !GovernanceGlobalTables.IsScopeKeyed(t))
                .ShouldBeEmpty("a new table uses tenant_id, not scope");
        }
    }

    [Fact]
    public void Parent_scoped_tables_reference_a_tenant_scoped_parent()
    {
        GovernanceGlobalTables.ParentScoped.ShouldNotBeEmpty();
        foreach (var engine in GovernanceDdlScan.Engines)
        {
            var tables = GovernanceDdlScan.Tables(engine);
            foreach (var (child, parent, column) in GovernanceGlobalTables.ParentScoped)
            {
                tables[child].HasColumn(column).ShouldBeTrue($"{engine} {child}.{column}");
                HasTenantColumn(tables[child]).ShouldBeFalse($"{engine} {child} has its own tenant column; it is not parent-scoped");
                tables[parent].HasColumn("tenant_id").ShouldBeTrue($"{engine} parent {parent} of {child}");
            }
        }

        foreach (var (child, _, _) in GovernanceGlobalTables.ParentScoped)
        {
            GovernanceGlobalTables.IsGlobal(child).ShouldBeFalse();
            Should.Throw<ArgumentException>(() => TenantScope.RequireTenant((TenantId?)null, child));
            Should.Throw<ArgumentException>(() => TenantScope.RequireTenantString(" ", child));
        }
    }
}
