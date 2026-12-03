namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>One visibility path and one governed table set for REST, MCP, the catalog and the AI guardrail.</summary>
public sealed class ProcedureCatalogTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly ClaimsPrincipal User = new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1001")], "test"));

    private static ProcedureDefinition Definition(string name, string? resultTable = "sales.orders") =>
        TestProcedureYaml.Definition($"name: {name}\nprocedure: api.usp_{name}\n") with { ResultTable = resultTable };

    private static ProcedureValidationResult Validation(params string[] referenced) =>
        new(true, [], [], referenced, new Dictionary<string, string>());

    [Fact]
    [Trait("Category", "Security")]
    public async Task ListVisible_OmitsInactiveInvisibleAndFailedEvaluation_SEC_PROC_09()
    {
        var registry = new InMemoryProcedureRegistry();
        foreach (string name in new[] { "ok", "hidden", "boom", "pending" })
        {
            registry.Register(Definition(name));
        }

        foreach (string name in new[] { "ok", "hidden", "boom" })
        {
            registry.MarkActive(name, Validation());
        }

        var execution = new VisibilityStub(p => p.Definition.Name switch
        {
            "ok" => Task.FromResult(true),
            "boom" => Task.FromException<bool>(new InvalidOperationException("evaluation failed")),
            _ => Task.FromResult(false)
        });

        var visible = await new ProcedureCatalog(registry, execution).ListVisibleAsync(User, Tenant, CancellationToken.None);

        visible.Select(v => v.Definition.Name).ShouldBe(["ok"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FindVisible_UnknownAndInvisible_ReturnSameNull_SEC_PROC_09()
    {
        var registry = new InMemoryProcedureRegistry();
        registry.Register(Definition("hidden"));
        registry.MarkActive("hidden", Validation());
        registry.Register(Definition("pending"));
        var execution = new VisibilityStub(_ => Task.FromResult(false));
        var catalog = new ProcedureCatalog(registry, execution);

        (await catalog.FindVisibleAsync("unknown", User, Tenant, CancellationToken.None)).ShouldBeNull();
        (await catalog.FindVisibleAsync("hidden", User, Tenant, CancellationToken.None)).ShouldBeNull();
        (await catalog.FindVisibleAsync("pending", User, Tenant, CancellationToken.None)).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void GovernedTables_ExecutorAndGuardrail_UseSameSet_SEC_PROC_09()
    {
        var registered = new RegisteredProcedure(Definition("p"), ProcedureState.Active, Validation("sales.customers", "SALES.ORDERS"), DateTimeOffset.UtcNow, null);

        registered.GovernedTableKeys().ShouldBe(["sales.customers", "SALES.ORDERS"]);
        registered.GovernedTables().ShouldBe(
        [
            new TableIdentifier("default", "sales", "customers"),
            new TableIdentifier("default", "sales", "orders")
        ]);
    }

    [Fact]
    public void GovernedTables_NonActive_ResultTableOnly()
    {
        var pending = new RegisteredProcedure(Definition("p"), ProcedureState.Pending, Validation("sales.customers"), null, null);

        pending.GovernedTableKeys().ShouldBe(["sales.orders"]);
    }

    [Fact]
    public async Task ListVisible_PreFiltersTenantDomainNameAndMode_BeforeEvaluation()
    {
        var registry = new InMemoryProcedureRegistry();
        registry.Register(Tenant, Definition("sales_read") with { DataSource = "sales", Mode = ProcedureMode.Read });
        registry.MarkActive("sales_read", Validation());
        registry.Register(Tenant, Definition("sales_write") with { DataSource = "sales", Mode = ProcedureMode.Write });
        registry.MarkActive("sales_write", Validation());
        registry.Register(Tenant, Definition("hr_read") with { DataSource = "hr", Mode = ProcedureMode.Read });
        registry.MarkActive("hr_read", Validation());
        registry.Register(new TenantId("tenant-b"), Definition("foreign_read") with { DataSource = "sales", Mode = ProcedureMode.Read });

        var evaluated = new System.Collections.Concurrent.ConcurrentBag<string>();
        var execution = new VisibilityStub(p =>
        {
            evaluated.Add($"{p.Definition.TenantId}:{p.Definition.Name}");
            return Task.FromResult(true);
        });
        var catalog = new ProcedureCatalog(registry, execution);

        var filtered = await catalog.ListVisibleAsync(
            User,
            Tenant,
            new ProcedureVisibilityQuery(Domain: "sales", Mode: ProcedureMode.Read),
            CancellationToken.None);

        filtered.Select(p => p.Definition.Name).ShouldBe(["sales_read"]);
        evaluated.ToArray().ShouldBe([$"{Tenant.Value}:sales_read"]);

        evaluated.Clear();
        var byName = await catalog.ListVisibleAsync(
            User,
            Tenant,
            new ProcedureVisibilityQuery(Name: "sales_read"),
            CancellationToken.None);
        byName.Select(p => p.Definition.Name).ShouldBe(["sales_read"]);
        evaluated.ToArray().ShouldBe([$"{Tenant.Value}:sales_read"]);
    }

    [Fact]
    public async Task ListVisible_EvaluatesMultipleEligibleProcedures_WithBoundedParallelism()
    {
        var registry = new InMemoryProcedureRegistry();
        const int count = 20;
        for (var i = 0; i < count; i++)
        {
            var name = $"proc_{i:D2}";
            registry.Register(Tenant, Definition(name) with { DataSource = "sales" });
            registry.MarkActive(name, Validation());
        }

        var inFlight = 0;
        var maxObserved = 0;
        var enteredSecond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var execution = new VisibilityStub(async _ =>
        {
            var current = Interlocked.Increment(ref inFlight);
            while (true)
            {
                var snapshot = Volatile.Read(ref maxObserved);
                if (current <= snapshot || Interlocked.CompareExchange(ref maxObserved, current, snapshot) == snapshot)
                {
                    break;
                }
            }

            if (current >= 2)
            {
                enteredSecond.TrySetResult();
            }

            await release.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Interlocked.Decrement(ref inFlight);
            return true;
        });

        var catalog = new ProcedureCatalog(registry, execution);
        var listTask = catalog.ListVisibleAsync(User, Tenant, new ProcedureVisibilityQuery(Domain: "sales"), CancellationToken.None);

        await enteredSecond.Task.WaitAsync(TimeSpan.FromSeconds(5));
        release.SetResult();

        var visible = await listTask;
        visible.Count.ShouldBe(count);
        maxObserved.ShouldBeGreaterThan(1);
        maxObserved.ShouldBeLessThanOrEqualTo(ProcedureCatalog.MaxParallelVisibilityChecks);
    }

    [Fact]
    public async Task FindVisible_EvaluatesOnlyMatchingProcedureAmongMany()
    {
        var registry = new InMemoryProcedureRegistry();
        const int total = 40;
        for (var i = 0; i < total; i++)
        {
            var name = $"proc_{i:D2}";
            registry.Register(Tenant, Definition(name) with { DataSource = "sales" });
            registry.MarkActive(name, Validation());
        }

        var evaluated = new List<string>();
        var execution = new VisibilityStub(p =>
        {
            evaluated.Add(p.Definition.Name);
            return Task.FromResult(true);
        });
        var catalog = new ProcedureCatalog(registry, execution);

        var found = await catalog.FindVisibleAsync(
            "proc_17",
            User,
            Tenant,
            new ProcedureVisibilityQuery(Domain: "sales", Mode: ProcedureMode.Read),
            CancellationToken.None);

        found.ShouldNotBeNull();
        found!.Definition.Name.ShouldBe("proc_17");
        evaluated.ShouldBe(["proc_17"]);

        evaluated.Clear();
        var wrongDomain = await catalog.FindVisibleAsync(
            "proc_17",
            User,
            Tenant,
            new ProcedureVisibilityQuery(Domain: "hr", Mode: ProcedureMode.Read),
            CancellationToken.None);

        wrongDomain.ShouldBeNull();
        evaluated.ShouldBeEmpty();
    }

    internal sealed class VisibilityStub(Func<RegisteredProcedure, Task<bool>> visible) : IProcedureExecutionService
    {
        public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => visible(procedure);

        public Task<GovernedProcedureResult> ExecuteAsync(string name, IReadOnlyDictionary<string, object?>? rawInputs, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
