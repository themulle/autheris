using System.Linq;
using System.Security.Claims;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Procedures;

/// <summary>Hidden and unknown procedures answer and audit alike on REST and MCP.</summary>
[Trait("Category", "Security")]
public partial class ProcedureExecutionSecurityTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task Rest_HiddenAndUnknownProcedure_Indistinguishable_SEC_PROC_09()
    {
        var hidden = Active();
        DenyConsent(hidden);
        var unknown = Active();

        var hiddenResponse = await CallRoute(hidden.Create(), post: false, "get_orders", "customer_id=7", null);
        var unknownResponse = await CallRoute(unknown.Create(), post: false, "nope", "customer_id=7", null);

        hiddenResponse.Status.ShouldBe(404);
        unknownResponse.ShouldBe(hiddenResponse);
        AssertSameDenialAudit(hidden, unknown);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp_HiddenAndUnknownProcedure_Indistinguishable_SEC_PROC_09()
    {
        var hidden = Active();
        DenyConsent(hidden);
        var unknown = Active();

        string hiddenResult = await CallMcpAsync(hidden, "get_orders");
        string unknownResult = await CallMcpAsync(unknown, "nope");

        hiddenResult.ShouldContain("\"code\":\"RESOURCE_NOT_FOUND\"");
        unknownResult.ShouldBe(hiddenResult);
        AssertSameDenialAudit(hidden, unknown);
    }

    private static async Task<string> CallMcpAsync(Env env, string name)
    {
        var service = env.Create();
        var handler = new global::Autheris.Application.Mcp.Services.McpToolExecutionHandler(
            Dummy<global::Autheris.Application.Sql.Interfaces.IGovernedSqlExecutionService>(),
            Dummy<global::Autheris.Application.DataSources.Interfaces.IGovernedDataQueryService>(),
            Dummy<global::Autheris.Application.Catalog.Interfaces.ICatalogDiscoveryService>(),
            Dummy<global::Autheris.Application.Mcp.Interfaces.IApiDispatcherService>(),
            Dummy<global::Autheris.Application.Lineage.ILineageGraphStore>(),
            Dummy<ITableMetadataRepository>(),
            procedureCatalog: new ProcedureCatalog(env.Registry, service),
            procedureExecutionService: service);
        var tool = global::Autheris.Application.Mcp.Services.McpDatasetTools.Definitions()
            .Single(t => t.Name == global::Autheris.Application.Mcp.Services.McpDatasetTools.CallProcedure);
        var session = new McpSessionContext("s", "u", Tenant.Value, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-5-21-1001");
        return await handler.ExecuteToolAsync(tool, "{\"procedure_name\":\"" + name + "\",\"arguments\":{\"customer_id\":7}}", session, CancellationToken.None);
    }

    /// <summary>
    /// #1705: a missing procedure runs the visibility stage against a never-visible placeholder, so it reads catalog metadata,
    /// consents and the consent resolution exactly as often as an existing procedure without a grant (counted, never timed).
    /// </summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task Rest_and_Mcp_missing_and_ungranted_procedures_do_the_same_visibility_work()
    {
        var restHidden = Active();
        DenyConsent(restHidden);
        var restUnknown = Active();
        var hiddenResponse = await CallRoute(restHidden.Create(), post: false, "get_orders", "customer_id=7", null);
        var unknownResponse = await CallRoute(restUnknown.Create(), post: false, "nope", "customer_id=7", null);
        unknownResponse.ShouldBe(hiddenResponse);
        AssertSameVisibilityWork(restHidden, restUnknown);

        var mcpHidden = Active();
        DenyConsent(mcpHidden);
        var mcpUnknown = Active();
        (await CallMcpAsync(mcpUnknown, "nope")).ShouldBe(await CallMcpAsync(mcpHidden, "get_orders"));
        AssertSameVisibilityWork(mcpHidden, mcpUnknown);
    }

    private static void AssertSameVisibilityWork(Env hidden, Env unknown)
    {
        int Reads(object substitute) => NSubstitute.SubstituteExtensions.ReceivedCalls(substitute).Count();

        Reads(hidden.Tables).ShouldBeGreaterThan(0);
        Reads(hidden.Resolution).ShouldBeGreaterThan(0);
        Reads(unknown.Tables).ShouldBe(Reads(hidden.Tables));
        Reads(unknown.Consents).ShouldBe(Reads(hidden.Consents));
        Reads(unknown.Resolution).ShouldBe(Reads(hidden.Resolution));
        NSubstitute.SubstituteExtensions.ReceivedCalls(unknown.Invoker).ShouldBeEmpty();
    }

    /// <summary>A dependency the call_procedure path never touches; any call fails loudly.</summary>
    private static T Dummy<T>() where T : class => System.Reflection.DispatchProxy.Create<T, UnusedProxy>();

    public class UnusedProxy : System.Reflection.DispatchProxy
    {
        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args) => throw new NotSupportedException();
    }

    private static void AssertSameDenialAudit(Env hidden, Env unknown)
    {
        hidden.AuditEntries.Count.ShouldBe(1);
        unknown.AuditEntries.Count.ShouldBe(1);
        unknown.AuditEntries[0].EventType.ShouldBe(hidden.AuditEntries[0].EventType);
        unknown.AuditEntries[0].Decision.ShouldBe(hidden.AuditEntries[0].Decision);
        unknown.AuditEntries[0].TenantId.ShouldBe(hidden.AuditEntries[0].TenantId);
        unknown.AuditEntries[0].ActorSid.ShouldBe(hidden.AuditEntries[0].ActorSid);
    }
}
