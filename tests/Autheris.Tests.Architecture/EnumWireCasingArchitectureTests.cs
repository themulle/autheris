using System.Text.RegularExpressions;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Enum wire casing is registered once (ApiJson). A <c>JsonStringEnumConverter</c> anywhere else in production code is either a
/// persisted/audit format (explicit allowlist) or a regression, and the ASP.NET Core HTTP JSON options are only touched in the API project.
/// </summary>
[Trait("Category", "Security")]
public sealed class EnumWireCasingArchitectureTests
{
    private static readonly IReadOnlyDictionary<string, string> Allowlist = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["src/Autheris.Api/Serialization/ApiJson.cs"] = "the single HTTP converter factory",
        ["src/Autheris.Application/Mcp/Services/McpResultJson.cs"] = "MCP results use the same UPPER_SNAKE wire spelling as HTTP (serialize only)",
        ["src/Autheris.Application/Audit/PermissionAuditDetails.cs"] = "audit hash-chain payload keeps PascalCase",
        ["src/Autheris.Domain/Model/TableModels.cs"] = "KeyColumnDirection is a closed ASC/DESC contract",
        ["src/Autheris.Application/Governance/Declarative/ManifestProposalService.cs"] = "persisted proposal diff and manifest keep PascalCase",
        ["src/Autheris.Infrastructure/Persistence/AccessPolicySettingsStore.cs"] = "persisted settings keep camelCase",
        ["src/Autheris.Infrastructure/Persistence/Products/DataProductStoreSql.cs"] = "persisted product definition keeps PascalCase"
    };

    private static readonly Regex Converter = new(@"\bJsonStringEnumConverter\b", RegexOptions.Compiled);

    [Fact]
    public void NoJsonStringEnumConverter_OutsideAllowlist()
    {
        RepositoryScan.ProductionFiles.Count.ShouldBeGreaterThan(0);

        var offenders = RepositoryScan.ProductionFiles
            .Where(f => !Allowlist.ContainsKey(RepositoryScan.Normalize(f.RelativePath)))
            .Where(f => RepositoryScan.CodeLines(f.Text).Any(l => Converter.IsMatch(l)))
            .Select(f => RepositoryScan.Normalize(f.RelativePath))
            .Order(StringComparer.Ordinal)
            .ToList();

        offenders.ShouldBeEmpty("Use ApiJson (HTTP) or add a reasoned allowlist entry (persisted format).");

        foreach (var allowed in Allowlist.Keys)
        {
            RepositoryScan.ProductionFiles.Any(f => RepositoryScan.Normalize(f.RelativePath) == allowed)
                .ShouldBeTrue($"Stale allowlist entry: {allowed}");
        }
    }

    /// <summary>
    /// Methods of the HTTP endpoints and the MCP services that build an anonymous wire object and call <c>ToString()</c> on an enum value in
    /// the same body, with the reason the string is not a wire enum value. Every other such method must use <c>ToWire()</c> (issue #1817).
    /// </summary>
    private static readonly IReadOnlyDictionary<string, string> EnumToStringAllowlist = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["Autheris.Api.Endpoints.AdminWritePrivilegesEndpoints.BuildPrivilegesReport -> Autheris.Domain.Common.DatabaseDialect"] =
            "pre-existing response value outside the #1817 field list; ratchet baseline, migrate with a breaking-change note",
        ["Autheris.Api.Endpoints.CatalogApiEndpoints.PutDatasetDefinitionHandler -> Autheris.Domain.Common.DatabaseDialect"] =
            "persisted source type of the stored table metadata, not a response value",
        ["Autheris.Api.Endpoints.ConsentApiEndpoints.RevokeCatalogGrantAsync -> Autheris.Application.Governance.Requests.GrantRevokeCapacity"] =
            "audit DetailsJson keeps the persisted PascalCase spelling",
        ["Autheris.Api.Endpoints.GovernanceEndpoints.CreateBulkConsentAsync -> Autheris.Domain.Model.MaskingPolicyMode"] =
            "audit DetailsJson keeps the persisted PascalCase spelling; the response maskingMode is pre-existing response value outside the #1817 field list; ratchet baseline, migrate with a breaking-change note",
        ["Autheris.Api.Endpoints.GovernanceEndpoints.DecideProfileAssignmentAsync -> Autheris.Domain.Model.AccessProfileAssignmentStatus"] =
            "single-word members upper-cased, identical to the wire spelling",
        ["Autheris.Api.Endpoints.GovernanceEndpoints.DecideProfileAssignmentAsync -> Autheris.Domain.Model.MaskingPolicyMode"] =
            "audit DetailsJson keeps the persisted PascalCase spelling",
        ["Autheris.Api.Endpoints.GovernanceEndpoints.EvaluateSunsettingAsync -> Autheris.Domain.Model.SunsettingPhase"] =
            "pre-existing response value outside the #1817 field list; ratchet baseline, migrate with a breaking-change note",
        ["Autheris.Api.Endpoints.HealthEndpoints.HandleReadyAsync -> Autheris.Api.Hosting.Warmup.ExecutorGateState"] =
            "operator health probe body, not a client API contract",
        ["Autheris.Api.Endpoints.HealthEndpoints.HandleReadyAsync -> Autheris.Api.Hosting.Warmup.WarmupPhase"] =
            "operator health probe body, not a client API contract",
        ["Autheris.Api.Endpoints.HealthEndpoints.HandleReadyAsync -> Autheris.Application.Mcp.Interfaces.McpSchemaDiscoveryPhase"] =
            "operator health probe body, not a client API contract",
        ["Autheris.Api.Endpoints.ProcedureEndpointRoutes.HandleList -> Autheris.Domain.Model.ProcedureMode"] =
            "documented lower-case procedure mode (also x-autheris-mode in the OpenAPI document)",
        ["Autheris.Api.Endpoints.SystemEndpoints.BuildCatalogDiagnostics -> Autheris.GraphQL.Catalog.CatalogTableOmissionReason"] =
            "operator diagnostics body, not a client API contract",
        ["Autheris.Api.Endpoints.VirtualFilterEndpoints.AuditDeniedAsync -> Autheris.Domain.Security.GatewayRole"] =
            "audit DetailsJson keeps the persisted PascalCase spelling",
        ["Autheris.Api.Endpoints.VirtualFilterEndpoints.ExplanationView -> Autheris.Domain.Common.DatabaseDialect"] =
            "pre-existing response value outside the #1817 field list; ratchet baseline, migrate with a breaking-change note",
        ["Autheris.Api.Endpoints.VirtualFilterEndpoints.ProfileView -> Autheris.Domain.Model.FilterObjectKinds"] =
            "flags value (comma list), no single wire member",
        ["Autheris.Api.Endpoints.VirtualFilterEndpoints.ProfileView -> Autheris.Domain.Model.GranteeType"] =
            "pre-existing response value outside the #1817 field list; ratchet baseline, migrate with a breaking-change note",
        ["Autheris.Application.Mcp.Services.McpDocTools.ExecuteDepositDocumentationAsync -> Autheris.Domain.Model.DocCategory"] =
            "pre-existing response value outside the #1817 field list; ratchet baseline, migrate with a breaking-change note",
        ["Autheris.Application.Mcp.Services.McpDocTools.ExecuteReadDocumentAsync -> Autheris.Domain.Model.DocCategory"] =
            "pre-existing response value outside the #1817 field list; ratchet baseline, migrate with a breaking-change note"
    };

    [Fact]
    public void WireObjects_OfEndpointsAndMcp_DoNotRenderEnumsWithToString()
    {
        var offenders = new SortedSet<string>(StringComparer.Ordinal);
        Scan(typeof(Autheris.Api.Endpoints.AnalyticsEndpoints).Assembly, "Autheris.Api.Endpoints", offenders);
        Scan(typeof(Autheris.Application.Mcp.Services.McpSemanticTools).Assembly, "Autheris.Application.Mcp", offenders);

        offenders.Where(o => !EnumToStringAllowlist.ContainsKey(o)).ShouldBeEmpty(
            "An enum value in an HTTP or MCP wire object uses the UPPER_SNAKE spelling: use ToWire() (EnumWireFormat), not ToString().");
        EnumToStringAllowlist.Keys.Where(k => !offenders.Contains(k)).ShouldBeEmpty("Stale allowlist entry.");
    }

    private static void Scan(System.Reflection.Assembly assembly, string namespacePrefix, SortedSet<string> offenders)
    {
        var module = CecilModuleCache.For(assembly);
        var stack = new Stack<TypeDefinition>(module.Types);
        while (stack.Count > 0)
        {
            var type = stack.Pop();
            foreach (var nested in type.NestedTypes)
            {
                stack.Push(nested);
            }

            var outer = type;
            while (outer.DeclaringType is not null)
            {
                outer = outer.DeclaringType;
            }

            if (!(outer.Namespace ?? string.Empty).StartsWith(namespacePrefix, StringComparison.Ordinal))
            {
                continue;
            }

            foreach (var method in type.Methods)
            {
                if (!method.HasBody)
                {
                    continue;
                }

                var instructions = method.Body.Instructions;
                if (!instructions.Any(static i => i.OpCode.Code == Code.Newobj && i.Operand is MethodReference ctor
                        && ctor.DeclaringType.Name.StartsWith("<>f__AnonymousType", StringComparison.Ordinal)))
                {
                    continue;
                }

                for (var i = 1; i < instructions.Count; i++)
                {
                    if (instructions[i].OpCode.Code is not (Code.Call or Code.Callvirt) ||
                        instructions[i].Operand is not MethodReference { Name: "ToString", Parameters.Count: 0 } target ||
                        target.DeclaringType.FullName is not ("System.Object" or "System.Enum" or "System.ValueType"))
                    {
                        continue;
                    }

                    var previous = instructions[i - 1];
                    if (previous.OpCode.Code is Code.Constrained or Code.Box &&
                        previous.Operand is TypeReference receiver &&
                        IsEnum(receiver))
                    {
                        offenders.Add($"{outer.FullName}.{SourceMethodName(type, method)} -> {receiver.FullName}");
                    }
                }
            }
        }
    }

    /// <summary>The source method a body belongs to, stable across compiles: lambdas, local functions and state machines name it in angle brackets.</summary>
    private static string SourceMethodName(TypeDefinition type, MethodDefinition method)
    {
        foreach (var name in new[] { method.Name, type.Name })
        {
            if (name.StartsWith('<') && name.IndexOf('>', StringComparison.Ordinal) is > 1 and var end)
            {
                return name[1..end];
            }
        }

        return method.Name;
    }

    private static bool IsEnum(TypeReference type)
    {
        try
        {
            return type.Resolve()?.IsEnum == true;
        }
        catch (AssemblyResolutionException)
        {
            return false;
        }
    }

    [Fact]
    public void HttpJsonOptions_OnlyReferencedInApi()
    {
        RepositoryScan.ProductionFiles.Count.ShouldBeGreaterThan(0);

        var offenders = RepositoryScan.ProductionFiles
            .Where(f => !RepositoryScan.Normalize(f.RelativePath).StartsWith("src/Autheris.Api/", StringComparison.Ordinal))
            .Where(f => RepositoryScan.CodeLines(f.Text).Any(l =>
                l.Contains("Microsoft.AspNetCore.Http.Json", StringComparison.Ordinal)
                || l.Contains("ConfigureHttpJsonOptions", StringComparison.Ordinal)))
            .Select(f => RepositoryScan.Normalize(f.RelativePath))
            .Order(StringComparer.Ordinal)
            .ToList();

        offenders.ShouldBeEmpty();
    }
}
