using System.Reflection;
using System.Text.RegularExpressions;
using Autheris.Api.Errors;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1556 (C7): every error code a client channel can emit is in the one <see cref="ErrorCodeRegistry"/>, which backs MCP
/// <c>lookup_error_code</c> and <c>GET /api/v1/docs/errors/{code}</c>. A new code class, exception code constant or literal code
/// at an emitter call fails here until it is registered.
/// </summary>
public sealed class ErrorCodeRegistryCoverageTests
{
    private static readonly Regex CodeFormat = new("^[A-Za-z][A-Za-z0-9_]{2,63}$", RegexOptions.CultureInvariant);

    /// <summary>
    /// Code classes whose values never reach a client as an error code (internal reason codes, operator diagnostics, audit or job
    /// states). Each entry names why.
    /// </summary>
    private static readonly Dictionary<string, string> NonClientCodeClasses = new(StringComparer.Ordinal)
    {
        ["Autheris.Domain.Model.WebhookDeliveryErrorCodes"] = "delivery state of an outbound webhook (outbox row, operator view), not a response code",
        ["Autheris.Domain.Interfaces.CatalogSearchErrorCodes"] = "catalog search warm-up diagnostics (logs, health), not a response code",
        ["Autheris.Application.Governance.Provisioning.UcErrorCodes"] = "Unity Catalog provisioning outcome stored on the grant state and in audit, not a response code",
        ["Autheris.Infrastructure.Databricks.DatabricksErrorCodes"] = "provider failure reasons for logs; clients receive the governed SQL or generic code",
        // Known gap (ratchet): passed to ApiProblems but not on the REST echo allowlist, so ApiErrorCodes.Resolve answers the status default.
        ["Autheris.Application.Policy.Classification.ClassificationAdminErrorCodes"] = "collapsed to the REST status default by ApiErrorCodes.Resolve",
        ["Autheris.Application.Governance.Ownership.DeputyRelationErrorCodes"] = "collapsed to the REST status default by ApiErrorCodes.Resolve"
    };

    /// <summary>Exception code constants that never reach a client (internal faults answered as a generic internal error).</summary>
    private static readonly Dictionary<string, string> NonClientExceptionCodes = new(StringComparer.Ordinal)
    {
        ["Autheris.Domain.Exceptions.AccessProfileTenantIntegrityException"] = "stored-data integrity fault, answered as an internal error",
        ["Autheris.Domain.Exceptions.StoredTenantIntegrityException"] = "stored-data integrity fault, answered as an internal error",
        ["Autheris.Application.Identity.Attributes.CallerAttributeSourceException"] = "attribute source outage; the caller fails closed without this code",
        // Known gap (ratchet): raised as a GraphQL subscription error, masked to INTERNAL_SERVER_ERROR (not on the filter whitelist).
        ["Autheris.Application.Streaming.Services.CdcResyncRequiredException"] = "masked by the GraphQL ErrorSanitizingFilter"
    };

    /// <summary>
    /// Literal codes at an emitter call that the channel itself masks today (ratchet: the list may only shrink). GraphQL codes outside
    /// the ErrorSanitizingFilter whitelist become INTERNAL_SERVER_ERROR; REST codes outside the echo allowlist become the status default.
    /// </summary>
    private static readonly HashSet<string> MaskedLiteralCodes = new(StringComparer.Ordinal)
    {
        "AUTH_NOT_AUTHENTICATED", "AUTH_TENANT_MISMATCH", "AUTH_GROUPS_DEGRADED", "AUTH_TOKEN_EXPIRED", "AUTH_TOKEN_REVOKED",
        "TABLE_IN_QUARANTINE", "FIELD_PERMANENTLY_DECOMMISSIONED", "UPGRADE_REQUIRED", "CDC_RESYNC_REQUIRED",
        "FUNCTIONAL_RIGHT_NOT_CONFERRABLE"
    };

    private static readonly string[] ScannedAssemblies =
    [
        "Autheris.Domain", "Autheris.Application", "Autheris.Infrastructure", "Autheris.GraphQL", "Autheris.Api", "TrinoSqlEngine"
    ];

    // Client emitter call shapes with a literal code argument.
    private static readonly Regex[] EmitterPatterns =
    [
        new(@"\.(?:SetCode|WithCode)\(\s*""(?<code>[^""]+)""", RegexOptions.CultureInvariant),
        new(@"FormatErrorResponse\(\s*""(?<code>[^""]+)""", RegexOptions.CultureInvariant),
        new(@"\b(?:Error|ODataError)\(\s*(?:\d{3}|StatusCodes\.\w+)\s*,\s*""(?<code>[^""]+)""", RegexOptions.CultureInvariant),
        new(@"McpToolError\.Serialize\(\s*""(?<code>[^""]+)""", RegexOptions.CultureInvariant),
        new(@"\berrorName\s*=\s*""(?<code>[^""]+)""", RegexOptions.CultureInvariant),
        new(@"error\s*=\s*new\s*\{\s*code\s*=\s*""(?<code>[^""]+)""", RegexOptions.CultureInvariant),
        new(@"(?:ApiProblems|SafeErrorResults)\.\w+\([^;""()]*?,\s*""(?<code>[A-Z][A-Z0-9_]{2,63})""", RegexOptions.CultureInvariant)
    ];

    // OData results name their code as a named argument (ErrorCode: "..."); only the OData surface is scanned for that shape.
    private static readonly Regex ODataResultCode = new(@"\bErrorCode:\s*""(?<code>[^""]+)""", RegexOptions.CultureInvariant);

    [Fact]
    public void EveryCodeConstant_IsRegistered()
    {
        var missing = new List<string>();
        foreach (var type in ScannedAssemblies.SelectMany(name => Assembly.Load(name).GetTypes()))
        {
            if (type.Name.EndsWith("ErrorCodes", StringComparison.Ordinal) && !NonClientCodeClasses.ContainsKey(type.FullName!))
            {
                foreach (var (field, value) in Constants(type).Where(c => !c.Field.Name.EndsWith("Message", StringComparison.Ordinal)))
                {
                    if (!ErrorCodeRegistry.Instance.Contains(value))
                    {
                        missing.Add($"{type.FullName}.{field.Name} = {value}");
                    }
                }
            }

            if (typeof(Exception).IsAssignableFrom(type) && !NonClientExceptionCodes.ContainsKey(type.FullName!))
            {
                foreach (var (field, value) in Constants(type).Where(c => c.Field.Name is "Code" or "ErrorCode" or "ErrorCodeConst"))
                {
                    if (!ErrorCodeRegistry.Instance.Contains(value))
                    {
                        missing.Add($"{type.FullName}.{field.Name} = {value}");
                    }
                }
            }
        }

        missing.ShouldBeEmpty(
            "Register these codes in the channel that emits them (ApiErrorCodes, McpErrorCodes, GovernedSqlErrorCodes, ODataErrorCodes, the " +
            "GraphQL ErrorSanitizingFilter) or, for a class that never reaches a client, add it to NonClientCodeClasses with the reason:\n" +
            string.Join("\n", missing));
    }

    [Fact]
    public void EveryLiteralEmittedCode_IsRegistered()
    {
        var missing = new List<string>();
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            IEnumerable<Regex> patterns = file.RelativePath.Contains("/OData/", StringComparison.Ordinal) ? EmitterPatterns.Append(ODataResultCode) : EmitterPatterns;
            foreach (var pattern in patterns)
            {
                foreach (Match match in pattern.Matches(file.Text))
                {
                    var code = match.Groups["code"].Value;

                    // A trailing underscore is a code-family prefix completed at run time (e.g. CALLER_ATTRIBUTE_ + exception code).
                    if (CodeFormat.IsMatch(code) && !code.EndsWith('_') && !MaskedLiteralCodes.Contains(code) && !ErrorCodeRegistry.Instance.Contains(code))
                    {
                        missing.Add($"{file.RelativePath}: {code}");
                    }
                }
            }
        }

        missing.Distinct(StringComparer.Ordinal).ToList().ShouldBeEmpty(
            "These literal codes reach a client but are not in the error-code registry; use a registered constant or register the code:\n" +
            string.Join("\n", missing.Distinct(StringComparer.Ordinal)));
    }

    [Fact]
    public void MaskedLiteralCodes_AreStillUnregistered()
    {
        // Ratchet hygiene: once a masked code is registered (and therefore emitted), it must leave the list.
        MaskedLiteralCodes.Where(ErrorCodeRegistry.Instance.Contains).ShouldBeEmpty();
    }

    [Fact]
    public void Registry_ResolvesTheCodesOfEveryChannel()
    {
        foreach (var code in new[] { "EXECUTION_FAILED", "PERMISSION_DENIED", "OLAP_ACCESS_DENIED", "QUERY_COST_QUOTA_EXCEEDED", "InvalidQueryOption", "GRAPHQL_PARSE_FAILED" })
        {
            ErrorCodeRegistry.Instance.Contains(code).ShouldBeTrue(code);
        }
    }

    private static IEnumerable<(FieldInfo Field, string Value)> Constants(Type type) =>
        type.GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly)
            .Where(f => f is { IsLiteral: true, IsInitOnly: false } && f.FieldType == typeof(string))
            .Select(f => (f, (string)f.GetRawConstantValue()!))
            .Where(c => CodeFormat.IsMatch(c.Item2));
}
