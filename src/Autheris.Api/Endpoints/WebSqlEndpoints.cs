namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Api.Serialization;
using Autheris.Domain.Audit;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

public static partial class WebSqlEndpoints
{
    private static readonly JsonSerializerOptions JsonOptions = Autheris.Api.Serialization.ApiJson.Apply(new() { PropertyNameCaseInsensitive = true });

    public const string GenericForbiddenMessage = "The SQL statement was rejected by the gateway security policy.";
    public const string GenericBadRequestMessage = "The SQL request is invalid (syntax error, empty statement, invalid parameter or size limit exceeded). " +
        "WebSQL accepts ANSI/Trino-style SELECT statements: use LIMIT n instead of TOP n and name tables as <dataSource>.<schema>.<table> or <schema>.<table>.";
    public const string GenericTimeoutMessage = "The SQL statement exceeded the execution time limit. Narrow the query (filter, fewer columns, LIMIT) or contact support with the trace id.";
    public const string GenericServerErrorMessage = "The SQL statement could not be executed. Contact support with the trace id.";

    public sealed record WebSqlPageRequest(int? Size, long? Offset = null);

    public sealed record WebSqlRequestDto(
        string? Sql,
        Dictionary<string, object?>? Parameters,
        string? DataSource,
        WebSqlPageRequest? Page = null,
        string? Next = null,
        JsonElement? ResultCache = null,
        JsonElement? View = null,
        bool? DatasetFacts = null,
        bool? Materialize = null,
        bool? DryRun = null);

    public static IEndpointRouteBuilder MapWebSqlEndpoints(this IEndpointRouteBuilder app, GatewayOptions? gatewayOptions = null)
    {
        // Issue #447: the ingress transport comes from endpoint metadata only.
        var webSql = app.MapGroup("").WithIngressTransport(DataSourceTransportFlags.WebSql);

        // OpenAPI description of the endpoint (documentation only, no data).
        webSql.MapGet("/api/v1/sql/openapi.json", (IOptionsMonitor<GatewayOptions> liveOptions) => GetOpenApiSpec(liveOptions.CurrentValue))
            .WithName("GetWebSqlOpenApiSpec")
            .WithMetadata(OpenApiRouteMetadata.Instance)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        webSql.MapGet("/api/v1/sql/functions", HandleWebSqlFunctionsRequest)
            .WithName("GetWebSqlFunctionsV1")
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        webSql.MapPost("/api/v1/sql", HandleWebSqlRequest)
           .WithName("ExecuteGovernedWebSqlV1")
           .WithMetadata(new ParquetOutputSupportedMetadata())
           .WithReadOnlyTokenAccess(HttpMethods.Post)
           .WithRequestBodyLimit(2 * 1024 * 1024)
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        webSql.MapPost("/api/sql", HandleWebSqlRequest)
           .WithName("ExecuteGovernedWebSql")
           .WithMetadata(new ParquetOutputSupportedMetadata())
           .WithReadOnlyTokenAccess(HttpMethods.Post)
           .WithRequestBodyLimit(2 * 1024 * 1024)
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        webSql.MapGet("/api/v1/sql/statements/{statementId}", HandleWebSqlStatementPollRequest)
           .WithName("GetWebSqlStatementV1")
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        webSql.MapGet("/api/sql/statements/{statementId}", HandleWebSqlStatementPollRequest)
           .WithName("GetWebSqlStatement")
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        webSql.MapDelete("/api/v1/sql/statements/{statementId}", HandleWebSqlStatementCancelRequest)
           .WithName("CancelWebSqlStatementV1")
           .WithReadOnlyTokenAccess(HttpMethods.Delete, strictRawPath: true)
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        webSql.MapDelete("/api/sql/statements/{statementId}", HandleWebSqlStatementCancelRequest)
           .WithName("CancelWebSqlStatement")
           .WithReadOnlyTokenAccess(HttpMethods.Delete, strictRawPath: true)
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        // Issue #1172: Governed WebSQL result materialization in DuckDB + status probe.
        webSql.MapPost("/api/v1/sql/materializations", HandleWebSqlMaterializeRequest)
           .WithName("MaterializeGovernedWebSqlV1")
           .WithReadOnlyTokenAccess(HttpMethods.Post)
           .WithRequestBodyLimit(2 * 1024 * 1024)
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        webSql.MapGet("/api/v1/sql/materializations/{handle}", HandleWebSqlMaterializationStatusRequest)
           .WithName("GetWebSqlMaterializationStatusV1")
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        return app;
    }
}
