namespace Autheris.Infrastructure.Databricks;

using Autheris.Application.Governance.Provisioning;
using Autheris.Application.Security;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks.Provisioning;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

public static class DatabricksServiceCollectionExtensions
{
    /// <summary>
    /// Registers the Statement Execution client and OBO token provider as typed HttpClients with the hardened outbound stack
    /// (no redirects, SSRF checks, IP pinning), bounded response buffers and <c>Authorization</c>header redaction in HttpClient logs.
    /// </summary>
    public static IServiceCollection AddDatabricksStatementExecution(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<DatabricksTokenCache>();

        services.AddHttpClient<DatabricksOboTokenProvider>()
            .AddSecureOutboundHandlers(EgressIntegrations.Databricks)
            .RedactLoggedHeaders(["Authorization"]);

        services.TryAddTransient<IDatabricksCredentialProvider>(sp => sp.GetRequiredService<DatabricksOboTokenProvider>());
        services.TryAddTransient<IDelegatedCredentialProvider>(sp => sp.GetRequiredService<DatabricksOboTokenProvider>());
        services.TryAddTransient<IDelegationCapability>(sp => sp.GetRequiredService<DatabricksOboTokenProvider>());

        services.AddHttpClient<DatabricksStatementExecutionClient>((sp, client) =>
            {
                var maxByteLimit = sp.GetRequiredService<IOptions<GatewayOptions>>().Value.DataSources.Connections.Values
                    .Where(c => DataSourceProvider.Is(c.Provider, DatabaseDialect.Databricks) && c.Databricks is not null)
                    .Select(c => c.Databricks!.ByteLimit)
                    .DefaultIfEmpty(26214400L)
                    .Max();
                client.MaxResponseContentBufferSize = maxByteLimit + DatabricksStatementExecutionClient.ResponseOverheadBytes;
                client.Timeout = TimeSpan.FromSeconds(120);
            })
            .AddSecureOutboundHandlers(EgressIntegrations.Databricks)
            .RedactLoggedHeaders(["Authorization"]);

        // #2006: storage downloads of EXTERNAL_LINKS results use their own client: no credential handler, no cookies, no redirects,
        // and no HttpClient logging handlers, so a pre-signed URL never reaches a log.
        services.AddHttpClient<DatabricksExternalLinkFetcher>(client => client.Timeout = TimeSpan.FromSeconds(120))
            .ConfigurePrimaryHttpMessageHandler(sp =>
            {
                var handler = SecureOutboundHttp.CreatePrimaryHandler(sp, EgressIntegrations.Databricks);
                handler.UseCookies = false;
                handler.AllowAutoRedirect = false;
                return handler;
            })
            .AddHttpMessageHandler(sp => SsrfProtectionHandler.Create(sp, EgressIntegrations.Databricks))
            .RemoveAllLoggers();

        services.AddHttpClient<DatabricksSourceCostCollector>(client =>
            {
                client.MaxResponseContentBufferSize = 4 * 1024 * 1024;
                client.Timeout = TimeSpan.FromSeconds(60);
            })
            .AddSecureOutboundHandlers(EgressIntegrations.Databricks)
            .RedactLoggedHeaders(["Authorization"]);

        services.TryAddEnumerable(ServiceDescriptor.Transient<ISourceCostCollector, DatabricksSourceCostCollector>(sp => sp.GetRequiredService<DatabricksSourceCostCollector>()));

        services.AddHttpClient<UnityCatalogPermissionsClient>(client =>
            {
                client.MaxResponseContentBufferSize = UnityCatalogPermissionsClient.MaxResponseBytes;
                client.Timeout = TimeSpan.FromSeconds(30);
            })
            .AddSecureOutboundHandlers(EgressIntegrations.Databricks)
            .RedactLoggedHeaders(["Authorization"]);
        services.TryAddTransient<IUnityCatalogPermissionsClient>(sp => sp.GetRequiredService<UnityCatalogPermissionsClient>());

        return services;
    }
}
