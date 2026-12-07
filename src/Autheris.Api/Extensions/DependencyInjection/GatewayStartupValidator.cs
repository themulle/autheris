namespace Autheris.Api.Extensions.DependencyInjection;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Linq;
using Autheris.Api.Configuration;
using Autheris.Api.Extensions.DependencyInjection.StartupChecks;
using Autheris.Api.Security;
using Autheris.Application.Governance;
using Autheris.Application.Policy.Lint;
using Autheris.Application.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Dialects;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Observability;
using Autheris.Infrastructure.Databricks;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

public static class GatewayStartupValidator
{
    /// <summary>
    /// Issue #277: with<c>WebSql:AllowRecursiveCte</c> on, a recursive statement can fill provider temp space until the
    /// execution timeout fires; the gateway has no in-code bound for it. One warning names the values and the deployment prerequisite.
    /// </summary>
    internal static void WarnAboutRecursiveCte(GatewayOptions options, ILogger? logger)
    {
        if (options.WebSql is { AllowRecursiveCte: true } webSql)
        {
            logger?.LogWarning(
                "WebSQL WITH RECURSIVE is enabled (MaxRecursionDepth {MaxRecursionDepth}, ExecutionTimeoutSeconds {TimeoutSeconds}). The timeout is the work bound; " +
                "limit temp space on the gateway database roles (PostgreSQL temp_file_limit/work_mem, Oracle temp tablespace quota or profile, SQL Server tempdb limits).",
                webSql.MaxRecursionDepth, webSql.ExecutionTimeoutSeconds);
        }
    }

    public static void ValidateStartup(
        GatewayOptions options,
        IHostEnvironment environment,
        Func<string, string?>? getEnvVar = null,
        ILogger? logger = null,
        ISqlDialectRegistry? dialectRegistry = null,
        TelemetryOptions? telemetry = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);

        ValidateStartup(options, environment, getEnvVar, logger, GatewayStartupChecks.All, telemetry);
    }

    /// <summary>Runs the checks in order; the first failure propagates (no catch, no aggregation). The list is a seam for the removal mutation test.</summary>
    internal static void ValidateStartup(
        GatewayOptions options,
        IHostEnvironment environment,
        Func<string, string?>? getEnvVar,
        ILogger? logger,
        IReadOnlyList<StartupCheck> checks,
        TelemetryOptions? telemetry = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(checks);

        var context = new StartupCheckContext(options, environment, getEnvVar ?? Environment.GetEnvironmentVariable, logger, telemetry);
        foreach (var check in checks)
        {
            check.Run(context);
        }
    }

    /// <summary>
    /// Reports the effective tenancy mode (Warning when it is the default, Information when explicit) and the deprecation of the
    /// <c>Catalog:AllowAuthenticatedCatalogDiscovery</c> flag, which no longer widens any catalog view.
    /// </summary>
    internal static void ReportTenancyAndCatalogSettings(GatewayOptions options, ILogger? logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        var tenancy = options.Tenancy;
        if (string.IsNullOrWhiteSpace(tenancy.DefaultTenantId))
        {
            Report(logger, LogLevel.Warning,
                "Gateway:Tenancy:DefaultTenantId is not configured; a principal without tenant claim is rejected (TENANT_UNRESOLVED). " +
                "Single-tenant deployments must set Gateway:Tenancy:DefaultTenantId.");
        }

        if (options.Catalog.AllowAuthenticatedCatalogDiscovery)
        {
            Report(logger, LogLevel.Warning,
                "Gateway:Catalog:AllowAuthenticatedCatalogDiscovery is deprecated and has no effect: non-administrators see only consented tables in the GraphQL catalog.");
        }
    }

    private static void Report(ILogger? logger, LogLevel level, string message)
    {
        if (logger is not null)
        {
            logger.Log(level, "{Message}", message);
        }
        else
        {
            Console.WriteLine($"[Autheris] {level.ToString().ToUpperInvariant()}: {message}");
        }
    }

    /// <summary>
    /// 28 (X1):<c>WebSql:SqlRewriterEngine</c> was the switch between the legacy string rewriter and the AST compiler. There is
    /// one path now and no runtime switch (rollback is a revert), so a configured value fails the start in every environment:
    /// warn-and-ignore would let an operator believe in a kill switch that does not exist. The configured value is never echoed.
    /// </summary>
    /// <summary>
    /// SR-L-02 / G-4: outside Development <c>Gateway:Hosting:AllowedHosts</c> must be set and must not be the bare wildcard.
    /// </summary>
    public static void ValidateAllowedHosts(GatewayOptions options, IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);

        if (environment.IsDevelopment())
        {
            return;
        }

        var hosts = options.Hosting.AllowedHosts.Where(h => !string.IsNullOrWhiteSpace(h)).Select(h => h.Trim()).ToList();
        if (hosts.Count == 0)
        {
            throw new ValidationException(
                "Gateway:Hosting:AllowedHosts is required outside Development. List the host names clients use to reach the gateway " +
                "(for example [\"gateway.corp.example\"], \"host:port\" or \"*.corp.example\"), or set Gateway__Hosting__AllowedHosts__0 in the environment.");
        }

        if (hosts.Contains("*"))
        {
            throw new ValidationException(
                "Gateway:Hosting:AllowedHosts must not contain the bare wildcard '*' outside Development; list the concrete host names.");
        }
    }

    /// <summary>
    /// Validates <see cref="HostingLimitsOptions"/> bounds before Kestrel configures server limits, and warns
    /// outside Development when <see cref="HostingLimitsOptions.MaxConcurrentConnections"/> is unlimited (0).
    /// </summary>
    public static void ValidateHostingLimits(
        HostingLimitsOptions hostingLimits,
        IHostEnvironment? environment = null,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(hostingLimits);

        Validator.ValidateObject(hostingLimits, new ValidationContext(hostingLimits), validateAllProperties: true);

        if (environment?.IsDevelopment() != true && hostingLimits.MaxConcurrentConnections == 0)
        {
            Report(
                logger,
                LogLevel.Warning,
                "Gateway:Hosting:MaxConcurrentConnections is 0 (unlimited). Configure a positive connection cap or ensure an edge proxy enforces connection limits outside Development.");
        }
    }

    public static void ValidateSqlRewriterEngine(Microsoft.Extensions.Configuration.IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        if (configuration.GetSection($"{GatewayOptions.SectionName}:WebSql:SqlRewriterEngine").Exists())
        {
            throw new ValidationException(
                "WebSql:SqlRewriterEngine is no longer supported: the AST compiler is the only SQL path and there is no runtime switch. Remove the key from the configuration.");
        }
    }

    /// <summary>
    /// X1: <c>WebSql:PlanCache</c> (incl. <c>MaxEntries</c>) configured the cache of the removed legacy path; the engine template cache has a
    /// fixed size of 512. A configured section fails the start in every environment (it would otherwise be silently ignored). Values are never echoed.
    /// </summary>
    public static void ValidateRemovedWebSqlSettings(Microsoft.Extensions.Configuration.IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        if (configuration.GetSection($"{GatewayOptions.SectionName}:WebSql:PlanCache").Exists())
        {
            throw new ValidationException(
                "WebSql:PlanCache is no longer supported: the engine template cache has a fixed size of 512 and is not configurable. Remove the section from the configuration.");
        }
    }

    /// <summary>Code of a table that is denied because its dialect is not admitted to WebSQL (<see cref="SqlDialectMapper.IsExecutable(DatabaseDialect)"/>).</summary>
    public const string DeniedDialectNotAdmitted = "DIALECT_NOT_ADMITTED";

    /// <summary>One table that the governed pipeline denies: the table and policy ids and a stable code, never a predicate or a value.</summary>
    public sealed record DeniedTable(string Table, string PolicyId, string Code);

    /// <summary>
    /// 26 (X1): every stored row predicate that the production parser rejects denies its table, and so does a dialect that WebSQL
    /// does not admit. A deny at scale is an outage, so the start lists all of them (a warning per table, ids and codes only). The same
    /// lint (<c>PolicyPredicateLinter</c>) runs here at startup; the runtime deny is the enforcing control, there is no separate pre-deploy step.
    /// </summary>
    public static IReadOnlyList<DeniedTable> ListDeniedTables(
        PolicyLintInput input,
        ILogger? logger = null,
        SqlDataSourceOptions? dataSources = null,
        ISqlDialectRegistry? dialectRegistry = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        var registry = dialectRegistry ?? SqlDialectRegistry.Default;
        var denied = new List<DeniedTable>();

        foreach (var finding in new PolicyPredicateLinter(dataSources: dataSources).Lint(input).Findings)
        {
            denied.Add(new DeniedTable(finding.Table, finding.PolicyId, finding.Code));
        }

        foreach (var table in input.Catalog)
        {
            if (table.DataSourceType != DataSourceType.Sql)
            {
                continue;   // not a WebSQL pushdown table
            }

            if (!registry.TryGetByName(table.Table.SourceType, out var provider) || !provider.Descriptor.IsExecutable)
            {
                denied.Add(new DeniedTable(table.Identifier.ToString(), "-", DeniedDialectNotAdmitted));
            }
        }

        foreach (var entry in denied)
        {
            logger?.LogWarning("Governed SQL: table {Table} is denied (policy {PolicyId}, code {Code}).", entry.Table, entry.PolicyId, entry.Code);
        }

        if (denied.Count > 0)
        {
            logger?.LogWarning("Governed SQL: {Count} table/policy combination(s) are denied at startup. Fix the listed policies; each denied table stays denied until then.", denied.Count);
        }

        return denied;
    }

    /// <summary>WP-X0i / validates every Databricks data source (exact host, auth mode, Pat only in Development).</summary>
    public static void ValidateDatabricks(GatewayOptions options, IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);

        foreach (var (name, connection) in options.DataSources.Connections)
        {
            if (connection is null)
            {
                throw new ValidationException($"Data source '{name}' configuration cannot be null.");
            }

            if (!DataSourceProvider.Is(connection.Provider, DatabaseDialect.Databricks))
            {
                continue;
            }

            var db = connection.Databricks
                ?? throw new ValidationException($"Databricks data source '{name}' requires a DataSources:Connections:{name}:Databricks section.");
            if (!DatabricksHostPolicy.IsValidHost(db.Host))
            {
                throw new ValidationException($"Databricks data source '{name}': Host must be one exact DNS name (no scheme, port, path, wildcard or IP literal).");
            }

            if (string.IsNullOrWhiteSpace(db.WarehouseId))
            {
                throw new ValidationException($"Databricks data source '{name}': WarehouseId is required.");
            }

            // Issue #238: EnforcementMode cross-validation
            if (connection.EnforcementMode is EnforcementMode.Delegated or EnforcementMode.DelegatedDefenceInDepth)
            {
                if (db.Auth.Mode != DatabricksAuthMode.OAuthObo)
                {
                    throw new ValidationException($"Security violation (SEC-SIMPL-96 / SEC-OBO238-04): Databricks data source '{name}' has EnforcementMode = '{connection.EnforcementMode}', but Auth.Mode is '{db.Auth.Mode}'. Delegated enforcement requires Auth.Mode = OAuthObo.");
                }
            }

            // Shared-identity modes (OAuthM2M, Pat) must use AutherisEnforced
            if (db.Auth.Mode is DatabricksAuthMode.OAuthM2M or DatabricksAuthMode.Pat &&
                connection.EnforcementMode != EnforcementMode.AutherisEnforced)
            {
                throw new ValidationException($"Security violation (SEC-SIMPL-96 / SEC-OBO238-04): Databricks data source '{name}' has EnforcementMode = '{connection.EnforcementMode}', but Auth.Mode is '{db.Auth.Mode}'. Delegated enforcement requires Auth.Mode = OAuthObo.");
            }

            // Optional custom TokenEndpoint is allowed only for OAuthM2M
            if (!string.IsNullOrWhiteSpace(db.Auth.TokenEndpoint))
            {
                if (db.Auth.Mode != DatabricksAuthMode.OAuthM2M)
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.TokenEndpoint is only allowed with Auth.Mode OAuthM2M.");
                }

                if (!Uri.TryCreate(db.Auth.TokenEndpoint, UriKind.Absolute, out var tokenUri) ||
                    !string.Equals(tokenUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                    !string.IsNullOrEmpty(tokenUri.UserInfo) ||
                    !string.IsNullOrEmpty(tokenUri.Query) ||
                    !string.IsNullOrEmpty(tokenUri.Fragment))
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.TokenEndpoint must be an absolute HTTPS URL without user info, query parameters, or fragments.");
                }

                var allowedHosts = options.Databricks.AllowedAccountTokenHosts ?? [];
                var hostAllowed = string.Equals(tokenUri.Host, db.Host, StringComparison.OrdinalIgnoreCase) ||
                                  allowedHosts.Any(h => string.Equals(h, tokenUri.Host, StringComparison.OrdinalIgnoreCase));

                if (!hostAllowed)
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.TokenEndpoint host '{tokenUri.Host}' is not allowed. Host must equal the workspace host or be allowlisted in Gateway:Databricks:AllowedAccountTokenHosts (SEC-SIMPL-97).");
                }
            }

            // Validate per-tenant principals
            if (db.Auth.Tenants.Count > 0)
            {
                if (db.Auth.Mode == DatabricksAuthMode.OAuthObo)
                {
                    throw new ValidationException($"Databricks data source '{name}': Per-tenant principals in Auth.Tenants are not supported with Auth.Mode OAuthObo.");
                }

                foreach (var (tenantId, tenantPrincipal) in db.Auth.Tenants)
                {
                    if (string.IsNullOrWhiteSpace(tenantId))
                    {
                        throw new ValidationException($"Databricks data source '{name}': Tenant identifier in Auth.Tenants cannot be empty.");
                    }

                    if (tenantPrincipal is null)
                    {
                        throw new ValidationException($"Databricks data source '{name}': Tenant configuration for '{tenantId}' cannot be null.");
                    }

                    if (db.Auth.Mode == DatabricksAuthMode.Pat)
                    {
                        if (string.IsNullOrWhiteSpace(tenantPrincipal.PatRef))
                        {
                            throw new ValidationException($"Databricks data source '{name}': Auth.Tenants['{tenantId}'].PatRef is required for Pat mode.");
                        }

                        if (!SecretReferenceResolver.IsReference(tenantPrincipal.PatRef))
                        {
                            throw new ValidationException($"Databricks data source '{name}': Auth.Tenants['{tenantId}'].PatRef must be a secret reference (e.g. 'kv://', 'vault:'), inline secrets are prohibited (SEC-SIMPL-95).");
                        }
                    }
                    else if (db.Auth.Mode == DatabricksAuthMode.OAuthM2M)
                    {
                        if (string.IsNullOrWhiteSpace(tenantPrincipal.ClientId) || string.IsNullOrWhiteSpace(tenantPrincipal.ClientSecretRef))
                        {
                            throw new ValidationException($"Databricks data source '{name}': Auth.Tenants['{tenantId}'] requires ClientId and ClientSecretRef for OAuthM2M mode.");
                        }

                        if (!SecretReferenceResolver.IsReference(tenantPrincipal.ClientSecretRef))
                        {
                            throw new ValidationException($"Databricks data source '{name}': Auth.Tenants['{tenantId}'].ClientSecretRef must be a secret reference (e.g. 'kv://', 'vault:'), inline secrets are prohibited (SEC-SIMPL-95).");
                        }
                    }
                }
            }

            // Per-mode fail-closed validation in all environments
            if (db.Auth.Mode == DatabricksAuthMode.Pat)
            {
                if (db.Auth.Tenants.Count == 0 || db.Auth.FallbackToGlobalPrincipal || !string.IsNullOrWhiteSpace(db.Auth.PatRef))
                {
                    if (string.IsNullOrWhiteSpace(db.Auth.PatRef))
                    {
                        throw new ValidationException($"Databricks data source '{name}': Auth.PatRef is required for Pat mode.");
                    }

                    if (!SecretReferenceResolver.IsReference(db.Auth.PatRef))
                    {
                        throw new ValidationException($"Databricks data source '{name}': Auth.PatRef must be a secret reference (e.g. 'kv://', 'vault:'), inline secrets are prohibited (SEC-SIMPL-95).");
                    }
                }
            }
            else if (db.Auth.Mode == DatabricksAuthMode.OAuthObo)
            {
                var obo = db.Auth.Obo
                    ?? throw new ValidationException($"Databricks data source '{name}': Auth.Mode OAuthObo requires the Auth.Obo section.");

                if (string.IsNullOrWhiteSpace(obo.ClientId))
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.Obo.ClientId is required for OAuthObo mode.");
                }

                if (string.IsNullOrWhiteSpace(obo.Scopes))
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.Obo.Scopes (token-exchange audience) is required.");
                }

#pragma warning disable CS0618
                if (!string.IsNullOrWhiteSpace(obo.ClientCertificateRef))
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.Obo.ClientCertificateRef is not supported; configure Auth.Obo.ClientSecretRef instead.");
                }
#pragma warning restore CS0618

                if (string.IsNullOrWhiteSpace(obo.ClientSecretRef))
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.Obo.ClientSecretRef is required for OAuthObo mode.");
                }

                if (!SecretReferenceResolver.IsReference(obo.ClientSecretRef))
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.Obo.ClientSecretRef must be a secret reference (e.g. 'kv://', 'vault:'), inline secrets are prohibited (SEC-SIMPL-95).");
                }

                if (!DatabricksOboAuthority.TryNormalize(obo.Authority, obo.TenantId, out _, out var authorityError))
                {
                    throw new ValidationException($"Databricks data source '{name}': Auth.Obo.Authority {authorityError}");
                }
            }
            else
            {
                if (db.Auth.Tenants.Count == 0 || db.Auth.FallbackToGlobalPrincipal || !string.IsNullOrWhiteSpace(db.Auth.ClientId) || !string.IsNullOrWhiteSpace(db.Auth.ClientSecretRef))
                {
                    if (string.IsNullOrWhiteSpace(db.Auth.ClientId) || string.IsNullOrWhiteSpace(db.Auth.ClientSecretRef))
                    {
                        throw new ValidationException($"Databricks data source '{name}': OAuthM2M requires Auth.ClientId and Auth.ClientSecretRef (Key Vault reference).");
                    }

                    if (!SecretReferenceResolver.IsReference(db.Auth.ClientSecretRef))
                    {
                        throw new ValidationException($"Databricks data source '{name}': Auth.ClientSecretRef must be a secret reference (e.g. 'kv://', 'vault:'), inline secrets are prohibited (SEC-SIMPL-95).");
                    }
                }
            }
        }
    }

    /// <summary>
    /// CR-ADG-08: outside Development a data source connection never carries a plaintext password.
    /// Outside Development, PostgreSQL, SQL Server and Oracle reject literal passwords. Oracle additionally enforces TCPS and
    /// mandatory PasswordKeyVaultRef.
    /// </summary>
    public static void ValidateDataSourceSecrets(GatewayOptions options, IHostEnvironment environment, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);
        bool development = environment.IsDevelopment();

        foreach (var (name, connection) in options.DataSources.Connections)
        {
            if (connection is null)
            {
                throw new ValidationException($"Data source '{name}' configuration cannot be null.");
            }

            if (string.IsNullOrWhiteSpace(connection.ConnectionString) ||
                !DataSourceProvider.TryResolveDialect(connection.Provider, out var dialect) ||
                !ConnectionSecretPolicy.AppliesTo(dialect))
            {
                continue;
            }

            if (development)
            {
                if (ConnectionSecretPolicy.HasPlaintextPassword(dialect, connection.ConnectionString))
                {
                    logger?.LogWarning("Plaintext password detected in data source connection string for {Provider} data source '{DataSource}' (allowed in Development only).", dialect, name);
                }

                continue;
            }

            if (dialect == DatabaseDialect.Oracle)
            {
                OracleConnectionStringPolicy.Validate(connection.ConnectionString, requireTcps: !connection.AllowTcp);
                if (connection.AllowTcp)
                {
                    logger?.LogWarning(
                        "Oracle data source '{DataSource}' has AllowTcp enabled outside Development; non-TLS TCP transport is permitted.",
                        name);
                }
            }

            bool hasPlaintext;
            try
            {
                hasPlaintext = ConnectionSecretPolicy.HasPlaintextPassword(dialect, connection.ConnectionString);
            }
            catch (System.Security.SecurityException) when (dialect == DatabaseDialect.SqlServer)
            {
                // Defer malformed connection string handling for SQL Server to ValidateSqlServerWindowsAuth
                continue;
            }

            if (hasPlaintext)
            {
                throw new ValidationException(
                    $"Security violation: {dialect} data source '{name}' has a plaintext password in its connection string. Outside Development the password must come from Key Vault (DataSources:Connections:{name}:PasswordKeyVaultRef).");
            }

            if (dialect == DatabaseDialect.Oracle && string.IsNullOrWhiteSpace(connection.PasswordKeyVaultRef))
            {
                throw new ValidationException(
                    $"Security violation: Oracle data source '{name}' needs DataSources:Connections:{name}:PasswordKeyVaultRef outside Development.");
            }
        }
    }

    /// <summary>
    /// Issue #102: Validates SQL Server Windows Authentication (NTLM / Kerberos) configuration at startup without opening a network
    /// connection (so Active Directory service accounts can never be locked out by startup probes).
    /// </summary>
    public static void ValidateSqlServerWindowsAuth(
        GatewayOptions options,
        IHostEnvironment environment,
        Func<string, string?>? getEnvVar = null,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);
        var getEnvironmentVariable = getEnvVar ?? Environment.GetEnvironmentVariable;
        bool isContainer = IsTruthy(getEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"));

        (string Name, SqlServerWindowsAuthMode Mode, string? Domain, string? User, string? KrbConfig, string? KrbKeytab, string? KrbCache)? firstGssSource = null;

        foreach (var (name, connection) in options.DataSources.Connections)
        {
            if (connection is null)
            {
                throw new ValidationException($"Data source '{name}' configuration cannot be null.");
            }

            if (!DataSourceProvider.Is(connection.Provider, DatabaseDialect.SqlServer) || string.IsNullOrWhiteSpace(connection.ConnectionString))
            {
                continue;
            }

            Microsoft.Data.SqlClient.SqlConnectionStringBuilder builder;
            try
            {
                builder = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(connection.ConnectionString);
            }
            catch (ArgumentException ex)
            {
                throw new ValidationException($"SQL Server data source '{name}' has an invalid connection string: {ex.Message}", ex);
            }

            // Reject domain-qualified User ID without Integrated Security=true (prevents sending AD user as SQL Login and locking out AD account)
            if (!builder.IntegratedSecurity &&
                !string.IsNullOrWhiteSpace(builder.UserID) &&
                builder.UserID.Contains('\\', StringComparison.Ordinal))
            {
                throw new ValidationException(
                    $"Security violation: SQL Server data source '{name}' specifies a domain-qualified 'User ID' ('{builder.UserID}') without 'Integrated Security=true'. " +
                    "Microsoft.Data.SqlClient sends 'User ID' as a SQL Server login, which fails for Active Directory accounts and risks locking out the AD account. " +
                    $"Remove 'User ID'/'Password' from the connection string and configure 'Integrated Security=true' with NTLM_USER_FILE or DataSources:Connections:{name}:WindowsAuth.");
            }

            var winAuth = connection.WindowsAuth;
            bool hasWinAuth = winAuth is not null && winAuth.Mode != SqlServerWindowsAuthMode.None;
            if (!hasWinAuth && !builder.IntegratedSecurity)
            {
                continue;
            }

            if (hasWinAuth)
            {
                var mode = SqlServerWindowsAuthConfigurator.ResolveEffectiveMode(winAuth!, getEnvironmentVariable);
                if (mode == SqlServerWindowsAuthMode.Kerberos)
                {
                    var curKrb = (name, SqlServerWindowsAuthMode.Kerberos, (string?)null, (string?)null,
                        winAuth!.KerberosConfigPath is null ? null : Path.GetFullPath(winAuth.KerberosConfigPath),
                        winAuth.KerberosKeytabPath is null ? null : Path.GetFullPath(winAuth.KerberosKeytabPath),
                        winAuth.KerberosCachePath is null ? null : Path.GetFullPath(winAuth.KerberosCachePath));
                    if (firstGssSource is { } firstK)
                    {
                        if (firstK.Mode != SqlServerWindowsAuthMode.Kerberos)
                        {
                            throw new ValidationException(
                                $"Security violation: SQL Server data source '{name}' uses Kerberos, but data source '{firstK.Name}' uses NTLM. " +
                                "The native GSSAPI environment cannot mix Kerberos and native NTLM across data sources.");
                        }
                        if (!string.Equals(firstK.KrbConfig ?? string.Empty, curKrb.Item5 ?? string.Empty, StringComparison.OrdinalIgnoreCase) ||
                            !string.Equals(firstK.KrbKeytab ?? string.Empty, curKrb.Item6 ?? string.Empty, StringComparison.OrdinalIgnoreCase) ||
                            !string.Equals(firstK.KrbCache ?? string.Empty, curKrb.Item7 ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new ValidationException(
                                $"Security violation: SQL Server data source '{name}' specifies different Kerberos configuration/credentials than data source '{firstK.Name}'. " +
                                "The process-wide Kerberos environment supports only one identity/keytab across data sources.");
                        }
                    }
                    else
                    {
                        firstGssSource = curKrb;
                    }

                    if (!string.IsNullOrWhiteSpace(winAuth!.KerberosConfigPath) && !File.Exists(Path.GetFullPath(winAuth.KerberosConfigPath)))
                    {
                        throw new ValidationException(
                            $"SQL Server data source '{name}': configured KerberosConfigPath '{winAuth.KerberosConfigPath}' does not exist.");
                    }

                    if (!string.IsNullOrWhiteSpace(winAuth.KerberosKeytabPath) && !File.Exists(Path.GetFullPath(winAuth.KerberosKeytabPath)))
                    {
                        throw new ValidationException(
                            $"SQL Server data source '{name}': configured KerberosKeytabPath '{winAuth.KerberosKeytabPath}' does not exist.");
                    }
                }
                else if (mode == SqlServerWindowsAuthMode.Ntlm)
                {
                    bool isManaged = ManagedNtlmPolicy.Resolve(winAuth!.UseManagedNtlm, getEnvironmentVariable);
                    if (!isManaged)
                    {
                        var (domainPart, userPart) = SqlServerWindowsAuthConfigurator.NormalizeDomainAndUser(winAuth.Domain, winAuth.Username);
                        var curNtlm = (name, SqlServerWindowsAuthMode.Ntlm, domainPart, userPart, (string?)null, (string?)null, (string?)null);
                        if (firstGssSource is { } firstN)
                        {
                            if (firstN.Mode == SqlServerWindowsAuthMode.Kerberos)
                            {
                                throw new ValidationException(
                                    $"Security violation: SQL Server data source '{name}' uses native NTLM, but data source '{firstN.Name}' uses Kerberos. " +
                                    "The native GSSAPI environment cannot mix Kerberos and native NTLM across data sources.");
                            }
                            if (!string.IsNullOrWhiteSpace(userPart) &&
                                (!string.Equals(firstN.Domain ?? string.Empty, curNtlm.Item3 ?? string.Empty, StringComparison.OrdinalIgnoreCase) ||
                                 !string.Equals(firstN.User ?? string.Empty, curNtlm.Item4 ?? string.Empty, StringComparison.OrdinalIgnoreCase)))
                            {
                                throw new ValidationException(
                                    $"Security violation: SQL Server data source '{name}' uses native NTLM with account '{curNtlm.Item3}\\{curNtlm.Item4}', but data source '{firstN.Name}' uses '{firstN.Domain}\\{firstN.User}'. " +
                                    "The process-wide native NTLM environment supports only one account. Enable WindowsAuth.UseManagedNtlm=true to use different accounts.");
                            }
                        }
                        else
                        {
                            firstGssSource = curNtlm;
                        }
                    }

                    string? ntlmFile = !string.IsNullOrWhiteSpace(winAuth.NtlmUserFilePath)
                        ? winAuth.NtlmUserFilePath
                        : getEnvironmentVariable("NTLM_USER_FILE");

                    if (!string.IsNullOrWhiteSpace(winAuth.PasswordRef))
                    {
                        var (_, username) = SqlServerWindowsAuthConfigurator.NormalizeDomainAndUser(winAuth.Domain, winAuth.Username);
                        if (string.IsNullOrWhiteSpace(username))
                        {
                            throw new ValidationException(
                                $"SQL Server data source '{name}': WindowsAuth.Username (and Domain) is required when WindowsAuth.PasswordRef is set.");
                        }

                        if (winAuth.PasswordRef.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
                        {
                            string secretFilePath = winAuth.PasswordRef["file:".Length..].Trim();
                            if (string.IsNullOrWhiteSpace(secretFilePath) || !File.Exists(Path.GetFullPath(secretFilePath)))
                            {
                                throw new ValidationException(
                                    $"SQL Server data source '{name}': WindowsAuth.PasswordRef secret file '{secretFilePath}' does not exist.");
                            }
                        }
                    }
                    else if (!string.IsNullOrWhiteSpace(ntlmFile))
                    {
                        try
                        {
                            SqlServerWindowsAuthConfigurator.ValidateNtlmUserFile(ntlmFile, logger);
                        }
                        catch (Exception ex)
                        {
                            throw new ValidationException($"SQL Server data source '{name}': {ex.Message}", ex);
                        }
                    }
                    else
                    {
                        throw new ValidationException(
                            $"SQL Server data source '{name}': WindowsAuth (NTLM) requires either (Domain, Username, PasswordRef) or an existing NtlmUserFilePath / NTLM_USER_FILE.");
                    }
                }
            }
            else if (builder.IntegratedSecurity)
            {
                string? ambientNtlmFile = getEnvironmentVariable("NTLM_USER_FILE");
                if (!string.IsNullOrWhiteSpace(ambientNtlmFile))
                {
                    try
                    {
                        SqlServerWindowsAuthConfigurator.ValidateNtlmUserFile(ambientNtlmFile, logger);
                    }
                    catch (Exception ex)
                    {
                        throw new ValidationException($"SQL Server data source '{name}': {ex.Message}", ex);
                    }
                }
                else if (OperatingSystem.IsLinux() && isContainer &&
                         string.IsNullOrWhiteSpace(getEnvironmentVariable("KRB5_CLIENT_KTNAME")) &&
                         string.IsNullOrWhiteSpace(getEnvironmentVariable("KRB5CCNAME")))
                {
                    logger?.LogWarning(
                        "SQL Server data source '{DataSource}' uses 'Integrated Security=true' inside a Linux container, but neither NTLM_USER_FILE, " +
                        "KRB5_CLIENT_KTNAME, KRB5CCNAME, nor DataSources:Connections:{DataSource}:WindowsAuth is configured. " +
                        "Connections will fail unless ambient GSSAPI credentials are available.",
                        name,
                        name);
                }
            }

            if (OperatingSystem.IsLinux() && isContainer && !SqlServerWindowsAuthConfigurator.IsLinuxGssNtlmMechanismPresent())
            {
                logger?.LogWarning(
                    "SQL Server data source '{DataSource}' uses Windows Authentication on Linux, but '{GssMechConfig}' was not found. " +
                    "Ensure 'gss-ntlmssp' and 'libgssapi-krb5-2' are installed in the container image.",
                    name,
                    SqlServerWindowsAuthConfigurator.GssMechConfigPath);
            }
        }
    }

    /// <summary>
    /// configured webhook subscriptions need a stable, unique id (<= 128 chars). Outbox rows reference the id, so a generated
    /// or colliding id would dead-letter queued deliveries after a restart or on another node. Messages never echo URLs or secrets.
    /// </summary>
    public static void ValidateWebhookSubscriptions(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < options.Webhooks.Subscriptions.Count; i++)
        {
            var id = options.Webhooks.Subscriptions[i].Id;
            if (string.IsNullOrWhiteSpace(id))
            {
                throw new ValidationException($"Gateway:Webhooks:Subscriptions:{i}:Id is required (a stable, unique id of at most 128 characters).");
            }

            if (id.Length > 128)
            {
                throw new ValidationException($"Gateway:Webhooks:Subscriptions:{i}:Id exceeds 128 characters.");
            }

            if (!seen.Add(id))
            {
                throw new ValidationException($"Gateway:Webhooks:Subscriptions:{i}:Id '{id}' is not unique.");
            }
        }
    }

    /// <summary>
    /// WP-X0b,<c>DefaultSchema</c> must match the strict identifier rule in every environment, and a WebSQL-reachable
    /// PostgreSQL or Oracle data source must have one (the session pin needs it).
    /// </summary>
    public static void ValidateDefaultSchemas(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var webSqlSources = options.WebSql.Enabled
            ? WebSqlReachableDataSources(options)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (name, connection) in options.DataSources.Connections)
        {
            if (connection is null)
            {
                throw new ValidationException($"Data source '{name}' configuration cannot be null.");
            }

            if (connection.DefaultSchema is not null && !DefaultSchemaPolicy.IsValid(connection.DefaultSchema))
            {
                throw new ValidationException(
                    $"Security violation: DataSources:Connections:{name}:DefaultSchema must match ^[A-Za-z_][A-Za-z0-9_$#]{{0,127}}$.");
            }

            bool pinned = DataSourceProvider.Is(connection.Provider, DatabaseDialect.PostgreSql) || DataSourceProvider.Is(connection.Provider, DatabaseDialect.Oracle);
            if (pinned && connection.DefaultSchema is null && webSqlSources.Contains(name))
            {
                throw new ValidationException(
                    $"WebSQL data source '{name}' ({connection.Provider}) needs DataSources:Connections:{name}:DefaultSchema; the session pin cannot be applied without it.");
            }

            // X1: RequireDefaultSchema defaults to true, so the factory would refuse this source at request time. Refuse the start instead.
            if (pinned && connection.DefaultSchema is null && connection.RequireDefaultSchema)
            {
                throw new ValidationException(
                    $"Data source '{name}' ({connection.Provider}) needs DataSources:Connections:{name}:DefaultSchema (or an explicit RequireDefaultSchema = false for a source that no WebSQL path reaches).");
            }
        }
    }

    /// <summary>
    /// #668: every <c>WebSql:DataSourceMappings</c> entry must name an existing connection and must not chain (one hop only).
    /// Warns about a dbt-mapped source database that WebSQL cannot reach through a mapping (explicit or derived from the dbt mapping).
    /// </summary>
    public static void ValidateDataSourceMappings(GatewayOptions options, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        foreach (var key in options.WebSql.DataSourceMappings.Keys.Order(StringComparer.Ordinal))
        {
            if (SqlDataSourceResolver.ResolveConnectionKey(options, key) is null)
            {
                SqlDataSourceResolver.TryGetMapping(options.WebSql, key, out var target);
                throw new ValidationException(
                    $"Gateway:WebSql:DataSourceMappings:{key} ('{target}') must name an existing key of DataSources:Connections that is not itself a mapping key (one hop only).");
            }
        }

        DataSourceEnablementStartupChecks.Validate(options, logger);
        foreach (var database in options.Dbt.DatabaseMappings.Keys)
        {
            if (Autheris.Application.DataSources.DataSourceEnablement.IsEnabled(options, database) &&
                !SqlDataSourceResolver.TryGetMapping(options.WebSql, database, out _))
            {
                // a reachable dbt target was derived into DataSourceMappings at options binding; what is left here could not be derived
                logger?.LogWarning(
                    "Gateway:Dbt:DatabaseMappings maps database '{Database}' to a connection and Gateway:DataSources:Allowlist enables it, but no Gateway:WebSql:DataSourceMappings entry could be derived (the dbt target is not an existing connection, or is itself a mapping key); WebSQL cannot reach the tables of that database. Add Gateway:WebSql:DataSourceMappings:{Database}.",
                    database, database);
            }
        }

        if (!Enum.IsDefined(options.WebSql.TenantDataSourceAllowlistMode))
        {
            throw new ValidationException(
                $"Gateway:WebSql:TenantDataSourceAllowlistMode has invalid value '{options.WebSql.TenantDataSourceAllowlistMode}'.");
        }

        if (options.WebSql.TenantDataSourceAllowlist.Count > 0)
        {
            if (options.WebSql.TenantDataSourceAllowlistMode == TenantDataSourceAllowlistMode.AllowGlobalForUnlisted)
            {
                logger?.LogWarning(
                    "Gateway:WebSql:TenantDataSourceAllowlist configures {TenantCount} tenant entry/entries with TenantDataSourceAllowlistMode=AllowGlobalForUnlisted; unlisted or empty tenants retain access to globally allowed WebSQL data sources.",
                    options.WebSql.TenantDataSourceAllowlist.Count);
            }
            else
            {
                bool hasWildcard = options.WebSql.TenantDataSourceAllowlist.ContainsKey("*");
                logger?.LogInformation(
                    "Gateway:WebSql:TenantDataSourceAllowlist configures {TenantCount} entry/entries in fail-closed DenyUnlisted mode (WildcardFallback={HasWildcard}).",
                    options.WebSql.TenantDataSourceAllowlist.Count,
                    hasWildcard);
            }
        }
    }

    private static HashSet<string> WebSqlReachableDataSources(GatewayOptions options)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { options.WebSql.DefaultDataSourceName };
        names.UnionWith(Autheris.Application.DataSources.DataSourceEnablement.EnabledNames(options));
        names.UnionWith(options.WebSql.DataSourceMappings.Values);
        foreach (var list in options.WebSql.TenantDataSourceAllowlist.Values)
        {
            names.UnionWith(list);
        }

        return names;
    }

    public static void ValidateDelegatedProtection(
        GatewayOptions options,
        IEnumerable<(string DataSource, EffectiveProtection Protection)>? protections = null)
    {
        Autheris.Application.Governance.Protection.DelegatedProtectionValidator.Validate(options, protections);
    }

    /// <summary>
    /// Decision B-1: tenant ids that collide case-insensitively are reported. By default the start only logs a critical warning:
    /// the colliding tenants are denied per request (<c>SecurityContextResolutionMiddleware</c>, 403 <c>TENANT_ID_COLLISION</c>)
    /// and every other tenant keeps working. <c>Gateway:TenantIsolation:StrictCollisionStartup</c> refuses the start outside
    /// Development instead. Ids are never rewritten.
    /// </summary>
    public static void ValidateTenantCollisions(GatewayOptions options, IHostEnvironment environment, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);

        var collisions = TenantCollisionCheck.FindCollisions(TenantCollisionGuard.ConfiguredTenantIds(options));
        if (collisions.Count == 0)
        {
            return;
        }

        string description = string.Join("; ", collisions.Select(c => string.Join(" / ", c.Spellings)));
        if (environment.IsDevelopment())
        {
            logger?.LogWarning("Tenant ids collide case-insensitively (decision B-1): {Collisions}. Resolve before production.", description);
            return;
        }

        if (options.TenantIsolation.StrictCollisionStartup)
        {
            throw new ValidationException(
                $"Security violation (B-1): tenant ids that differ only in case are configured ({description}). Strict mode refuses the start; rename one of them.");
        }

        logger?.LogCritical(
            "Security (B-1): tenant ids that differ only in case are configured ({Collisions}). Requests of these tenants are denied with 403 TENANT_ID_COLLISION until an operator renames one of them.",
            description);
    }

    internal static bool IsSupportedGovernanceDbProvider(string? provider) =>
        DataSourceProvider.Is(provider, DatabaseDialect.PostgreSql) || DataSourceProvider.Is(provider, DatabaseDialect.SqlServer);

    internal static bool IsTruthy(string? value)
    {
        var trimmed = value?.Trim();
        return string.Equals(trimmed, "true", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(trimmed, "1", StringComparison.Ordinal);
    }

    internal static void ValidateObjectRecursively(object instance)
    {
        var context = new ValidationContext(instance);
        Validator.ValidateObject(instance, context, validateAllProperties: true);

        foreach (var prop in instance.GetType().GetProperties())
        {
            if (prop.GetIndexParameters().Length > 0) continue;
            if (prop.PropertyType.IsClass && prop.PropertyType != typeof(string) && !prop.PropertyType.IsArray && !typeof(System.Collections.IEnumerable).IsAssignableFrom(prop.PropertyType))
            {
                var val = prop.GetValue(instance);
                if (val != null)
                {
                    ValidateObjectRecursively(val);
                }
            }
        }
    }

    internal static void ValidateQueryCostOptions(QueryCostOptions? queryCost, IHostEnvironment environment)
    {
        if (queryCost == null)
        {
            throw new ValidationException("QueryCostOptions must not be null.");
        }

        // I417-SC-A01: the [Range] bounds hold in every environment, Development included.
        if (queryCost.BaseCost is < 1 or > 1000 ||
            queryCost.RowCostFactor is < 0 or > 1000 || double.IsNaN(queryCost.RowCostFactor) ||
            queryCost.NestedCostFactor is < 0 or > 500 ||
            queryCost.FailureFee is < 1 or > 1000 ||
            queryCost.CostPerSingleRowLookup is < 1 or > 1000)
        {
            throw new ValidationException("Invalid QueryCost configuration: BaseCost, FailureFee and CostPerSingleRowLookup must be 1..1000, RowCostFactor must be 0..1000, NestedCostFactor must be 0..500.");
        }

        if (queryCost.DefaultListMultiplier is < 1 or > 1000)
        {
            throw new ValidationException("Invalid QueryCost configuration: DefaultListMultiplier must be 1..1000.");
        }

        if (queryCost.ScalarColumnWeight is < 0.01 or > 1.0 || double.IsNaN(queryCost.ScalarColumnWeight))
        {
            throw new ValidationException("Invalid QueryCost configuration: ScalarColumnWeight must be 0.01..1.0.");
        }

        if (queryCost.UnindexedRootListSurchargeMultiplier is < 1.0 or > 50.0 || double.IsNaN(queryCost.UnindexedRootListSurchargeMultiplier))
        {
            throw new ValidationException("Invalid QueryCost configuration: UnindexedRootListSurchargeMultiplier must be 1.0..50.0.");
        }
    }

    /// <summary>
    /// Validates that per-tier and per-scope complexity overrides do not exceed the
    /// hard safety ceiling of 10000 or fall below the minimum bounded threshold of 100.
    /// </summary>
    internal static void ValidateClientTierComplexityOverrides(GatewayOptions options)
    {
        if (options?.RateLimiting?.ClientTiers == null) return;

        foreach (var (tierName, overrideLimit) in options.RateLimiting.ClientTiers.TierLimits)
        {
            ValidateTierLimitOverride("ClientTier", tierName, overrideLimit);
        }

        foreach (var (scopeName, overrideLimit) in options.RateLimiting.ClientTiers.ScopeLimits)
        {
            ValidateTierLimitOverride("ScopeLimit", scopeName, overrideLimit);
        }
    }

    private static void ValidateTierLimitOverride(string kind, string name, ClientTierLimitOverride? overrideLimit)
    {
        if (overrideLimit == null) return;

        if (overrideLimit.MaxCostPerQuery is { } cost && cost is < 100 or > 10000)
        {
            throw new ValidationException($"Invalid {kind} configuration for '{name}': MaxCostPerQuery must be between 100 and 10000.");
        }

        if (overrideLimit.MaxConcurrentQueries is { } maxConc && maxConc is < 1 or > 10000)
        {
            throw new ValidationException($"Invalid {kind} configuration for '{name}': MaxConcurrentQueries must be between 1 and 10000.");
        }

        if (overrideLimit.MaxQueryDurationSeconds is { } maxDur && maxDur is < 1 or > 3600)
        {
            throw new ValidationException($"Invalid {kind} configuration for '{name}': MaxQueryDurationSeconds must be between 1 and 3600.");
        }

        if (overrideLimit.MaxResultRows is { } maxRows && maxRows is < 1 or > 1_000_000)
        {
            throw new ValidationException($"Invalid {kind} configuration for '{name}': MaxResultRows must be between 1 and 1000000.");
        }
    }
}
