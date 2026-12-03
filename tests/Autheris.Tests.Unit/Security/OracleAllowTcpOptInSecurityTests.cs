using System.ComponentModel.DataAnnotations;
using System.Security;
using System.Text;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>
/// Covers per-data-source Oracle <c>AllowTcp</c> opt-in outside Development while keeping non-privileged account,
/// Key Vault secret, local-protocol, and non-Oracle TLS policies fail closed.
/// </summary>
[Trait("Category", "Security")]
public sealed class OracleAllowTcpOptInSecurityTests
{
    private const string TcpsDsn = "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=db.example)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=APP)))";
    private const string TcpDsn = "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=APP)))";

    private static IHostEnvironment Env(string name) => new TestHostEnvironment(name);

    private static GatewayOptions BuildOracleGateway(
        string connectionString,
        bool allowTcp,
        string? passwordKeyVaultRef = "vault://keys/ora-app") => new()
    {
        DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "vault://keys/prod-hmac" },
        Audit = new AuditOptions { ChainAnchorPath = "/var/anchor/audit-anchor.json" },
        DataSources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["ora_prod"] = new()
                {
                    Provider = "Oracle",
                    ConnectionString = connectionString,
                    PasswordKeyVaultRef = passwordKeyVaultRef,
                    AllowTcp = allowTcp,
                    DefaultSchema = "APP"
                }
            }
        }
    };

    [Fact]
    public void AllowTcp_DefaultsToFalse_AndIsPreservedByForWriteExecution()
    {
        var defaults = new DataSourceConnectionOptions();
        defaults.AllowTcp.ShouldBeFalse();

        var optIn = new DataSourceConnectionOptions
        {
            Provider = "Oracle",
            ConnectionString = $"User Id=app;Data Source={TcpDsn}",
            PasswordKeyVaultRef = "vault://keys/ora-app",
            AllowTcp = true,
            DefaultSchema = "APP"
        };

        var writeCopy = optIn.ForWriteExecution($"User Id=app_rw;Data Source={TcpDsn}");
        writeCopy.AllowTcp.ShouldBeTrue();
        writeCopy.DefaultSchema.ShouldBe("APP");
        writeCopy.PasswordKeyVaultRef.ShouldBe("vault://keys/ora-app");
    }

    [Theory]
    [InlineData("User Id=app;Data Source=db.example:1521/APP")]
    [InlineData("User Id=app;Data Source=tcp://db.example:1521/APP")]
    [InlineData("User Id=app;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=APP)))")]
    public void ProductionStartup_RejectsOracleTcp_WhenAllowTcpIsFalse(string connectionString)
    {
        var opts = BuildOracleGateway(connectionString, allowTcp: false);

        Should.Throw<SecurityException>(() =>
            GatewayStartupValidator.ValidateDataSourceSecrets(opts, Env(Environments.Production)));
        Should.Throw<SecurityException>(() =>
            GatewayServiceCollectionExtensions.ValidateGatewayOptions(opts, Env(Environments.Production), _ => null));

        ConnectionTlsPolicy.Validate("Oracle", connectionString).ShouldNotBeNull();
    }

    [Theory]
    [InlineData("User Id=app;Data Source=db.example:1521/APP")]
    [InlineData("User Id=app;Data Source=tcp://db.example:1521/APP")]
    [InlineData("User Id=app;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=APP)))")]
    [InlineData("User Id=app;Data Source=tcps://db.example:2484/APP")]
    [InlineData("User Id=app;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=db.example)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=APP)))")]
    public void ProductionAndStagingStartup_AcceptOracleTcpAndTcps_WhenAllowTcpIsTrue_AndLogsWarning(string connectionString)
    {
        var logger = new RecordingLogger();
        var opts = BuildOracleGateway(connectionString, allowTcp: true);

        Should.NotThrow(() => GatewayStartupValidator.ValidateDataSourceSecrets(opts, Env(Environments.Production), logger));
        Should.NotThrow(() => GatewayStartupValidator.ValidateDataSourceSecrets(opts, Env(Environments.Staging), logger));
        Should.NotThrow(() => GatewayServiceCollectionExtensions.ValidateGatewayOptions(opts, Env(Environments.Production), _ => null));

        ConnectionTlsPolicy.Validate("Oracle", connectionString, allowOracleTcp: true).ShouldBeNull();
        logger.Messages.ShouldContain(m =>
            m.Level == LogLevel.Warning &&
            m.Text.Contains("ora_prod", StringComparison.Ordinal) &&
            m.Text.Contains("AllowTcp", StringComparison.Ordinal) &&
            !m.Text.Contains("User Id=app", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ProductionStartup_WithAllowTcpTrue_StillRejectsPlaintextPasswordAndMissingKeyVaultRef()
    {
        var withPlaintext = BuildOracleGateway($"User Id=app;Password=secret;Data Source={TcpDsn}", allowTcp: true, passwordKeyVaultRef: "vault://keys/ora-app");
        Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateDataSourceSecrets(withPlaintext, Env(Environments.Production)));

        var withoutKeyVault = BuildOracleGateway($"User Id=app;Data Source={TcpDsn}", allowTcp: true, passwordKeyVaultRef: null);
        Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateDataSourceSecrets(withoutKeyVault, Env(Environments.Production)));
    }

    [Theory]
    [InlineData("User Id=app;DBA Privilege=SYSDBA;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=APP)))")]
    [InlineData("User Id=SYS;Data Source=db.example:1521/APP")]
    [InlineData("User Id=\"SYSTEM\";Data Source=tcp://db.example:1521/APP")]
    [InlineData("User Id=/;Data Source=db.example:1521/APP")]
    [InlineData("User Id=app;Proxy User Id=other;Data Source=db.example:1521/APP")]
    [InlineData("User Id=app;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=IPC)(KEY=EXTPROC1521))(CONNECT_DATA=(SERVICE_NAME=APP)))")]
    [InlineData("User Id=app;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=BEQ)(PROGRAM=oracle))(CONNECT_DATA=(SERVICE_NAME=APP)))")]
    public void ProductionStartup_WithAllowTcpTrue_StillRejectsPrivilegedAccountsAndLocalProtocols(string connectionString)
    {
        var opts = BuildOracleGateway(connectionString, allowTcp: true);
        Should.Throw<SecurityException>(() =>
            GatewayStartupValidator.ValidateDataSourceSecrets(opts, Env(Environments.Production)));
    }

    [Theory]
    [InlineData("PostgreSql", "Host=db;Database=x;Username=u;SSL Mode=Require")]
    [InlineData("PostgreSql", "Host=db;Database=x;Username=u;SSL Mode=VerifyFull;Trust Server Certificate=true")]
    [InlineData("SqlServer", "Server=db;Database=x;User Id=u;Encrypt=False")]
    [InlineData("SqlServer", "Server=db;Database=x;User Id=u;Encrypt=Mandatory;TrustServerCertificate=True")]
    public void AllowTcpTrue_DoesNotRelaxTlsVerificationForPostgresOrSqlServer(string provider, string connectionString)
    {
        var opts = new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "vault://keys/prod-hmac" },
            Audit = new AuditOptions { ChainAnchorPath = "/var/anchor/audit-anchor.json" },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["non_oracle"] = new()
                    {
                        Provider = provider,
                        ConnectionString = connectionString,
                        PasswordKeyVaultRef = "vault://keys/db",
                        AllowTcp = true,
                        DefaultSchema = "public"
                    }
                }
            }
        };

        Should.Throw<ValidationException>(() =>
            GatewayServiceCollectionExtensions.ValidateGatewayOptions(opts, Env(Environments.Production), _ => null));

        ConnectionTlsPolicy.Validate(provider, connectionString, allowOracleTcp: true).ShouldNotBeNull();
    }

    [Fact]
    public async Task SqlConnectionFactory_HonorsAllowTcp_WhileEnforcingSecretsAndSecurityRules()
    {
        var secrets = new StubSecretProvider("vault://keys/ora-app", "super-secret-pass");
        var factory = new SqlConnectionFactory(Env(Environments.Production), secrets);

        var disallowedTcp = new DataSourceConnectionOptions
        {
            Provider = "Oracle",
            ConnectionString = $"User Id=app;Data Source={TcpDsn}",
            PasswordKeyVaultRef = "vault://keys/ora-app",
            AllowTcp = false,
            DefaultSchema = "APP"
        };
        await Should.ThrowAsync<SecurityException>(() => factory.CreateOpenConnectionAsync(disallowedTcp));

        var localIpc = new DataSourceConnectionOptions
        {
            Provider = "Oracle",
            ConnectionString = "User Id=app;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=IPC)(KEY=K1))(CONNECT_DATA=(SERVICE_NAME=APP)))",
            PasswordKeyVaultRef = "vault://keys/ora-app",
            AllowTcp = true,
            DefaultSchema = "APP"
        };
        await Should.ThrowAsync<SecurityException>(() => factory.CreateOpenConnectionAsync(localIpc));

        var allowedTcp = new DataSourceConnectionOptions
        {
            Provider = "Oracle",
            ConnectionString = "User Id=app;Data Source=tcp://127.0.0.1:1/NONEXISTENT_SVC",
            PasswordKeyVaultRef = "vault://keys/ora-app",
            AllowTcp = true,
            DefaultSchema = "APP"
        };

        Exception? caught = null;
        try
        {
            await factory.CreateOpenConnectionAsync(allowedTcp);
        }
        catch (Exception ex) when (ex is not SecurityException and not InvalidOperationException)
        {
            caught = ex;
        }

        // Validation and secret resolution succeeded prior to driver connection attempt.
        caught.ShouldNotBeNull();
        secrets.RequestedKeys.ShouldContain("vault://keys/ora-app");

        // Plaintext password still rejected even with AllowTcp = true
        var plaintextTcp = new DataSourceConnectionOptions
        {
            Provider = "Oracle",
            ConnectionString = "User Id=app;Password=inline;Data Source=tcp://127.0.0.1:1/NONEXISTENT_SVC",
            PasswordKeyVaultRef = "vault://keys/ora-app",
            AllowTcp = true,
            DefaultSchema = "APP"
        };
        await Should.ThrowAsync<SecurityException>(() => factory.CreateOpenConnectionAsync(plaintextTcp));
    }

    private sealed class StubSecretProvider(string expectedKey, string secretValue) : IKeyVaultSecretProvider
    {
        public List<string> RequestedKeys { get; } = [];

        public byte[] GetSecretBytes(string secretName)
        {
            RequestedKeys.Add(secretName);
            return string.Equals(secretName, expectedKey, StringComparison.Ordinal)
                ? Encoding.UTF8.GetBytes(secretValue)
                : [];
        }
    }

    private sealed class RecordingLogger : ILogger
    {
        public List<(LogLevel Level, string Text)> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Messages.Add((logLevel, formatter(state, exception)));
    }
}
