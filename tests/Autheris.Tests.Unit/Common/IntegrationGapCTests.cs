using Autheris.Domain.Security;
using Autheris.Tests.Common;
namespace Autheris.Tests.Unit.Common;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Cache;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using StackExchange.Redis;
using Xunit;

/// <summary>
/// Round 3 / GAP-C: Redis/Garnet TLS (H-01) and the runtime data source allowlist of the governed SQL pipeline (C-03).
/// </summary>
public sealed class IntegrationGapCTests
{
    // =========================================================================
    // H-01: Redis / Garnet TLS
    // =========================================================================

    private static IHostEnvironment Env(string name)
    {
        IHostEnvironment env = new TestHostEnvironment(name);
        return env;
    }

    private static X509Certificate2 CreateSelfSignedCertificate(string subject)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={subject}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [Fact]
    public void H01_Redis_NonLoopbackWithoutTls_OutsideDevelopment_AbortsStart()
    {
        var ex = Should.Throw<InvalidOperationException>(() => RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("redis.internal:6379,password=s3cr3t"),
            new RedisOptions(),
            null,
            Env("Production")));
        ex.Message.ShouldContain("TLS");

        // Several endpoints: one non-loopback endpoint is enough to require TLS
        Should.Throw<InvalidOperationException>(() => RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("localhost:6379,10.0.0.5:6379,password=s3cr3t"),
            new RedisOptions(),
            null,
            Env("Staging")));
    }

    [Fact]
    public void H01_Redis_UseTls_SetsSslAndSslHost()
    {
        var secured = RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("redis.internal:6379,password=s3cr3t"),
            new RedisOptions { UseTls = true, SslHost = "redis.corp.example" },
            null,
            Env("Production"));

        secured.Ssl.ShouldBeTrue();
        secured.SslHost.ShouldBe("redis.corp.example");

        // ssl=true in the connection string is accepted as well
        var fromConnectionString = RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("redis.internal:6380,password=s3cr3t,ssl=true"),
            new RedisOptions(),
            null,
            Env("Production"));
        fromConnectionString.Ssl.ShouldBeTrue();
    }

    [Fact]
    public void H01_Redis_LoopbackOrDevelopment_DoesNotRequireTls()
    {
        Should.NotThrow(() => RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("127.0.0.1:6379,password=s3cr3t"), new RedisOptions(), null, Env("Production")));
        Should.NotThrow(() => RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("localhost:6379,password=s3cr3t"), new RedisOptions(), null, Env("Production")));
        Should.NotThrow(() => RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("redis.internal:6379"), new RedisOptions(), null, Env("Development")));

        RedisConnectionSecurity.HasNonLoopbackEndpoint(ConfigurationOptions.Parse("localhost:6379,127.0.0.1:6380")).ShouldBeFalse();
        RedisConnectionSecurity.HasNonLoopbackEndpoint(ConfigurationOptions.Parse("redis:6379")).ShouldBeTrue();
    }

    [Fact]
    public void H01_Redis_CertificatePinning_RequiresTlsAndValidThumbprints()
    {
        using var cert = CreateSelfSignedCertificate("redis.internal");
        var sha256 = cert.GetCertHashString(HashAlgorithmName.SHA256);

        // Pinning without TLS is a misconfiguration
        Should.Throw<InvalidOperationException>(() => RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("redis.internal:6379,password=s3cr3t"),
            new RedisOptions { AllowedServerCertificateThumbprints = [sha256] },
            null,
            Env("Development")));

        // Invalid thumbprint format
        Should.Throw<InvalidOperationException>(() => RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("redis.internal:6379,password=s3cr3t"),
            new RedisOptions { UseTls = true, AllowedServerCertificateThumbprints = ["not-a-thumbprint"] },
            null,
            Env("Production")));

        var pinned = RedisConnectionSecurity.Apply(
            ConfigurationOptions.Parse("redis.internal:6379,password=s3cr3t"),
            new RedisOptions { UseTls = true, AllowedServerCertificateThumbprints = [sha256] },
            null,
            Env("Production"));
        pinned.Ssl.ShouldBeTrue();
    }

    [Fact]
    public void H01_PinnedCertificateValidator_AcceptsOnlyPinnedCertificates()
    {
        using var pinnedCert = CreateSelfSignedCertificate("redis.internal");
        using var otherCert = CreateSelfSignedCertificate("attacker.internal");

        // Separators and case are normalized ("AB-CD-..." from BitConverter)
        var formatted = BitConverter.ToString(pinnedCert.GetCertHash(HashAlgorithmName.SHA256));
        var pins = RedisConnectionSecurity.NormalizeThumbprints([formatted], "test");
        pins.ShouldHaveSingleItem().ShouldBe(pinnedCert.GetCertHashString(HashAlgorithmName.SHA256));

        var validator = RedisConnectionSecurity.CreatePinnedCertificateValidator(pins);
        validator(new object(), pinnedCert, null, SslPolicyErrors.RemoteCertificateChainErrors).ShouldBeTrue();
        validator(new object(), otherCert, null, SslPolicyErrors.None).ShouldBeFalse();
        validator(new object(), null, null, SslPolicyErrors.RemoteCertificateNotAvailable).ShouldBeFalse();

        // SHA-1 pins are rejected
        Should.Throw<InvalidOperationException>(() =>
            RedisConnectionSecurity.NormalizeThumbprints([pinnedCert.GetCertHashString()], "test"));
    }

    private static ClaimsPrincipal CreateUser() =>
        global::Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(
            new(new ClaimsIdentity(
                [
                    new Claim(ClaimTypes.PrimarySid, "S-1-5-21-GAPC-USER")
                ],
                "Test")));

    private static ITableMetadataRepository CreateRepository()
    {
        var employees = new TableMetadata
        {
            Identifier = new TableIdentifier("default", "public", "employees"),
            Table = new Table { TableName = "employees", SchemaName = "public", SourceName = string.Empty, SourceType = "PostgreSQL" },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "name", DataType = "varchar" }
            ]
        };

        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult<TableMetadata?>(ci.Arg<TableIdentifier>().Equals(employees.Identifier) ? employees : null));
        return repo;
    }

    private static GovernedSqlExecutionService CreateSqlService(
        List<string> allowedDataSources,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? liveEnablement = null)
    {
        var options = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = allowedDataSources },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultMaxRows = 100,
                MaxAllowedRows = 500
            }
        };

        var consentRepository = Substitute.For<IConsentRepository>();
        consentRepository.GetActiveConsentsForSubjectsAsync(
                Arg.Any<IEnumerable<Sid>>(),
                Arg.Any<TableIdentifier>(),
                Arg.Any<DateTimeOffset>(),
                Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>(Array.Empty<Consent>()));

        var consentResolution = Substitute.For<IConsentResolutionService>();
        consentResolution.ResolveAccess(
                Arg.Any<Sid>(),
                Arg.Any<IReadOnlySet<Sid>>(),
                Arg.Any<IReadOnlySet<string>>(),
                Arg.Any<TableIdentifier>(),
                Arg.Any<IReadOnlyList<Consent>>(),
                Arg.Any<DatabaseDialect>())
            .Returns(ci => TableAccessDecision.Allowed(
                ci.ArgAt<TableIdentifier>(3),
                new Dictionary<string, ColumnAccessLevel>(),
                null,
                hasUnconstrainedColumnAllow: true));

        IHostEnvironment devEnv = new TestHostEnvironment("Development");

        var repo = CreateRepository();
        return global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            Options.Create(options), global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, executionGuard: GovernedTestSupport.Guard,
            consentResolution: consentResolution,
            tableRepository: repo,
            policyFactory: global::Autheris.Tests.Unit.GovernedTestSupport.PolicyFactory(repo), typedPolicies: global::Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(),
            connectionFactory: null,
            clientIpResolver: null,
            environment: devEnv,
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consentRepository,
            secretProvider: null,
            liveEnablement: liveEnablement);
    }

    private static Task ExecuteAsync(GovernedSqlExecutionService service, string? dataSource) =>
        service.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("SELECT id FROM employees", DataSourceName: dataSource),
            CreateUser(),
            (_, _) => Task.CompletedTask);

    [Fact]
    [Trait("Category", "Security")]
    public async Task C03_SourceRemovedAtRuntime_AnswersLikeUnknown_ThroughTheGovernedPipeline()
    {
        // The configured options still list "hr_prod"; the hot-reloaded allowlist (the transport gate's snapshot) no longer does.
        var live = new GatewayOptions { DataSources = new SqlDataSourceOptions { Allowlist = ["analytics"] } };
        using var enablement = new Autheris.Application.DataSources.HierarchicalDataSourceOptionsResolver(
            new Autheris.Tests.Unit.DataSources.DataSourceTransportGateTests.FixedMonitor<Autheris.Domain.Options.DataSources.DataSourceConfigurationOptions>(new()),
            new Autheris.Tests.Unit.DataSources.DataSourceTransportGateTests.FixedMonitor<GatewayOptions>(live));
        var service = CreateSqlService(
            ["analytics", "hr_prod"],
            enablement);

        var removed = await Should.ThrowAsync<WebSqlPolicyException>(() => ExecuteAsync(service, "hr_prod"));
        var unknown = await Should.ThrowAsync<WebSqlPolicyException>(() => ExecuteAsync(service, "never_enabled"));

        removed.Message.ShouldBe(unknown.Message);
        removed.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        await Should.NotThrowAsync(() => ExecuteAsync(service, "analytics"));
    }
}
