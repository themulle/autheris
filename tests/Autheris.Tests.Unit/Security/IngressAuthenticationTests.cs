namespace Autheris.Tests.Unit.Security;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Ingress admission: the test authentication handler and unauthenticated table access fail closed.</summary>
[Trait("Category", "Security")]
public sealed class IngressAuthenticationTests
{
    private static readonly TableIdentifier Table = new("sales", "dbo", "orders");

    private static GatewayExecutionService Execution(GatewayOptions options) => new(
        new InMemoryTableMetadataRepository(),
        new InMemoryConsentRepository(),
        new InMemoryAuditLogRepository(),
        Substitute.For<IConsentResolutionService>(),
        Substitute.For<IConsentCacheService>(),
        Substitute.For<IColumnMaskingProvider>(),
        options: Options.Create(options));

#if AUTHERIS_TEST_AUTH
    [Fact]
    public async Task TestAuth_Outside_Development_Rejects_And_Ignores_Test_Headers()
    {
        Microsoft.Extensions.Hosting.IHostEnvironment env = new TestHostEnvironment("Production");
        var optionsMonitor = Substitute.For<IOptionsMonitor<AuthenticationSchemeOptions>>();
        optionsMonitor.Get(Arg.Any<string>()).Returns(new AuthenticationSchemeOptions());
        var handler = new TestAuthHandler(optionsMonitor, NullLoggerFactory.Instance, System.Text.Encodings.Web.UrlEncoder.Default, null, env);
        var context = new DefaultHttpContext();
        context.Request.Headers["X-Test-User-Sid"] = "S-1-5-21-test";
        await handler.InitializeAsync(new AuthenticationScheme("TestAuth", null, typeof(TestAuthHandler)), context);

        var result = await handler.AuthenticateAsync();

        result.Succeeded.ShouldBeFalse();
        result.Principal.ShouldBeNull();
    }
#endif

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Execution_Unauthenticated_Caller_Is_Rejected_Unless_Anonymous_Access_Is_Enabled(bool anonymousSwitch)
    {
        var service = Execution(new GatewayOptions { Insecure = new InsecureGettingStartedOptions { danger_allow_anonymous_access = anonymousSwitch } });
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());

        if (!anonymousSwitch)
        {
            await Should.ThrowAsync<GatewayUnauthorizedException>(() => service.ResolveTableAccessAsync(anonymous, Table, null, null));
            return;
        }

        // The dev-anonymous principal proceeds to the catalog lookup and never bypasses it.
        await Should.ThrowAsync<TableNotFoundException>(() => service.ResolveTableAccessAsync(anonymous, Table, null, null));
    }
}
