namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Errors;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Model;
using Autheris.GraphQL.Interceptors;
using Autheris.GraphQL.Security;
using Autheris.Tests.Common;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1615: the GraphQL request gate codes (subscription admission, dbt quarantine, schema sunsetting, change stream lag) reach the
/// client as themselves with a fixed text instead of being masked as INTERNAL_SERVER_ERROR; the thrower's text never travels.
/// </summary>
public sealed class GraphQlGateErrorCodeSurfacingTests
{
    private const string LeakyText = "Field 'ssn' on table 'hr.salaries' token=abc at Autheris.Secret.Path()";

    private static ErrorSanitizingFilter CreateFilter(string envName) =>
        new(new TestHostEnvironment(envName), NullLogger<ErrorSanitizingFilter>.Instance);

    [Theory]
    [InlineData("AUTH_NOT_AUTHENTICATED", "An authenticated identity is required.")]
    [InlineData("AUTH_GROUPS_DEGRADED", "The group resolution of the caller expired or is degraded. Sign in again.")]
    [InlineData("AUTH_TOKEN_EXPIRED", "The authentication token expired.")]
    [InlineData("AUTH_TOKEN_REVOKED", "The authentication token was revoked.")]
    [InlineData("TABLE_IN_QUARANTINE", "The requested table is quarantined because its data quality tests failed.")]
    [InlineData("FIELD_PERMANENTLY_DECOMMISSIONED", "A requested field was permanently decommissioned.")]
    [InlineData("UPGRADE_REQUIRED", "A requested field is being sunset. Move to its replacement field.")]
    [InlineData("CDC_RESYNC_REQUIRED", "The subscription fell behind the change stream. Resubscribe.")]
    [InlineData("TOKEN_REVOCATION_UNAVAILABLE", "The token revocation status could not be determined. Retry later.")]
    [InlineData("CHANGE_EVENTS_NOT_ENFORCEABLE", "Your row rules for this table cannot be applied to change events. Query the table instead.")]
    public void Gate_code_reaches_the_client_as_itself_with_its_fixed_message(string code, string message)
    {
        GraphQlGateErrorCodes.FixedMessage(code).ShouldBe(message);

        foreach (var env in new[] { "Production", "Development" })
        {
            var result = CreateFilter(env).OnError(ErrorBuilder.New().SetMessage(LeakyText).SetCode(code).Build());

            result.Code.ShouldBe(code, env);
            result.Message.ShouldBe(message, env);
        }

        var entry = ErrorCodeRegistry.Instance.Find(code);
        entry.ShouldNotBeNull();
        entry.Channels.HasFlag(ErrorChannels.GraphQl).ShouldBeTrue();
        entry.FixedMessage.ShouldBe(message);
    }

    [Fact]
    public void Every_gate_code_has_a_fixed_message_and_is_registered()
    {
        GraphQlGateErrorCodes.All.Count.ShouldBe(10);
        foreach (var code in GraphQlGateErrorCodes.All)
        {
            GraphQlGateErrorCodes.FixedMessage(code).ShouldNotBeNullOrWhiteSpace();
            ErrorCodeRegistry.Instance.Contains(code).ShouldBeTrue(code);
        }

        Should.Throw<ArgumentOutOfRangeException>(() => GraphQlGateErrorCodes.FixedMessage("SOMETHING_ELSE"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Gate_code_never_carries_the_thrower_text_or_exception_outside_development()
    {
        var filter = CreateFilter("Production");
        foreach (var code in GraphQlGateErrorCodes.All)
        {
            var error = ErrorBuilder.New()
                .SetMessage(LeakyText)
                .SetCode(code)
                .SetException(new InvalidOperationException("Server=db;Password=hunter2"))
                .Build();

            var result = filter.OnError(error);

            result.Code.ShouldBe(code);
            result.Exception.ShouldBeNull(code);
            result.Message.ShouldNotContain("hr.salaries");
            result.Message.ShouldNotContain("ssn");
            result.Message.ShouldNotContain("token=");
            result.Message.ShouldNotContain("hunter2");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Token_revocation_outage_reaches_the_client_as_its_code_without_the_lookup_failure()
    {
        var error = ErrorBuilder.New()
            .SetMessage("Redis timeout at cache-01:6379 for jti=abc")
            .SetCode("TOKEN_REVOCATION_UNAVAILABLE")
            .SetException(new TokenRevocationUnavailableException("Redis timeout at cache-01:6379", new TimeoutException("cache-01")))
            .Build();

        var result = CreateFilter("Production").OnError(error);

        result.Code.ShouldBe("TOKEN_REVOCATION_UNAVAILABLE");
        result.Message.ShouldBe("The token revocation status could not be determined. Retry later.");
        result.Exception.ShouldBeNull();
        result.Message.ShouldNotContain("cache-01");
        ErrorCodeRegistry.Instance.Find("TOKEN_REVOCATION_UNAVAILABLE")!.Channels.HasFlag(ErrorChannels.GraphQl).ShouldBeTrue();
    }

    // A result set by a request middleware does not pass the error filter, so the gate middleware itself must use the fixed text.
    [Theory]
    [InlineData(true, "FIELD_PERMANENTLY_DECOMMISSIONED")]
    [InlineData(false, "UPGRADE_REQUIRED")]
    [Trait("Category", "Security")]
    public async Task Sunsetting_gate_answers_its_code_with_the_fixed_text_only(bool hardSunset, string code)
    {
        IHostEnvironment env = new TestHostEnvironment("Production");
        var executor = await new ServiceCollection()
            .AddSingleton(env)
            .AddSingleton<ErrorSanitizingFilter>()
            .AddLogging()
            .AddSingleton<ISchemaSunsettingService>(new FixedSunsetting(hardSunset))
            .AddGraphQLServer()
            .AddApplicationService<ErrorSanitizingFilter>()
            .AddErrorFilter(sp => sp.GetRequiredService<ErrorSanitizingFilter>())
            .AddQueryType<GateQuery>()
            .UseRequest<SchemaSunsettingExecutionMiddleware>()
            .UseDefaultPipeline()
            .BuildRequestExecutorAsync();

        await using var result = await executor.ExecuteAsync("{ orders { id } }");

        using var json = JsonDocument.Parse(result.ToJson());
        var error = json.RootElement.GetProperty("errors")[0];
        error.GetProperty("extensions").GetProperty("code").GetString().ShouldBe(code);
        var message = error.GetProperty("message").GetString() ?? string.Empty;
        message.ShouldBe(GraphQlGateErrorCodes.FixedMessage(code));
        message.ShouldNotContain(FixedSunsetting.Notice);
    }

    private sealed class FixedSunsetting(bool hardSunset) : ISchemaSunsettingService
    {
        public const string Notice = "Field 'orders' on table 'hr.salaries' was decommissioned on 2026-01-01.";

        public ValueTask<SunsettingEvaluationResult?> EvaluateFieldAsync(string targetTable, string fieldName, DateTimeOffset? now = null, CancellationToken cancellationToken = default)
        {
            var rule = new FieldSunsettingRule(Guid.NewGuid(), targetTable, fieldName, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch);
            return ValueTask.FromResult<SunsettingEvaluationResult?>(new SunsettingEvaluationResult(
                rule, hardSunset ? SunsettingPhase.HardSunset : SunsettingPhase.Brownout, false, 0, !hardSunset, hardSunset, Notice,
                DateTimeOffset.UnixEpoch, "Thu, 01 Jan 1970 00:00:00 GMT", new Dictionary<string, object?>()));
        }

        public ValueTask RegisterRuleAsync(FieldSunsettingRule rule, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

        public ValueTask<IReadOnlyList<FieldSunsettingRule>> GetRulesAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<IReadOnlyList<FieldSunsettingRule>>([]);

        public ValueTask<FieldSunsettingRule?> GetRuleAsync(string targetTable, string fieldName, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<FieldSunsettingRule?>(null);

        public ValueTask<bool> RemoveRuleAsync(Guid id, CancellationToken cancellationToken = default) => ValueTask.FromResult(false);
    }

    public sealed class GateQuery
    {
        public GateRow Orders() => new();
    }

    public sealed class GateRow
    {
        public string Id => "1";
    }
}
