namespace Autheris.Tests.Unit.Api;

using System;
using System.Security;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Application.Common.Errors;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.SingleApproval;
using Autheris.Application.Policy.Classification;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1615: the classification administration codes, the deputy relation codes and FUNCTIONAL_RIGHT_NOT_CONFERRABLE reach the REST
/// client as themselves instead of the status default, each with a fixed detail; the thrower's or service's internal text never travels.
/// </summary>
public sealed class RestSurfacedErrorCodeTests
{
    private const string LeakyText = "Server=db;Password=hunter2 column hr.salaries.ssn";

    [Theory]
    [InlineData(ClassificationAdminStatus.Forbidden, "CLASSIFICATION_SCOPE_FORBIDDEN", 403, "The caller is not permitted to perform this classification change.")]
    [InlineData(ClassificationAdminStatus.Forbidden, "CLASSIFICATION_AUTHORITY_REQUIRED", 403, "The caller is not permitted to perform this classification change.")]
    [InlineData(ClassificationAdminStatus.NotFound, "CLASSIFICATION_NOT_FOUND", 404, "The requested resource was not found.")]
    [InlineData(ClassificationAdminStatus.NotFound, "CLASSIFICATION_COLUMN_NOT_FOUND", 404, "The requested resource was not found.")]
    [InlineData(ClassificationAdminStatus.Invalid, "CLASSIFICATION_UNKNOWN", 400, "The classification request is not valid.")]
    [InlineData(ClassificationAdminStatus.Invalid, "CLASSIFICATION_INVALID", 400, "The classification request is not valid.")]
    [InlineData(ClassificationAdminStatus.Conflict, "CLASSIFICATION_IN_USE", 409, "The classification is still referenced.")]
    public void Classification_code_reaches_the_client_with_its_fixed_detail(ClassificationAdminStatus status, string code, int httpStatus, string detail)
    {
        var result = ClassificationAdminEndpoints.ToResult(
            new ClassificationAdminResult<object>(status, null, code, LeakyText), new DefaultHttpContext(), static v => v);

        var problem = ProblemOf(result, httpStatus);
        problem.GetProperty("code").GetString().ShouldBe(code);
        problem.GetProperty("detail").GetString().ShouldBe(detail);
        AssertRestRegistered(code);
    }

    [Theory]
    [InlineData("DEPUTY_SOURCE_INVALID", "The source name is invalid.")]
    [InlineData("DEPUTY_SYNC_TOO_LARGE", "A source holds at most 5000 relations.")]
    [InlineData("DEPUTY_EXTERNAL_ID_INVALID", "externalId is required (at most 256 characters).")]
    [InlineData("DEPUTY_EXTERNAL_ID_DUPLICATE", "The externalId occurs more than once.")]
    [InlineData("DEPUTY_PRINCIPAL_UNRESOLVABLE", "The principal cannot be resolved to exactly one active user.")]
    [InlineData("DEPUTY_PRINCIPAL_AMBIGUOUS", "The principal cannot be resolved to exactly one active user.")]
    [InlineData("DEPUTY_DEPUTY_UNRESOLVABLE", "The deputy cannot be resolved to exactly one active user.")]
    [InlineData("DEPUTY_DEPUTY_AMBIGUOUS", "The deputy cannot be resolved to exactly one active user.")]
    [InlineData("DEPUTY_SELF_RELATION", "A person cannot deputize for itself.")]
    [InlineData("DEPUTY_WINDOW_INVALID", "validTo is required and must be after validFrom.")]
    public void Deputy_rejection_code_reaches_the_client_as_itself(string code, string detail)
    {
        var result = ConsentApiEndpoints.ToResponse(
            DeputyRelationResult.Failed(DeputyRelationOutcome.Invalid, code, detail), new DefaultHttpContext());

        var problem = ProblemOf(result, StatusCodes.Status422UnprocessableEntity);
        problem.GetProperty("code").GetString().ShouldBe(code);
        problem.GetProperty("detail").GetString().ShouldBe(detail);
        AssertRestRegistered(code);
    }

    [Fact]
    public void Deputy_concurrent_change_reaches_the_client_as_itself()
    {
        const string detail = "The relations of the source changed concurrently; nothing was applied.";
        var result = ConsentApiEndpoints.ToResponse(
            DeputyRelationResult.Failed(DeputyRelationOutcome.Conflict, DeputyRelationErrorCodes.ConcurrentChange, detail), new DefaultHttpContext());

        var problem = ProblemOf(result, StatusCodes.Status409Conflict);
        problem.GetProperty("code").GetString().ShouldBe("DEPUTY_CONCURRENT_CHANGE");
        problem.GetProperty("detail").GetString().ShouldBe(detail);
        AssertRestRegistered("DEPUTY_CONCURRENT_CHANGE");
    }

    [Fact]
    public void Every_classification_and_deputy_code_is_on_the_rest_echo_allowlist()
    {
        foreach (var type in new[] { typeof(ClassificationAdminErrorCodes), typeof(DeputyRelationErrorCodes) })
        {
            foreach (var field in type.GetFields())
            {
                var code = (string)field.GetRawConstantValue()!;
                ApiErrorCodes.IsGoverned(code).ShouldBeTrue(code);
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Functional_right_not_conferrable_reaches_the_client_without_the_exception_text()
    {
        var result = await FunctionalRightEndpoints.RefusedAsProblemAsync(
            new DefaultHttpContext(), () => throw new SecurityException(LeakyText));

        var problem = ProblemOf(result, StatusCodes.Status403Forbidden);
        problem.GetProperty("code").GetString().ShouldBe("FUNCTIONAL_RIGHT_NOT_CONFERRABLE");
        problem.GetProperty("detail").GetString().ShouldBe("The functional-right change was refused.");
        problem.GetRawText().ShouldNotContain("hunter2");
        problem.GetRawText().ShouldNotContain("hr.salaries");
        AssertRestRegistered("FUNCTIONAL_RIGHT_NOT_CONFERRABLE");
    }

    [Theory]
    [InlineData("SelfWidening", 403, "FUNCTIONAL_RIGHT_SELFWIDENING")]
    [InlineData("AuditFailed", 503, "FUNCTIONAL_RIGHT_AUDITFAILED")]
    [InlineData("SomethingNew", 403, "ACCESS_DENIED")]
    [Trait("Category", "Security")]
    public async Task Functional_right_refusal_reaches_the_client_as_a_registered_code_without_the_exception_text(string reason, int status, string code)
    {
        var result = await FunctionalRightEndpoints.RefusedAsProblemAsync(
            new DefaultHttpContext(), () => throw new SingleApprovalRefusedException(reason, LeakyText));

        var problem = ProblemOf(result, status);
        problem.GetProperty("code").GetString().ShouldBe(code);
        problem.GetProperty("detail").GetString().ShouldBe("The functional-right change was refused.");
        problem.GetRawText().ShouldNotContain("hunter2");
        problem.GetRawText().ShouldNotContain("hr.salaries");
        AssertRestRegistered(code);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Classification_problem_never_carries_the_service_message()
    {
        foreach (var status in new[] { ClassificationAdminStatus.Forbidden, ClassificationAdminStatus.NotFound, ClassificationAdminStatus.Invalid, ClassificationAdminStatus.Conflict })
        {
            var result = ClassificationAdminEndpoints.ToResult(
                new ClassificationAdminResult<object>(status, null, ClassificationAdminErrorCodes.Invalid, LeakyText), new DefaultHttpContext(), static v => v);

            var raw = JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!).GetRawText();
            raw.ShouldNotContain("hunter2", customMessage: status.ToString());
            raw.ShouldNotContain("hr.salaries", customMessage: status.ToString());
        }
    }

    private static void AssertRestRegistered(string code)
    {
        var entry = ErrorCodeRegistry.Instance.Find(code);
        entry.ShouldNotBeNull(code);
        entry.Channels.HasFlag(ErrorChannels.Rest).ShouldBeTrue(code);
    }

    private static JsonElement ProblemOf(IResult result, int expectedStatus)
    {
        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(expectedStatus);
        return JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!);
    }
}
