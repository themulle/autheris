namespace Autheris.Tests.Unit.Api;

using Autheris.Api.Errors;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Shouldly;
using Xunit;

/// <summary>NL-SC-04 (O-5a): governed ProblemDetails carry <c>code</c> and <c>detail</c> but no top-level <c>error</c> member.</summary>
[Trait("Category", "Security")]
public sealed class ProblemDetailsShapeTests
{
    [Fact]
    public void Problem_Details_Has_No_Top_Level_Error()
    {
        var result = ApiProblems.Problem(StatusCodes.Status403Forbidden, "ACCESS_DENIED", "Not allowed.");
        var problem = result.ShouldBeOfType<ProblemHttpResult>().ProblemDetails;

        problem.Extensions.ContainsKey("error").ShouldBeFalse();
        problem.Extensions["code"].ShouldBe("ACCESS_DENIED");
        problem.Detail.ShouldBe("Not allowed.");
        problem.Status.ShouldBe(403);
        problem.Type.ShouldBe("urn:autheris:error:ACCESS_DENIED");
    }

    [Fact]
    public void Created_Problem_Details_Has_No_Top_Level_Error()
    {
        var problem = ApiProblems.CreateProblemDetails(StatusCodes.Status400BadRequest, "BAD_REQUEST", "Bad request.");

        problem.Extensions.ContainsKey("error").ShouldBeFalse();
        problem.Extensions["code"].ShouldBe("BAD_REQUEST");
    }
}

[Trait("Category", "Security")]
public sealed class ApiProblemsTests
{
    [Fact]
    public void Help_IsRelativeAndBuiltFromCodeOnly()
    {
        var problem = ApiProblems.Problem(StatusCodes.Status403Forbidden, "ACCESS_DENIED", "Nope.")
            .ShouldBeOfType<ProblemHttpResult>().ProblemDetails;
        problem.Extensions["help"].ShouldBe("/api/v1/docs/errors/ACCESS_DENIED");
        problem.Type.ShouldBe("urn:autheris:error:ACCESS_DENIED");

        var ctx = new DefaultHttpContext();
        ctx.Request.Path = "/evil/../x?y=<script>";
        var created = ApiProblems.CreateProblemDetails(StatusCodes.Status400BadRequest, "BAD_REQUEST", "Bad.", ctx);
        created.Extensions["help"].ShouldBe("/api/v1/docs/errors/BAD_REQUEST");

        // An unknown code is resolved to the status default before it reaches the path.
        var unknown = ApiProblems.CreateProblemDetails(StatusCodes.Status400BadRequest, "../../etc", "Bad.");
        ((string)unknown.Extensions["help"]!).ShouldStartWith("/api/v1/docs/errors/");
        ((string)unknown.Extensions["help"]!).ShouldNotContain("..");
    }
}
